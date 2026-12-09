//! Post-quantum iroh QUIC wire for SwarmClock (`ec/swarmclock/v1` and `ec/ingress/v1`).
//!
//! Enforces:
//!   - **ML-KEM-1024 only** key exchange via `swarmclock_keys::provider()` + `swarmclock_keys::KeysGate`
//!     (classical/hybrid key exchanges are closed before any stream opens).
//!   - **c2c-v1 §4.2 framing**: `[u32 N BE][N bytes]` capped at 16 MiB + 1-byte admission (`0x01`/`0x00`).
//!   - **Fail-closed ML-DSA-87 + Membrane admission**: every incoming envelope MUST pass both
//!     `Envelope::verify()` and `SwarmMembrane::inspect(Gate::IngressInspector, ...)` before
//!     being mixed into the local C-4 `PohClock` and appended to the `SwarmBook`.
//!   - **Zero idle timers**: no background polling loops.

use crate::book::{BookEntry, SwarmBook};
use crate::envelope::{Envelope, ADMITTED, MAX_FRAME, REFUSED};
use crate::membrane::{MembraneOutcome, SwarmMembrane};
use crate::poh::PohClock;
use swarmclock_keys::{self as keys, KeysGate};
use swarmclock_membrane::gate::{Gate, Verdict};
use swarmclock_sign::Signer;
use iroh::endpoint::{presets, Connection, RelayMode};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// Unified SwarmClock ALPN (proposed for c2c-v1 §11.1 registry).
pub const SWARMCLOCK_ALPN: &[u8] = b"ec/swarmclock/v1";
/// Legacy c2c-v1 ingress ALPN mounted on the SAME post-quantum endpoint.
pub const INGRESS_ALPN: &[u8] = b"ec/ingress/v1";
/// Trustless multi-peer PQ BFT vote-exchange ALPN (ML-KEM-1024 only, zero shared keys).
pub const SWARMCLOCK_BFT_ALPN: &[u8] = b"ec/swarmclock-bft/v1";
/// Post-quantum WAL catch-up sync ALPN (ML-KEM-1024 only, replays verified ML-DSA-87 envelopes).
pub const SWARMCLOCK_SYNC_ALPN: &[u8] = b"ec/swarmclock-sync/v1";

/// Request sent over `ec/swarmclock-sync/v1` (ML-KEM-1024) asking a peer for missing WAL envelopes
/// starting at `from_index` so a lagging or restarted peer converges to the identical `book_root`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRequest {
    pub from_index: usize,
    #[serde(default)]
    pub max_entries: usize,
}

/// Response from `ec/swarmclock-sync/v1` carrying raw signed ML-DSA-87 envelope frames and peer book root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncResponse {
    pub total_entries: usize,
    pub book_root: [u8; 32],
    pub entries: Vec<Vec<u8>>,
}

/// Request sent over ML-KEM-1024 QUIC asking a peer to independently verify `(book_merkle_root, prev_ratum_hash)`
/// and return its own `WOTS+-128` + `ML-DSA-87` + public `PqStarkPubSig` witness (private keys never leave the peer).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftVoteRequest {
    pub unit: u64,
    pub proposal_hash: [u8; 32],
    pub book_merkle_root: [u8; 32],
    pub poh_count: u64,
    pub prev_ratum_hash: [u8; 32],
    pub choice: u8,
}

/// Public-only PQ vote witness returned by a peer over ML-KEM-1024 QUIC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftVoteResponse {
    pub accepted: bool,
    pub reason: Option<String>,
    pub holder: [u8; 32],
    pub pq_root: [u8; 32],
    pub pq_height: u8,
    pub leaf_idx: u16,
    pub wots_sig: Vec<u8>,
    pub auth_path: Vec<[u8; 16]>,
    pub mldsa_pk: Vec<u8>,
    pub mldsa_sig: Vec<u8>,
    #[cfg(feature = "swarmgov-bridge")]
    #[serde(default)]
    pub stark_pub_sig: Option<crate::pq_stark::PqStarkPubSig>,
}

pub type BftVoteCallback = Arc<dyn Fn(BftVoteRequest) -> BftVoteResponse + Send + Sync>;

#[derive(Clone, Debug)]
pub struct AdmittedEnvelope {
    pub from_node: EndpointId,
    pub agreed_pq: bool,
    pub envelope: Envelope,
    pub book_entry: BookEntry,
    pub membrane_verdict: Verdict,
}

#[derive(Debug)]
pub struct SwarmState {
    pub clock: PohClock,
    pub book: SwarmBook,
    pub membrane: SwarmMembrane,
}

struct HandlerInner {
    state: Arc<Mutex<SwarmState>>,
    gate_signer: Arc<Signer>,
    tx: mpsc::UnboundedSender<AdmittedEnvelope>,
}

#[derive(Clone)]
struct SwarmHandler {
    inner: Arc<HandlerInner>,
}

impl std::fmt::Debug for SwarmHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SwarmHandler")
    }
}

impl ProtocolHandler for SwarmHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let agreed_pq = keys::is_the_law(keys::agreed(&conn));
        if !agreed_pq {
            return Err(AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "connection did not agree ML-KEM-1024",
            )));
        }
        let remote = conn.remote_id();
        let (mut send, mut recv) = conn.accept_bi().await?;

        // c2c-v1 §4.2: [u32 N BE][N bytes], cap at 16 MiB unread
        let mut len_buf = [0u8; 4];
        if recv.read_exact(&mut len_buf).await.is_err() {
            let _ = send.write_all(&[REFUSED]).await;
            let _ = send.finish();
            return Ok(());
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_FRAME {
            let _ = send.write_all(&[REFUSED]).await;
            let _ = send.finish();
            return Ok(());
        }
        let mut body = vec![0u8; len];
        if recv.read_exact(&mut body).await.is_err() {
            let _ = send.write_all(&[REFUSED]).await;
            let _ = send.finish();
            return Ok(());
        }

        // Verify post-quantum ML-DSA-87 envelope before touching state
        let Ok(env) = Envelope::from_bytes(&body) else {
            let _ = send.write_all(&[REFUSED]).await;
            let _ = send.finish();
            return Ok(());
        };
        if env.verify().is_err() {
            let _ = send.write_all(&[REFUSED]).await;
            let _ = send.finish();
            return Ok(());
        }

        // Mandatory Membrane / FIDES inspection + PoH mixin + Merkle book append
        let admitted_opt: Option<(BookEntry, MembraneOutcome)> = {
            let mut st = self.inner.state.lock().unwrap();
            match st.membrane.inspect(Gate::IngressInspector, &env, &self.inner.gate_signer) {
                Ok(outcome) if outcome.decision.verdict != Verdict::Deny => {
                    let SwarmState { clock, book, .. } = &mut *st;
                    match book.append(body, clock) {
                        Ok(entry) => Some((entry, outcome)),
                        Err(_) => None,
                    }
                }
                _ => None,
            }
        };

        match admitted_opt {
            Some((book_entry, outcome)) => {
                let _ = send.write_all(&[ADMITTED]).await;
                let _ = send.finish();
                let _ = self.inner.tx.send(AdmittedEnvelope {
                    from_node: remote,
                    agreed_pq,
                    envelope: env,
                    book_entry,
                    membrane_verdict: outcome.decision.verdict,
                });
                let _ = send.stopped().await;
            }
            None => {
                let _ = send.write_all(&[REFUSED]).await;
                let _ = send.finish();
                let _ = send.stopped().await;
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
struct BftHandler {
    cb: BftVoteCallback,
}

impl std::fmt::Debug for BftHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BftHandler")
    }
}

impl ProtocolHandler for BftHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        if !keys::is_the_law(keys::agreed(&conn)) {
            return Err(AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "BFT connection did not agree ML-KEM-1024",
            )));
        }
        let (mut send, mut recv) = conn.accept_bi().await?;
        let mut len_buf = [0u8; 4];
        if recv.read_exact(&mut len_buf).await.is_err() {
            let _ = send.finish();
            return Ok(());
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > 65_536 {
            let _ = send.finish();
            return Ok(());
        }
        let mut body = vec![0u8; len];
        if recv.read_exact(&mut body).await.is_err() {
            let _ = send.finish();
            return Ok(());
        }
        let resp = match serde_json::from_slice::<BftVoteRequest>(&body) {
            Ok(req) => {
                let cb = self.cb.clone();
                tokio::task::spawn_blocking(move || cb(req))
                    .await
                    .unwrap_or_else(|e| BftVoteResponse {
                        accepted: false,
                        reason: Some(format!("bft callback panicked: {e}")),
                        holder: [0u8; 32],
                        pq_root: [0u8; 32],
                        pq_height: 0,
                        leaf_idx: 0,
                        wots_sig: vec![],
                        auth_path: vec![],
                        mldsa_pk: vec![],
                        mldsa_sig: vec![],
                        #[cfg(feature = "swarmgov-bridge")]
                        stark_pub_sig: None,
                    })
            }
            Err(e) => BftVoteResponse {
                accepted: false,
                reason: Some(format!("bad BftVoteRequest: {e}")),
                holder: [0u8; 32],
                pq_root: [0u8; 32],
                pq_height: 0,
                leaf_idx: 0,
                wots_sig: vec![],
                auth_path: vec![],
                mldsa_pk: vec![],
                mldsa_sig: vec![],
                #[cfg(feature = "swarmgov-bridge")]
                stark_pub_sig: None,
            },
        };
        if let Ok(out) = serde_json::to_vec(&resp) {
            let _ = send.write_all(&(out.len() as u32).to_be_bytes()).await;
            let _ = send.write_all(&out).await;
        }
        let _ = send.finish();
        let _ = send.stopped().await;
        Ok(())
    }
}

#[derive(Clone)]
struct SyncHandler {
    state: Arc<Mutex<SwarmState>>,
}

impl std::fmt::Debug for SyncHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SyncHandler")
    }
}

impl ProtocolHandler for SyncHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        if !keys::is_the_law(keys::agreed(&conn)) {
            return Err(AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Sync connection did not agree ML-KEM-1024",
            )));
        }
        let (mut send, mut recv) = conn.accept_bi().await?;
        let mut len_buf = [0u8; 4];
        if recv.read_exact(&mut len_buf).await.is_err() {
            let _ = send.finish();
            return Ok(());
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > 4_096 {
            let _ = send.finish();
            return Ok(());
        }
        let mut body = vec![0u8; len];
        if recv.read_exact(&mut body).await.is_err() {
            let _ = send.finish();
            return Ok(());
        }
        let req = serde_json::from_slice::<SyncRequest>(&body).unwrap_or(SyncRequest {
            from_index: 0,
            max_entries: 256,
        });
        let limit = if req.max_entries == 0 { 256 } else { req.max_entries.min(512) };
        let resp = {
            let g = self.state.lock().unwrap();
            let all = g.book.entries();
            let start = req.from_index.min(all.len());
            let entries: Vec<Vec<u8>> = all[start..]
                .iter()
                .take(limit)
                .map(|e| e.line.clone())
                .collect();
            SyncResponse {
                total_entries: all.len(),
                book_root: g.book.root(),
                entries,
            }
        };
        if let Ok(out) = serde_json::to_vec(&resp) {
            if out.len() <= MAX_FRAME {
                let _ = send.write_all(&(out.len() as u32).to_be_bytes()).await;
                let _ = send.write_all(&out).await;
            }
        }
        let _ = send.finish();
        let _ = send.stopped().await;
        Ok(())
    }
}

/// Mount BOTH `ec/swarmclock/v1` and `ec/ingress/v1` onto an existing `iroh::protocol::RouterBuilder`
/// (e.g. `harmony-iroh`'s single per-machine endpoint) so the machine runs ONE iroh endpoint carrying
/// every house and SwarmClock ALPN (closing §6.3).
pub fn mount_on_router(
    builder: iroh::protocol::RouterBuilder,
    state: Arc<Mutex<SwarmState>>,
    gate_signer: Arc<Signer>,
) -> (iroh::protocol::RouterBuilder, mpsc::UnboundedReceiver<AdmittedEnvelope>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let state_sync = state.clone();
    let handler = SwarmHandler {
        inner: Arc::new(HandlerInner {
            state,
            gate_signer,
            tx,
        }),
    };
    let builder = builder
        .accept(SWARMCLOCK_ALPN, handler.clone())
        .accept(INGRESS_ALPN, handler)
        .accept(SWARMCLOCK_SYNC_ALPN, SyncHandler { state: state_sync });
    (builder, rx)
}

/// Live post-quantum SwarmClock peer running ONE iroh endpoint serving both
/// `ec/swarmclock/v1` and `ec/ingress/v1`.
pub struct SwarmNode {
    endpoint: Endpoint,
    router: Router,
    state: Arc<Mutex<SwarmState>>,
    gate_signer: Arc<Signer>,
    rx: mpsc::UnboundedReceiver<AdmittedEnvelope>,
}

impl SwarmNode {
    /// Bind on loopback (zero LAN leakage, zero relay, ML-KEM-1024 only).
    pub async fn bind_loopback(
        clock: PohClock,
        membrane: SwarmMembrane,
        gate_signer: Arc<Signer>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Self::bind_with_key(
            clock,
            membrane,
            gate_signer,
            SecretKey::generate(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .await
    }

    /// Bind with an explicit persistent `iroh::SecretKey` and UDP socket address
    /// (enforcing ML-KEM-1024 only via `KeysGate`, zero idle polling).
    pub async fn bind_with_key(
        clock: PohClock,
        membrane: SwarmMembrane,
        gate_signer: Arc<Signer>,
        secret_key: SecretKey,
        bind_addr: SocketAddr,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Self::bind_with_bft_handler(clock, membrane, gate_signer, secret_key, bind_addr, None).await
    }

    /// Bind with an explicit persistent `iroh::SecretKey`, UDP socket address, and optional
    /// trustless `ec/swarmclock-bft/v1` vote callback on the SAME post-quantum iroh endpoint.
    pub async fn bind_with_bft_handler(
        clock: PohClock,
        membrane: SwarmMembrane,
        gate_signer: Arc<Signer>,
        secret_key: SecretKey,
        bind_addr: SocketAddr,
        bft_handler: Option<BftVoteCallback>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let endpoint = Endpoint::builder(presets::Minimal)
            .crypto_provider(keys::provider())
            .relay_mode(RelayMode::Disabled)
            .hooks(KeysGate::default())
            .secret_key(secret_key)
            .clear_ip_transports()
            .bind_addr(bind_addr)?
            .bind()
            .await?;

        let state = Arc::new(Mutex::new(SwarmState {
            clock,
            book: SwarmBook::new(),
            membrane,
        }));
        let (mut router_builder, rx) =
            mount_on_router(Router::builder(endpoint.clone()), state.clone(), gate_signer.clone());
        if let Some(cb) = bft_handler {
            router_builder = router_builder.accept(SWARMCLOCK_BFT_ALPN, BftHandler { cb });
        }
        let router = router_builder.spawn();

        Ok(Self { endpoint, router, state, gate_signer, rx })
    }

    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    pub fn id(&self) -> EndpointId {
        self.endpoint.id()
    }

    pub fn state(&self) -> Arc<Mutex<SwarmState>> {
        self.state.clone()
    }

    pub async fn recv(&mut self) -> Option<AdmittedEnvelope> {
        self.rx.recv().await
    }

    /// Dial a peer over `ec/swarmclock/v1` (enforcing ML-KEM-1024), send one framed
    /// envelope, and return whether the peer's ML-DSA-87 + Membrane gate admitted it (`0x01`).
    pub async fn send_envelope(
        &self,
        peer: EndpointAddr,
        env: &Envelope,
    ) -> Result<(bool, bool), Box<dyn std::error::Error + Send + Sync>> {
        self.send_on_alpn(peer, SWARMCLOCK_ALPN, env).await
    }

    pub async fn send_on_alpn(
        &self,
        peer: EndpointAddr,
        alpn: &[u8],
        env: &Envelope,
    ) -> Result<(bool, bool), Box<dyn std::error::Error + Send + Sync>> {
        let bytes = env.to_bytes()?;
        if bytes.len() > MAX_FRAME {
            return Err("envelope exceeds 16 MiB c2c-v1 frame cap".into());
        }
        let conn = self.endpoint.connect(peer, alpn).await?;
        let agreed_pq = keys::is_the_law(keys::agreed(&conn));
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
        send.write_all(&bytes).await?;
        send.finish()?;
        let mut ack = [0u8; 1];
        recv.read_exact(&mut ack).await?;
        conn.close(0u32.into(), b"ack");
        Ok((ack[0] == ADMITTED, agreed_pq))
    }

    /// Request an independent PQ BFT vote from `peer` over `ec/swarmclock-bft/v1` (ML-KEM-1024).
    /// Private keys stay strictly on `peer`; only the public WOTS+-128 + ML-DSA-87 witness crosses the wire.
    pub async fn request_bft_vote(
        &self,
        peer: EndpointAddr,
        req: &BftVoteRequest,
    ) -> Result<(BftVoteResponse, bool), Box<dyn std::error::Error + Send + Sync>> {
        let bytes = serde_json::to_vec(req)?;
        let conn = self.endpoint.connect(peer, SWARMCLOCK_BFT_ALPN).await?;
        let agreed_pq = keys::is_the_law(keys::agreed(&conn));
        if !agreed_pq {
            conn.close(1u32.into(), b"not-pq");
            return Err("BFT peer did not agree ML-KEM-1024".into());
        }
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
        send.write_all(&bytes).await?;
        send.finish()?;
        let mut rlen = [0u8; 4];
        recv.read_exact(&mut rlen).await?;
        let len = u32::from_be_bytes(rlen) as usize;
        if len == 0 || len > 131_072 {
            conn.close(2u32.into(), b"bad-len");
            return Err(format!("bad BftVoteResponse length {len}").into());
        }
        let mut rbuf = vec![0u8; len];
        recv.read_exact(&mut rbuf).await?;
        let resp: BftVoteResponse = serde_json::from_slice(&rbuf)?;
        conn.close(0u32.into(), b"ok");
        Ok((resp, agreed_pq))
    }

    /// Catch up missing signed ML-DSA-87 WAL entries from `peer` over `ec/swarmclock-sync/v1` (ML-KEM-1024).
    /// Every received frame is independently verified via `Envelope::verify()` + `SwarmMembrane::inspect()`
    /// before being appended to the local `SwarmBook`. Returns `(appended, remote_root, local_root, agreed_pq)`.
    pub async fn sync_from_peer(
        &self,
        peer: EndpointAddr,
    ) -> Result<(usize, [u8; 32], [u8; 32], bool), Box<dyn std::error::Error + Send + Sync>> {
        let from_index = self.state.lock().unwrap().book.len();
        let req = SyncRequest { from_index, max_entries: 256 };
        let bytes = serde_json::to_vec(&req)?;
        let conn = self.endpoint.connect(peer, SWARMCLOCK_SYNC_ALPN).await?;
        let agreed_pq = keys::is_the_law(keys::agreed(&conn));
        if !agreed_pq {
            conn.close(1u32.into(), b"not-pq");
            return Err("Sync peer did not agree ML-KEM-1024".into());
        }
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
        send.write_all(&bytes).await?;
        send.finish()?;
        let mut rlen = [0u8; 4];
        recv.read_exact(&mut rlen).await?;
        let len = u32::from_be_bytes(rlen) as usize;
        if len == 0 || len > MAX_FRAME {
            conn.close(2u32.into(), b"bad-len");
            return Err(format!("bad SyncResponse length {len}").into());
        }
        let mut rbuf = vec![0u8; len];
        recv.read_exact(&mut rbuf).await?;
        let resp: SyncResponse = serde_json::from_slice(&rbuf)?;
        conn.close(0u32.into(), b"ok");

        let mut appended = 0usize;
        let local_root = {
            let mut st = self.state.lock().unwrap();
            for raw in resp.entries {
                let Ok(env) = Envelope::from_bytes(&raw) else { continue; };
                if env.verify().is_err() {
                    continue;
                }
                let ok = matches!(
                    st.membrane.inspect(Gate::IngressInspector, &env, &self.gate_signer),
                    Ok(o) if o.decision.verdict != Verdict::Deny
                );
                if ok {
                    let SwarmState { clock, book, .. } = &mut *st;
                    if book.append(raw, clock).is_ok() {
                        appended += 1;
                    }
                }
            }
            st.book.root()
        };
        Ok((appended, resp.book_root, local_root, agreed_pq))
    }

    pub async fn shutdown(self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.router.shutdown().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::EnvelopeKind;
    use crate::membrane::SinkPolicy;
    use swarmclock_membrane::lattice::{Actor, Compartments, Conf, Holds, Integ, Labels};

    fn policy(comp: &str) -> SinkPolicy {
        SinkPolicy {
            sink_class: "swarm_node".into(),
            sink_actor: Actor::Agent,
            sink_granted: Conf::C2Branch,
            sink_holds: Holds::Named(Compartments::of([comp])),
            sink_min_integrity: Integ::T1Observed,
            offered: vec![],
            lease: vec![],
            rules: vec![],
            policy_ref: "swarmclock/wire/v1".into(),
            policy_epoch: 1,
        }
    }

    #[tokio::test]
    async fn live_iroh_ml_kem_1024_enforces_pq_signature_and_membrane_over_quic() {
        let signer_a = Arc::new(Signer::from_seed(&[0x41; 32]).unwrap());
        let signer_b = Arc::new(Signer::from_seed(&[0x42; 32]).unwrap());

        let node_a = SwarmNode::bind_loopback(
            PohClock::from_genesis("node-a"),
            SwarmMembrane::new(policy("alpha"), 16),
            signer_a.clone(),
        )
        .await
        .unwrap();
        let mut node_b = SwarmNode::bind_loopback(
            PohClock::from_genesis("node-b"),
            SwarmMembrane::new(policy("alpha"), 16),
            signer_b.clone(),
        )
        .await
        .unwrap();

        // 1. Valid ML-DSA-87 + C1_HIVE + compartment "alpha" -> ADMITTED over ML-KEM-1024
        let clock_head = node_a.state().lock().unwrap().clock.head();
        let ok_env = Envelope::seal(
            &signer_a,
            EnvelopeKind::Cause,
            1,
            clock_head,
            Labels::new(Conf::C1Hive, Integ::T2Verified),
            &Compartments::of(["alpha"]),
            false,
            b"live-pq-cause".to_vec(),
        )
        .unwrap();
        let (admitted, agreed_pq) = node_a.send_envelope(node_b.addr(), &ok_env).await.unwrap();
        assert!(admitted, "valid envelope must be admitted");
        assert!(agreed_pq, "iroh handshake must agree ML-KEM-1024");

        let got = node_b.recv().await.unwrap();
        assert!(got.agreed_pq);
        assert_eq!(got.envelope.payload, b"live-pq-cause");
        assert_eq!(got.book_entry.index, 0);
        assert_eq!(got.book_entry.poh_count, 1);

        // 2. Cross-compartment envelope ("beta") over ec/ingress/v1 -> REFUSED + quarantined
        let leaked = Envelope::seal(
            &signer_a,
            EnvelopeKind::Cause,
            1,
            clock_head,
            Labels::new(Conf::C1Hive, Integ::T2Verified),
            &Compartments::of(["beta"]),
            false,
            b"cross-compartment-leak".to_vec(),
        )
        .unwrap();
        let (admitted_leak, agreed_pq_2) = node_a
            .send_on_alpn(node_b.addr(), INGRESS_ALPN, &leaked)
            .await
            .unwrap();
        assert!(!admitted_leak, "Membrane must refuse cross-compartment envelope");
        assert!(agreed_pq_2);
        assert_eq!(node_b.state().lock().unwrap().membrane.quarantine().len(), 1);
        assert_eq!(node_b.state().lock().unwrap().book.len(), 1);

        node_a.shutdown().await.unwrap();
        node_b.shutdown().await.unwrap();
    }

    #[cfg(feature = "swarmgov-bridge")]
    #[tokio::test]
    async fn live_iroh_ml_kem_1024_bft_vote_exchange_signs_without_shared_keys_and_refuses_forks() {
        use swarmgov_client::pq::{verify_pq_vote_host, PqKeyTree};
        use solana_pubkey::Pubkey;

        let signer_coord = Arc::new(Signer::from_seed(&[0x51; 32]).unwrap());
        let signer_peer = Arc::new(Signer::from_seed(&[0x52; 32]).unwrap());
        let peer_holder = Pubkey::new_from_array([0x62; 32]);
        let unit = 20261130u64;
        let expected_prev = [0x11; 32];
        let expected_root = [0x22; 32];
        let peer_tree = Arc::new(PqKeyTree::from_seed(&[0x72; 32], unit, &peer_holder, 4));
        let peer_signer_cb = signer_peer.clone();
        let peer_tree_cb = peer_tree.clone();
        let cb: BftVoteCallback = Arc::new(move |req: BftVoteRequest| {
            if req.prev_ratum_hash != expected_prev {
                return BftVoteResponse {
                    accepted: false,
                    reason: Some("lineage_fork_rejected".into()),
                    holder: peer_holder.to_bytes(),
                    pq_root: peer_tree_cb.root(),
                    pq_height: peer_tree_cb.height(),
                    leaf_idx: 0,
                    wots_sig: vec![],
                    auth_path: vec![],
                    mldsa_pk: vec![],
                    mldsa_sig: vec![],
                    stark_pub_sig: None,
                };
            }
            let sig = peer_tree_cb.sign_vote(&req.proposal_hash, req.choice, 0);
            let mldsa_sig = peer_signer_cb
                .sign("swarmclock:bft-quic:v1", &req.proposal_hash)
                .unwrap();
            let stark_sig = crate::pq_stark::PqStarkKeypair::from_seed(&[0x72; 32], 1)
                .sign_vote(&req.proposal_hash, req.unit, req.choice);
            BftVoteResponse {
                accepted: true,
                reason: None,
                holder: peer_holder.to_bytes(),
                pq_root: peer_tree_cb.root(),
                pq_height: peer_tree_cb.height(),
                leaf_idx: sig.leaf_idx,
                wots_sig: sig.wots_sig.to_vec(),
                auth_path: sig.auth_path,
                mldsa_pk: peer_signer_cb.public_key().to_vec(),
                mldsa_sig,
                stark_pub_sig: Some(stark_sig),
            }
        });

        let coord = SwarmNode::bind_loopback(
            PohClock::from_genesis("coord"),
            SwarmMembrane::new(policy("alpha"), 16),
            signer_coord,
        )
        .await
        .unwrap();
        let peer = SwarmNode::bind_with_bft_handler(
            PohClock::from_genesis("peer"),
            SwarmMembrane::new(policy("alpha"), 16),
            signer_peer,
            SecretKey::generate(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            Some(cb),
        )
        .await
        .unwrap();

        // 1. Valid chained BFT vote request -> peer signs with its own private WOTS+-128 + ML-DSA-87
        let ph = [0x99; 32];
        let (resp, agreed_pq) = coord
            .request_bft_vote(
                peer.addr(),
                &BftVoteRequest {
                    unit,
                    proposal_hash: ph,
                    book_merkle_root: expected_root,
                    poh_count: 10,
                    prev_ratum_hash: expected_prev,
                    choice: 1,
                },
            )
            .await
            .unwrap();
        assert!(agreed_pq);
        assert!(resp.accepted);
        let pq_sig = swarmgov_client::pq::PqVoteSignature {
            leaf_idx: resp.leaf_idx,
            wots_sig: resp.wots_sig.try_into().unwrap(),
            auth_path: resp.auth_path,
        };
        assert!(verify_pq_vote_host(
            &resp.pq_root,
            resp.pq_height,
            unit,
            &Pubkey::new_from_array(resp.holder),
            &ph,
            1,
            &pq_sig
        ));
        assert!(swarmclock_sign::verify(&resp.mldsa_pk, "swarmclock:bft-quic:v1", &ph, &resp.mldsa_sig));
        let stark_pub = resp.stark_pub_sig.expect("peer must return public Chained DM4-FORS signature");
        assert!(stark_pub.verify(&ph, unit, 1), "public STARK signature must verify without private keys");

        // 2. Forked prev_ratum_hash -> peer refuses on-wire without signing!
        let (fork_resp, agreed_pq_2) = coord
            .request_bft_vote(
                peer.addr(),
                &BftVoteRequest {
                    unit,
                    proposal_hash: ph,
                    book_merkle_root: expected_root,
                    poh_count: 10,
                    prev_ratum_hash: [0xFF; 32],
                    choice: 1,
                },
            )
            .await
            .unwrap();
        assert!(agreed_pq_2);
        assert!(!fork_resp.accepted);
        assert_eq!(fork_resp.reason.as_deref(), Some("lineage_fork_rejected"));

        coord.shutdown().await.unwrap();
        peer.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn live_iroh_ml_kem_1024_wal_catchup_sync_converges_book_merkle_root() {
        let signer_a = Arc::new(Signer::from_seed(&[0x81; 32]).unwrap());
        let signer_b = Arc::new(Signer::from_seed(&[0x82; 32]).unwrap());

        let node_a = SwarmNode::bind_loopback(
            PohClock::from_genesis("sync-genesis"),
            SwarmMembrane::new(policy("alpha"), 16),
            signer_a.clone(),
        )
        .await
        .unwrap();
        let node_b = SwarmNode::bind_loopback(
            PohClock::from_genesis("sync-genesis"),
            SwarmMembrane::new(policy("alpha"), 16),
            signer_b.clone(),
        )
        .await
        .unwrap();

        // Append 3 signed ML-DSA-87 envelopes strictly on node_a (simulating node_b being offline)
        let st_a = node_a.state();
        for i in 0..3u8 {
            let mut st = st_a.lock().unwrap();
            let head = st.clock.head();
            let env = Envelope::seal(
                &signer_a,
                EnvelopeKind::Cause,
                1,
                head,
                Labels::new(Conf::C1Hive, Integ::T2Verified),
                &Compartments::of(["alpha"]),
                false,
                format!("offline-cause-{i}").into_bytes(),
            )
            .unwrap();
            let raw = env.to_bytes().unwrap();
            let SwarmState { clock, book, .. } = &mut *st;
            book.append(raw, clock).unwrap();
        }
        let root_a = node_a.state().lock().unwrap().book.root();
        assert_eq!(node_a.state().lock().unwrap().book.len(), 3);
        assert_eq!(node_b.state().lock().unwrap().book.len(), 0);

        // Lagging node_b dials node_a over ec/swarmclock-sync/v1 (ML-KEM-1024), verifies every ML-DSA-87
        // envelope + Membrane policy, and converges to the EXACT same book_merkle_root!
        let (appended, remote_root, local_root, agreed_pq) =
            node_b.sync_from_peer(node_a.addr()).await.unwrap();
        assert!(agreed_pq, "sync must agree ML-KEM-1024");
        assert_eq!(appended, 3);
        assert_eq!(remote_root, root_a);
        assert_eq!(local_root, root_a);
        assert_eq!(node_b.state().lock().unwrap().book.len(), 3);

        // Second sync is a 0-entry no-op
        let (appended2, _, local_root2, _) = node_b.sync_from_peer(node_a.addr()).await.unwrap();
        assert_eq!(appended2, 0);
        assert_eq!(local_root2, root_a);

        node_a.shutdown().await.unwrap();
        node_b.shutdown().await.unwrap();
    }
}
