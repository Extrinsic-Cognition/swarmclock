//! Live Tri-Clock Driver (`ClockDriver`) and Solana RPC Slot Anchor (`SolanaClockSync`).
//!
//! Enforces **Nothing at rest costs anything**:
//!   - `OnCause`: awaits explicit cause events on a channel — 0% CPU when idle.
//!   - `OnStationBeat`: awaits async `MusicBeat` pulses — 0% CPU between beats.
//!   - `Paced { tick_ms }`: sleeps cooperatively with `tokio::time::sleep` (never busy-spins)
//!     and halts immediately on shutdown.
//!   - `Continuous`: runs bounded PoH tick batches yielding cleanly to Tokio and stopping on
//!     shutdown.
//!
//! `SolanaClockSync` reads live `(slot, blockhash)` directly from any Solana JSON-RPC endpoint
//! over `tokio::net::TcpStream` (HTTP/1.1, zero extra crates) and anchors the local PoH clock
//! via `PohClock::anchor_solana_slot`.

use crate::poh::{
    ClockDrive, Hash32, MixinReceipt, MusicBeat, PohError, SolanaSlotAnchor,
};
use crate::wire::SwarmState;
use solana_hash::Hash;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

#[derive(Clone, Debug)]
pub enum DriverEvent {
    /// Mix a raw cause hash into the PoH chain.
    Cause(Vec<u8>),
    /// Mix a house shared music beat + optional cause payload (`Nov 1` shared time).
    StationBeat { beat: MusicBeat, rec: Vec<u8> },
    /// Anchor a live Solana `(slot, blockhash)` checkpoint (`Sept 8 / Nov 23` public clock).
    SolanaAnchor(SolanaSlotAnchor),
}

#[derive(Clone, Debug)]
pub struct DriverHandle {
    tx: mpsc::UnboundedSender<DriverEvent>,
    shutdown_tx: watch::Sender<bool>,
}

impl DriverHandle {
    pub fn send_cause(&self, rec: Vec<u8>) -> Result<(), mpsc::error::SendError<DriverEvent>> {
        self.tx.send(DriverEvent::Cause(rec))
    }

    pub fn send_beat(
        &self,
        beat: MusicBeat,
        rec: Vec<u8>,
    ) -> Result<(), mpsc::error::SendError<DriverEvent>> {
        self.tx.send(DriverEvent::StationBeat { beat, rec })
    }

    pub fn send_solana_anchor(
        &self,
        anchor: SolanaSlotAnchor,
    ) -> Result<(), mpsc::error::SendError<DriverEvent>> {
        self.tx.send(DriverEvent::SolanaAnchor(anchor))
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Live async driver for a shared `SwarmState`'s `PohClock`.
pub struct ClockDriver {
    handle: DriverHandle,
    join: tokio::task::JoinHandle<u64>,
}

impl ClockDriver {
    /// Spawn a cooperative, zero-idle-cost async clock driver according to `drive`.
    pub fn spawn(state: Arc<Mutex<SwarmState>>, drive: ClockDrive) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<DriverEvent>();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let handle = DriverHandle { tx, shutdown_tx };

        let join = tokio::spawn(async move {
            let mut processed = 0u64;
            let apply_event = |st: &Arc<Mutex<SwarmState>>, ev: DriverEvent| -> Result<MixinReceipt, PohError> {
                let mut guard = st.lock().unwrap();
                match ev {
                    DriverEvent::Cause(rec) => guard.clock.mix_record(&rec),
                    DriverEvent::StationBeat { beat, rec } => guard.clock.mix_on_beat(beat, &rec),
                    DriverEvent::SolanaAnchor(anchor) => guard.clock.anchor_solana_slot(anchor),
                }
            };

            match drive {
                ClockDrive::OnCause | ClockDrive::OnStationBeat => loop {
                    tokio::select! {
                        biased;
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        ev = rx.recv() => {
                            let Some(ev) = ev else { break; };
                            if apply_event(&state, ev).is_ok() {
                                processed += 1;
                            }
                        }
                    }
                },
                ClockDrive::Paced { tick_ms } => {
                    let period = Duration::from_millis(tick_ms.max(1));
                    loop {
                        let sleep = tokio::time::sleep(period);
                        tokio::pin!(sleep);
                        tokio::select! {
                            biased;
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            ev = rx.recv() => {
                                let Some(ev) = ev else { break; };
                                if apply_event(&state, ev).is_ok() {
                                    processed += 1;
                                }
                            }
                            _ = &mut sleep => {
                                let mut guard = state.lock().unwrap();
                                guard.clock.seal_tick();
                                processed += 1;
                            }
                        }
                    }
                }
                ClockDrive::Continuous => loop {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    while let Ok(ev) = rx.try_recv() {
                        if apply_event(&state, ev).is_ok() {
                            processed += 1;
                        }
                    }
                    {
                        let mut guard = state.lock().unwrap();
                        guard.clock.seal_tick();
                        processed += 1;
                    }
                    tokio::task::yield_now().await;
                },
            }
            processed
        });

        Self { handle, join }
    }

    pub fn handle(&self) -> DriverHandle {
        self.handle.clone()
    }

    /// Gracefully stop the driver and return how many events/ticks were processed.
    pub async fn stop(self) -> u64 {
        self.handle.shutdown();
        self.join.await.unwrap_or(0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpcSyncError {
    BadUrl(String),
    Io(String),
    BadResponse(String),
}

impl std::fmt::Display for RpcSyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for RpcSyncError {}

/// Lightweight pure-Rust Solana JSON-RPC clock reader (`getSlot` + `getLatestBlockhash`).
/// Speaks HTTP/1.1 over `tokio::net::TcpStream` (for localnet `127.0.0.1:<port>` or LAN RPCs)
/// with zero added dependencies and zero background polling.
#[derive(Clone, Debug)]
pub struct SolanaClockSync {
    host_port: String,
    path: String,
}

impl SolanaClockSync {
    pub fn new(http_url: &str) -> Result<Self, RpcSyncError> {
        let rest = http_url
            .strip_prefix("http://")
            .ok_or_else(|| RpcSyncError::BadUrl(format!("expected http:// URL, got {http_url}")))?;
        let (host_port, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if host_port.is_empty() {
            return Err(RpcSyncError::BadUrl("empty host".into()));
        }
        Ok(Self { host_port: host_port.to_string(), path: path.to_string() })
    }

    async fn rpc_call(&self, body: &str) -> Result<serde_json::Value, RpcSyncError> {
        let mut stream = TcpStream::connect(&self.host_port)
            .await
            .map_err(|e| RpcSyncError::Io(e.to_string()))?;
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.path,
            self.host_port,
            body.len(),
            body
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| RpcSyncError::Io(e.to_string()))?;
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .await
            .map_err(|e| RpcSyncError::Io(e.to_string()))?;
        let text = String::from_utf8(raw).map_err(|e| RpcSyncError::BadResponse(e.to_string()))?;
        let (_, body_str) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| RpcSyncError::BadResponse("missing HTTP header terminator".into()))?;
        // Handle chunked transfer encoding if the RPC server sends it
        let payload = if text.to_ascii_lowercase().contains("transfer-encoding: chunked") {
            decode_chunked(body_str)?
        } else {
            body_str.to_string()
        };
        serde_json::from_str(&payload).map_err(|e| RpcSyncError::BadResponse(e.to_string()))
    }

    /// Fetch the live `(slot, blockhash)` from Solana JSON-RPC in one call (`getLatestBlockhash`
    /// returns both `context.slot` and `value.blockhash`).
    pub async fn fetch_anchor(&self) -> Result<SolanaSlotAnchor, RpcSyncError> {
        let req = r#"{"jsonrpc":"2.0","id":1,"method":"getLatestBlockhash","params":[{"commitment":"confirmed"}]}"#;
        let v = self.rpc_call(req).await?;
        let result = v
            .get("result")
            .ok_or_else(|| RpcSyncError::BadResponse(format!("missing result: {v}")))?;
        let slot = result
            .get("context")
            .and_then(|c| c.get("slot"))
            .and_then(|s| s.as_u64())
            .ok_or_else(|| RpcSyncError::BadResponse("missing context.slot".into()))?;
        let bh_str = result
            .get("value")
            .and_then(|val| val.get("blockhash"))
            .and_then(|b| b.as_str())
            .ok_or_else(|| RpcSyncError::BadResponse("missing value.blockhash".into()))?;
        let hash = Hash::from_str(bh_str)
            .map_err(|e| RpcSyncError::BadResponse(format!("bad blockhash {bh_str}: {e}")))?;
        let blockhash: Hash32 = hash.to_bytes();
        Ok(SolanaSlotAnchor { slot, blockhash })
    }

    /// Fetch the live anchor and immediately mix + checkpoint it into `SwarmState`'s `PohClock`.
    pub async fn anchor_into(
        &self,
        state: &Arc<Mutex<SwarmState>>,
    ) -> Result<(SolanaSlotAnchor, MixinReceipt), RpcSyncError> {
        let anchor = self.fetch_anchor().await?;
        let receipt = {
            let mut guard = state.lock().unwrap();
            guard
                .clock
                .anchor_solana_slot(anchor)
                .map_err(|e| RpcSyncError::BadResponse(e.to_string()))?
        };
        Ok((anchor, receipt))
    }
}

fn decode_chunked(mut s: &str) -> Result<String, RpcSyncError> {
    let mut out = String::new();
    while !s.is_empty() {
        let Some((len_hex, rest)) = s.split_once("\r\n") else {
            break;
        };
        let len = usize::from_str_radix(len_hex.trim(), 16)
            .map_err(|e| RpcSyncError::BadResponse(format!("bad chunk len {len_hex}: {e}")))?;
        if len == 0 {
            break;
        }
        if rest.len() < len {
            return Err(RpcSyncError::BadResponse("truncated chunk".into()));
        }
        out.push_str(&rest[..len]);
        s = rest[len..].strip_prefix("\r\n").unwrap_or(&rest[len..]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::book::SwarmBook;
    use crate::membrane::{SinkPolicy, SwarmMembrane};
    use crate::poh::{seed_of, sha256_bytes, verify_segments_parallel, PohClock, MAX_SEGMENT};
    use swarmclock_membrane::lattice::{Actor, Compartments, Conf, Holds, Integ};
    use tokio::net::TcpListener;

    fn test_state(drive: ClockDrive) -> Arc<Mutex<SwarmState>> {
        let policy = SinkPolicy {
            sink_class: "driver_test".into(),
            sink_actor: Actor::Agent,
            sink_granted: Conf::C2Branch,
            sink_holds: Holds::Named(Compartments::of(["alpha"])),
            sink_min_integrity: Integ::T1Observed,
            offered: vec![],
            lease: vec![],
            rules: vec![],
            policy_ref: "driver/v1".into(),
            policy_epoch: 1,
        };
        Arc::new(Mutex::new(SwarmState {
            clock: PohClock::new(seed_of("driver-test"), 100).unwrap().with_drive(drive),
            book: SwarmBook::new(),
            membrane: SwarmMembrane::new(policy, 16),
        }))
    }

    #[tokio::test]
    async fn clock_driver_on_station_beat_and_paced_modes_advance_and_verify() {
        // 1. OnStationBeat: 0% CPU at rest, advances strictly on beat + anchor events
        let st = test_state(ClockDrive::OnStationBeat);
        let drv = ClockDriver::spawn(st.clone(), ClockDrive::OnStationBeat);
        let h = drv.handle();

        h.send_beat(
            MusicBeat { beat_count: 1, house_ms: 1_795_817_000_000, unc_ms_tenths: 12 },
            sha256_bytes(b"beat-cause-1").to_vec(),
        )
        .unwrap();
        h.send_cause(sha256_bytes(b"plain-cause-2").to_vec()).unwrap();
        h.send_solana_anchor(SolanaSlotAnchor {
            slot: 459_000_001,
            blockhash: sha256_bytes(b"slot-bh-1"),
        })
        .unwrap();

        tokio::time::sleep(Duration::from_millis(20)).await;
        let processed = drv.stop().await;
        assert_eq!(processed, 3);
        {
            let mut guard = st.lock().unwrap();
            assert_eq!(guard.clock.count(), 3);
            assert_eq!(guard.clock.last_music().unwrap().beat_count, 1);
            assert_eq!(guard.clock.last_solana().unwrap().slot, 459_000_001);
            guard.clock.seal_tick();
            let rep = verify_segments_parallel(&guard.clock.segments(), 2, MAX_SEGMENT).unwrap();
            assert_eq!(rep.total_mixins, 3);
        }

        // 2. Paced mode: seals ticks cooperatively and stops cleanly
        let st2 = test_state(ClockDrive::Paced { tick_ms: 10 });
        let drv2 = ClockDriver::spawn(st2.clone(), ClockDrive::Paced { tick_ms: 10 });
        tokio::time::sleep(Duration::from_millis(45)).await;
        let ticks = drv2.stop().await;
        assert!(ticks >= 2, "paced driver should advance at least 2 ticks, got {ticks}");
        assert!(st2.lock().unwrap().clock.tick() >= 2);
    }

    #[tokio::test]
    async fn solana_clock_sync_reads_live_json_rpc_and_anchors_poh() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_hash = Hash::new_from_array([0x42; 32]);
        let expected_b58 = expected_hash.to_string();
        let body = format!(
            r#"{{"jsonrpc":"2.0","result":{{"context":{{"slot":459123456}},"value":{{"blockhash":"{}","lastValidBlockHeight":400000000}}}},"id":1}}"#,
            expected_b58
        );

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let sync = SolanaClockSync::new(&format!("http://{addr}")).unwrap();
        let st = test_state(ClockDrive::OnCause);
        let (anchor, receipt) = sync.anchor_into(&st).await.unwrap();
        srv.await.unwrap();

        assert_eq!(anchor.slot, 459_123_456);
        assert_eq!(anchor.blockhash, [0x42; 32]);
        assert_eq!(receipt.count, 1);
        assert_eq!(st.lock().unwrap().clock.last_solana(), Some(anchor));
    }
}
