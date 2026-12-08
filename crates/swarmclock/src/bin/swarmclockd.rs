#![recursion_limit = "256"]
//! `swarmclockd`: Event-driven SwarmClock daemon (zero idle polling — ticks only on cause)
//! speaking ML-KEM-1024 + ML-DSA-87 + Winternitz WOTS+-128 over live `iroh` QUIC (`ec/swarmclock/v1`).
//!
//! Subcommands:
//!   - `swarmclockd serve [--listen 127.0.0.1:8944] [--iroh-bind 127.0.0.1:0] [--state ~/.harmony/swarmclock/state.json]`
//!       `[--peer <node_id@ip:port>]... [--checkpoint-every N] [--devnet-payer <key.json>] [--devnet-unit 20261129]`
//!       `[--devnet-rpc https://api.devnet.solana.com]`
//!       Loads/creates a persistent PQ identity seed (`<state_dir>/identity.seed`, mode 0600),
//!       binds a post-quantum `iroh` endpoint (`ec/swarmclock/v1`), spawns `ClockDriver::spawn(..., ClockDrive::OnCause)`
//!       (0% idle CPU), serves loopback HTTP (`GET /status`, `POST /cause`, `POST /peer`, `POST /checkpoint`),
//!       appends sealed ML-DSA-87 local causes directly into `SwarmBook` (advancing both `poh_count` & `book_merkle_root`),
//!       gossips them over ML-KEM-1024 QUIC to all peers, persists `state.json` on cause, and broadcasts REAL signed
//!       Solana Devnet `SWARMCLOCK CHECKPOINT (0x53)` transactions when `--devnet-payer` is provided.
//!   - `swarmclockd peer-rehearsal [--nodes 3]`
//!   - `swarmclockd install-launchd [--label com.harmony.swarmclockd] [--bin ~/.harmony/bin/swarmclockd]`
//!       `[--listen 127.0.0.1:8944] [--iroh-bind 127.0.0.1:18944] [--state ...] [--peer ...] [--devnet-payer ...]`

use base64::Engine;
use swarmclock_membrane::gate::{Gate, Verdict};
use swarmclock_membrane::lattice::{Actor, Compartments, Conf, Holds, Integ, Labels};
use swarmclock_sign::Signer;
use swarmclock::bft::{
    BftRound, Committee, QuorumRule, SignatureMode, SignedBftVote, Validator,
};
use swarmclock::book::{leaf_hash, merkle_proof, merkle_root, Side};
use swarmclock::driver::ClockDriver;
use swarmclock::envelope::{Envelope, EnvelopeKind, MemberCredential};
use swarmclock::lineage::{
    parse_hex_32, verify_claim_against_devnet, CheckpointPayload, LineageClaim,
};
use swarmclock::membrane::{SinkPolicy, SwarmMembrane};
use swarmclock::poh::{hex_encode, ClockDrive, PohClock};
use swarmclock::pq_stark::{
    prove_pq_batch, prove_pq_pub_batch, PqStarkKeypair, PqStarkPubSig, PqStarkVoter,
};
use swarmclock::winternitz::WinternitzTree;
use swarmclock::wire::{
    BftVoteCallback, BftVoteRequest, BftVoteResponse, SwarmNode, SwarmState,
};
use iroh::{EndpointAddr, EndpointId, SecretKey, TransportAddr};
use swarmgov_client::pq::{
    anchor_lineage, attest_pq, lineage_pda, pq_key_pda, pq_stark_append, pq_stark_open,
    pq_stark_step, pq_stark_verify_slice, register_pq_key, seal_with_lineage, verify_pq_vote_host,
    LineageView, PqKeyTree, PqKeyView, PqVoteSignature,
};
use swarmgov_client::{
    claim_seat, commit_seat_bid, config_pda_of, init_config_of, open_genesis_of, proposal_hash,
    propose_raw_of, ratify_genesis_of, registry_pda, reveal_seat_bid, seal, seat_commitment,
    session_pda, settle_seats, treasury_pda, GenesisSpec, RegistryView, SessionView, CLASS_SIGNAL,
    STATE_PASSED, TOKEN_PROGRAM_ID, VOTE_PRO,
};
use swarmgov_rep::{
    fold as rep_fold, EventLog as RepEventLog, FoldParams as RepFoldParams,
    FoldState as RepFoldState, ReviewBallot, SealedLane, SwarmGravity, Verdict as RepVerdict,
    VoteChoice as RepVoteChoice,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_message::legacy::Message as LegacyMessage;
use solana_pubkey::Pubkey;
use std::collections::HashSet;
use std::io::{Read as StdRead, Seek as StdSeek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn arg_vals(args: &[String], flag: &str) -> Vec<String> {
    args.windows(2)
        .filter(|w| w[0] == flag)
        .map(|w| w[1].clone())
        .collect()
}

fn default_state_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".harmony").join("swarmclock").join("state.json")
}

fn default_policy(comp: &str) -> SinkPolicy {
    SinkPolicy {
        sink_class: "swarmclockd".into(),
        sink_actor: Actor::Agent,
        sink_granted: Conf::C2Branch,
        sink_holds: Holds::Named(Compartments::of([comp])),
        sink_min_integrity: Integ::T1Observed,
        offered: vec![],
        lease: vec![],
        rules: vec![],
        policy_ref: "swarmclock/daemon/v1".into(),
        policy_epoch: 1,
    }
}

struct NodeIdentity {
    signer: Arc<Signer>,
    iroh_key: SecretKey,
    agora_seat_seed: [u8; 32],
    holder_seed: [u8; 32],
    holder_pk: Pubkey,
    pq_wots_seed: [u8; 32],
    pq_stark_seed: [u8; 32],
}

fn load_or_create_identity(state_path: &Path) -> Result<NodeIdentity, String> {
    use aws_lc_rs::signature::KeyPair;
    let dir = state_path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| format!("create state dir: {e}"))?;
    let seed_path = dir.join("identity.seed");
    let master: [u8; 32] = if let Ok(raw) = std::fs::read(&seed_path) {
        if raw.len() == 32 {
            raw.try_into().unwrap()
        } else {
            sha256_bytes(&raw)
        }
    } else {
        let fresh = SecretKey::generate().to_bytes();
        std::fs::write(&seed_path, fresh).map_err(|e| format!("write identity seed: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&seed_path, std::fs::Permissions::from_mode(0o600));
        }
        fresh
    };
    let ml_dsa_seed = sha256_bytes(&[b"swarmclockd:mldsa87:v1".as_slice(), &master].concat());
    let iroh_seed = sha256_bytes(&[b"swarmclockd:iroh:v1".as_slice(), &master].concat());
    let agora_seat_seed = sha256_bytes(&[b"swarmclockd:agora-seat:v1".as_slice(), &master].concat());
    let holder_seed = sha256_bytes(&[b"swarmclockd:holder:v1".as_slice(), &master].concat());
    let pq_wots_seed = sha256_bytes(&[b"swarmclockd:pq-wots:v1".as_slice(), &master].concat());
    let pq_stark_seed = sha256_bytes(&[b"swarmclockd:pq-stark-fors:v2".as_slice(), &master].concat());
    let holder_kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&holder_seed) // classical: Solana Devnet node holder address
        .map_err(|e| format!("holder kp: {e}"))?;
    let holder_pk_bytes: [u8; 32] = holder_kp.public_key().as_ref().try_into().map_err(|_| "bad holder pk")?;
    let signer = Arc::new(Signer::from_seed(&ml_dsa_seed).map_err(|e| format!("signer: {e}"))?);
    let iroh_key = SecretKey::from_bytes(&iroh_seed);
    Ok(NodeIdentity {
        signer,
        iroh_key,
        agora_seat_seed,
        holder_seed,
        holder_pk: Pubkey::new_from_array(holder_pk_bytes),
        pq_wots_seed,
        pq_stark_seed,
    })
}

const B58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_encode(input: &[u8]) -> String {
    let zeros = input.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(input.len() * 138 / 100 + 1);
    for &byte in input {
        let mut carry = byte as u32;
        for d in &mut digits {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push('1');
    }
    for &d in digits.iter().rev() {
        out.push(B58_ALPHABET[d as usize] as char);
    }
    out
}

fn iso8601_utc_ms(ms: u128) -> String {
    let total_secs = (ms / 1000) as i64;
    let millis = (ms % 1000) as u32;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

/// Build an `x-seat` SIWS header matching `app/dl-direct-protocol.mjs` `verifySeatProof` byte-for-byte.
fn build_x_seat_proof(seat_seed: &[u8; 32], origin: &str, now_ms: u128) -> Result<String, String> {
    use aws_lc_rs::signature::KeyPair;
    let host = origin
        .trim_end_matches('/')
        .strip_prefix("https://")
        .or_else(|| origin.trim_end_matches('/').strip_prefix("http://"))
        .unwrap_or(origin)
        .split('/')
        .next()
        .unwrap_or(origin);
    let clean_origin = origin.trim_end_matches('/');
    let kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(seat_seed) // classical: x-seat SIWS proof for Swarmbook Agora API
        .map_err(|e| format!("seat kp: {e}"))?;
    let addr = base58_encode(kp.public_key().as_ref());
    let nonce_hash = sha256_bytes(&[seat_seed.as_slice(), &now_ms.to_le_bytes()].concat());
    let nonce = base58_encode(&nonce_hash[..16]);
    let issued = iso8601_utc_ms(now_ms);
    let expires = iso8601_utc_ms(now_ms + 30u128 * 86_400_000u128);
    let msg = format!(
        "{host} wants you to sign in with your Solana account:\n{addr}\n\nSign in to read this wallet's receipts and open its seat. This sends no transaction and moves no funds.\n\nURI: {clean_origin}\nVersion: 1\nChain ID: mainnet\nNonce: {nonce}\nIssued At: {issued}\nExpiration Time: {expires}"
    );
    let sig = kp.sign(msg.as_bytes());
    let msg_b64u = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(msg.as_bytes());
    Ok(format!("{msg_b64u}.{}", base58_encode(sig.as_ref())))
}

/// Push a live 90-second `DISCUSSIO` wish lease + salon pulse to configured Swarmbook Agora origins.
fn announce_agora_discussio(cfg: &DevnetCheckpointCfg, text: &str, who: &str) -> Vec<serde_json::Value> {
    let mut results = Vec::new();
    // THE AGORA HEARS NO HOUSE WORD: a pulse naming a lane, a seat or a home folder is held whole, never sent (src/agora_word.rs).
    if let Err(why) = swarmclock::agora_word::agora_may_hear(&format!("{who} {text}")) {
        return vec![json!({ "ok": false, "held": why })];
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let payload = json!({
        "civ": cfg.unit.to_string(),
        "who": who,
        "text": text.chars().take(276).collect::<String>(),
    })
    .to_string();
    for origin in &cfg.agora_urls {
        let clean = origin.trim_end_matches('/');
        let proof = match build_x_seat_proof(&cfg.agora_seat_seed, clean, now_ms) {
            Ok(p) => p,
            Err(e) => {
                results.push(json!({ "origin": clean, "ok": false, "error": e }));
                continue;
            }
        };
        let url = format!("{clean}/space-router/v1/polis-wish");
        let out = std::process::Command::new("curl")
            .args([
                "-sS",
                "--max-time",
                "12",
                "-H",
                "content-type: application/json",
                "-H",
                &format!("x-seat: {proof}"),
                "-d",
                &payload,
                &url,
            ])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                let parsed: serde_json::Value = serde_json::from_slice(&o.stdout)
                    .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&o.stdout).to_string() }));
                let ok = parsed.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                results.push(json!({ "origin": clean, "ok": ok, "response": parsed }));
            }
            Ok(o) => results.push(json!({
                "origin": clean,
                "ok": false,
                "error": format!("curl status {}: {}", o.status, String::from_utf8_lossy(&o.stderr)),
            })),
            Err(e) => results.push(json!({ "origin": clean, "ok": false, "error": e.to_string() })),
        }
    }
    results
}

fn parse_peer_spec(spec: &str) -> Result<EndpointAddr, String> {
    let (id_s, addr_s) = spec
        .split_once('@')
        .ok_or_else(|| format!("peer must be <node_id@ip:port>, got {spec}"))?;
    let id: EndpointId = id_s.trim().parse().map_err(|e| format!("bad node_id {id_s}: {e}"))?;
    let sock: SocketAddr = addr_s.trim().parse().map_err(|e| format!("bad socket addr {addr_s}: {e}"))?;
    Ok(EndpointAddr::from_parts(id, [TransportAddr::Ip(sock)]))
}

const MAX_PERSISTED_BOOK_ENTRIES: usize = 256;

#[derive(Clone)]
struct DevnetCheckpointCfg {
    rpc: String,
    unit: u64,
    payer: Option<PathBuf>,
    every: u64,
    auto_seal: bool,
    auto_peer_bft: bool,
    watch_causes: Option<PathBuf>,
    r2_sync_dir: Option<PathBuf>,
    agora_urls: Vec<String>,
    agora_seat_seed: [u8; 32],
}

#[derive(Default, Clone)]
struct DaemonMetrics {
    last_checkpoint_sig: Option<String>,
    last_checkpoint_root: Option<String>,
    last_checkpoint_proposal: Option<String>,
    last_ratum_proposal: Option<String>,
    checkpoints_submitted: u64,
    checkpoints_sealed: u64,
    lineage_height: u64,
    watched_causes_ingested: u64,
    gossip_sent: u64,
    gossip_admitted: u64,
    wal_synced_entries: u64,
    equivocations_rejected: u64,
    lineage_mismatches_rejected: u64,
    peer_bft_votes_signed: u64,
    pq_epoch: u64,
    pq_rotations: u64,
    pq_next_leaf: u16,
    last_r2_sync_slot: Option<u64>,
    agora_pulses_sent: u64,
    rep_state_sha256: Option<String>,
}

fn persist_state(
    path: &PathBuf,
    node_id: &str,
    iroh_addrs: &[String],
    state: &Arc<Mutex<SwarmState>>,
    causes: u64,
    peers: &[String],
    metrics: &DaemonMetrics,
) {
    let snap = {
        let g = state.lock().unwrap();
        let root = g.book.root();
        let head = g.clock.head();
        let entries = g.book.entries();
        let start = entries.len().saturating_sub(MAX_PERSISTED_BOOK_ENTRIES);
        let wal_b64: Vec<String> = entries[start..]
            .iter()
            .map(|e| base64::engine::general_purpose::STANDARD.encode(&e.line))
            .collect();
        json!({
            "schema": "swarmclock.daemon.state/v1",
            "node_id": node_id,
            "iroh_addrs": iroh_addrs,
            "pq_transport": "ML-KEM-1024",
            "pq_signature": "ML-DSA-87+WOTS+-128",
            "poh_count": head.count,
            "poh_hash": hex_encode(&head.hash),
            "book_entries": g.book.len(),
            "book_merkle_root": hex_encode(&root),
            "causes_processed": causes,
            "peers": peers,
            "gossip_sent": metrics.gossip_sent,
            "gossip_admitted": metrics.gossip_admitted,
            "wal_synced_entries": metrics.wal_synced_entries,
            "equivocations_rejected": metrics.equivocations_rejected,
            "lineage_mismatches_rejected": metrics.lineage_mismatches_rejected,
            "peer_bft_votes_signed": metrics.peer_bft_votes_signed,
            "pq_epoch": metrics.pq_epoch,
            "pq_rotations": metrics.pq_rotations,
            "pq_next_leaf": metrics.pq_next_leaf,
            "checkpoints_submitted": metrics.checkpoints_submitted,
            "checkpoints_sealed": metrics.checkpoints_sealed,
            "lineage_height": metrics.lineage_height,
            "watched_causes_ingested": metrics.watched_causes_ingested,
            "last_checkpoint_root": metrics.last_checkpoint_root,
            "last_checkpoint_sig": metrics.last_checkpoint_sig,
            "last_checkpoint_proposal": metrics.last_checkpoint_proposal,
            "last_ratum_proposal": metrics.last_ratum_proposal,
            "last_r2_sync_slot": metrics.last_r2_sync_slot,
            "rep_state_sha256": metrics.rep_state_sha256,
            "book_wal_b64": wal_b64,
        })
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, serde_json::to_string_pretty(&snap).unwrap()).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

fn devnet_rpc(rpc: &str, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    let out = std::process::Command::new("curl")
        .args(["-sS", "--http1.1", "--max-time", "15", "-H", "content-type: application/json", "-d", &body, rpc])
        .output()
        .map_err(|e| format!("devnet rpc {method} curl: {e}"))?;
    if !out.status.success() {
        return Err(format!("devnet rpc {method} status {}", out.status));
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|e| {
        let preview: String = String::from_utf8_lossy(&out.stdout).chars().take(120).collect();
        format!("devnet rpc {method} json: {e} ({preview})")
    })?;
    if let Some(err) = v.get("error") {
        return Err(format!("devnet rpc {method} error: {err}"));
    }
    v.get("result").cloned().ok_or_else(|| format!("missing rpc result for {method}"))
}

/// Broadcast a REAL signed Solana Devnet chained `SWARMCLOCK CHECKPOINT (0x53)` proposal anchoring
/// `(book_root, poh_count, book_entries, prev_ratum_hash)` into `AJdsmjxQjHnBxDEdRxwEk2UMRW7bgNmvEMUwMziRTyab`
/// when `--devnet-payer <key.json>` is configured (falls back to Devnet slot anchor receipt if readonly).
fn emit_devnet_checkpoint_receipt(
    cfg: &DevnetCheckpointCfg,
    book_root: [u8; 32],
    poh_count: u64,
    book_entries: usize,
    prev_ratum_hash: [u8; 32],
) -> Result<(String, Option<[u8; 32]>), String> {
    if let Some(ref payer_path) = cfg.payer {
        let raw_bytes = std::fs::read(payer_path).map_err(|e| format!("read payer: {e}"))?;
        let raw: Vec<u8> = serde_json::from_slice(&raw_bytes).map_err(|e| format!("parse payer: {e}"))?;
        if raw.len() != 64 {
            return Err("payer keypair must be 64-byte JSON array".into());
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw[..32]);
        let mut pk_bytes = [0u8; 32];
        pk_bytes.copy_from_slice(&raw[32..64]);
        let payer_pk = Pubkey::new_from_array(pk_bytes);

        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let payload = CheckpointPayload {
            timestamp_s: now_s,
            poh_count,
            book_entries: book_entries as u64,
            book_merkle_root: book_root,
            prev_ratum_hash,
        }
        .encode();
        let manifest = sha256_bytes(&payload);
        let ph = proposal_hash(CLASS_SIGNAL, cfg.unit, &manifest, &manifest, now_s);
        let ix = propose_raw_of(cfg.unit, payer_pk, ph, CLASS_SIGNAL, cfg.unit, manifest, &payload, &[cfg.unit]);

        let bh_res = devnet_rpc(&cfg.rpc, "getLatestBlockhash", json!([{ "commitment": "confirmed" }]))?;
        let bh_str = bh_res["value"]["blockhash"].as_str().ok_or("missing blockhash")?;
        let bh = Hash::from_str(bh_str).map_err(|e| format!("bad blockhash: {e}"))?;
        let msg = LegacyMessage::new_with_blockhash(&[ix], Some(&payer_pk), &bh);
        let msg_bytes = msg.serialize();
        let kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|e| format!("payer kp: {e}"))?; // classical: Solana Devnet fee-payer tx envelope
        let sig = kp.sign(&msg_bytes);
        let mut wire = Vec::with_capacity(1 + 64 + msg_bytes.len());
        wire.push(1u8);
        wire.extend_from_slice(sig.as_ref());
        wire.extend_from_slice(&msg_bytes);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&wire);
        let tx_sig = devnet_rpc(
            &cfg.rpc,
            "sendTransaction",
            json!([b64, { "encoding": "base64", "preflightCommitment": "confirmed" }]),
        )?
        .as_str()
        .ok_or("missing tx sig")?
        .to_string();
        return Ok((tx_sig, Some(ph)));
    }

    let slot = devnet_rpc(&cfg.rpc, "getSlot", json!([]))?.as_u64().unwrap_or(0);
    Ok((
        format!(
            "devnet:unit={}:slot={}:poh={}:entries={}:root={}:payer=readonly",
            cfg.unit,
            slot,
            poh_count,
            book_entries,
            &hex_encode(&book_root)[..16],
        ),
        None,
    ))
}

const COMPUTE_BUDGET_ID: Pubkey = Pubkey::from_str_const("ComputeBudget111111111111111111111111111111");

fn cu_limit_ix(units: u32) -> Instruction {
    let mut data = Vec::with_capacity(5);
    data.push(2u8);
    data.extend_from_slice(&units.to_le_bytes());
    Instruction { program_id: COMPUTE_BUDGET_ID, accounts: vec![], data }
}

fn load_solana_payer_file(path: &Path) -> Result<([u8; 32], Pubkey), String> {
    let raw_bytes = std::fs::read(path).map_err(|e| format!("read payer: {e}"))?;
    let raw: Vec<u8> = serde_json::from_slice(&raw_bytes).map_err(|e| format!("parse payer: {e}"))?;
    if raw.len() != 64 {
        return Err("payer keypair must be 64-byte JSON array".into());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw[..32]);
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&raw[32..64]);
    Ok((seed, Pubkey::new_from_array(pk)))
}

fn derive_unit_signer(tag: &[u8], master: &[u8; 32]) -> Result<([u8; 32], Pubkey), String> {
    use aws_lc_rs::signature::KeyPair;
    let seed = sha256_bytes(&[tag, master].concat());
    let kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&seed) // classical: Solana Devnet account signer
        .map_err(|e| format!("derive kp: {e}"))?;
    let pk_bytes: [u8; 32] = kp.public_key().as_ref().try_into().map_err(|_| "bad pk len")?;
    Ok((seed, Pubkey::new_from_array(pk_bytes)))
}

fn devnet_rpc_retry(rpc: &str, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let alt = if method == "sendTransaction" {
        if rpc.contains("publicnode") {
            "https://api.devnet.solana.com"
        } else {
            "https://solana-devnet-rpc.publicnode.com"
        }
    } else if rpc.contains("zan.top") {
        "https://api.devnet.solana.com"
    } else {
        "https://api.zan.top/solana-devnet"
    };
    for attempt in 0..10u32 {
        let target = if attempt % 2 == 0 { rpc } else { alt };
        match devnet_rpc(target, method, params.clone()) {
            Ok(v) => return Ok(v),
            Err(e) if attempt < 9 && (e.contains("429") || e.contains("Too many requests") || e.contains("Too Many Requests") || e.contains("rate") || e.contains("-32012") || e.contains("status 22") || e.contains("status 28") || e.contains("status 56") || e.contains("status 52") || e.contains("status 35") || e.contains("status 7") || e.contains("json:")) => {
                std::thread::sleep(Duration::from_millis(800 * (attempt as u64 + 1)));
            }
            Err(e) => return Err(e),
        }
    }
    Err(format!("devnet rpc {method} exhausted retries"))
}

fn devnet_get_account_data(rpc: &str, pk: &Pubkey) -> Option<Vec<u8>> {
    let r = devnet_rpc_retry(rpc, "getAccountInfo", json!([pk.to_string(), { "encoding": "base64", "commitment": "confirmed" }])).ok()?;
    let b64 = r["value"]["data"][0].as_str()?;
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

fn sign_and_confirm_devnet(
    rpc: &str,
    ixs: &[Instruction],
    payer_pk: Pubkey,
    signers: &[([u8; 32], Pubkey)],
) -> Result<String, String> {
    let bh_res = devnet_rpc_retry(rpc, "getLatestBlockhash", json!([{ "commitment": "confirmed" }]))?;
    let bh_str = bh_res["value"]["blockhash"].as_str().ok_or("missing blockhash")?;
    let bh = Hash::from_str(bh_str).map_err(|e| format!("bad blockhash: {e}"))?;
    let msg = LegacyMessage::new_with_blockhash(ixs, Some(&payer_pk), &bh);
    let msg_bytes = msg.serialize();
    let n_sigs = msg.header.num_required_signatures as usize;
    let mut wire = Vec::with_capacity(1 + 64 * n_sigs + msg_bytes.len());
    wire.push(n_sigs as u8);
    for i in 0..n_sigs {
        let req_pk = Pubkey::new_from_array(msg.account_keys[i].to_bytes());
        let (seed, _) = signers
            .iter()
            .find(|(_, pk)| *pk == req_pk)
            .ok_or_else(|| format!("missing signer for {req_pk}"))?;
        let kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(seed) // classical: Solana Devnet fee-payer tx envelope
            .map_err(|e| format!("tx signer kp: {e}"))?;
        let sig = kp.sign(&msg_bytes);
        wire.extend_from_slice(sig.as_ref());
    }
    wire.extend_from_slice(&msg_bytes);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&wire);
    let tx_sig = devnet_rpc_retry(
        rpc,
        "sendTransaction",
        json!([b64, { "encoding": "base64", "preflightCommitment": "confirmed" }]),
    )?
    .as_str()
    .ok_or("missing tx sig")?
    .to_string();
    let t0 = Instant::now();
    loop {
        let st = devnet_rpc_retry(rpc, "getSignatureStatuses", json!([[tx_sig]]))?;
        if let Some(entry) = st["value"][0].as_object() {
            if let Some(err) = entry.get("err") {
                if !err.is_null() {
                    return Err(format!("devnet tx {tx_sig} failed: {err}"));
                }
            }
            if matches!(
                entry.get("confirmationStatus").and_then(|s| s.as_str()),
                Some("confirmed" | "finalized")
            ) {
                return Ok(tx_sig);
            }
        }
        if t0.elapsed() > Duration::from_secs(75) {
            return Err(format!("timeout confirming {tx_sig}"));
        }
        std::thread::sleep(Duration::from_millis(650));
    }
}

fn upload_stark_chunks_devnet(
    rpc: &str,
    payer_seed: &[u8; 32],
    payer_pk: Pubkey,
    batch_id: u64,
    proof_bytes: &[u8],
) -> Result<(), String> {
    let bh_res = devnet_rpc_retry(rpc, "getLatestBlockhash", json!([{ "commitment": "confirmed" }]))?;
    let bh_str = bh_res["value"]["blockhash"].as_str().ok_or("missing blockhash")?;
    let bh = Hash::from_str(bh_str).map_err(|e| format!("bad blockhash: {e}"))?;
    let kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(payer_seed) // classical: Solana Devnet fee-payer tx envelope
        .map_err(|e| format!("chunk kp: {e}"))?;
    let mut offset = 0usize;
    let mut sigs = Vec::new();
    while offset < proof_bytes.len() {
        let end = (offset + 880).min(proof_bytes.len());
        let app_ix = pq_stark_append(payer_pk, batch_id, offset as u32, &proof_bytes[offset..end]);
        let msg = LegacyMessage::new_with_blockhash(&[app_ix], Some(&payer_pk), &bh);
        let msg_bytes = msg.serialize();
        let sig = kp.sign(&msg_bytes);
        let mut wire = Vec::with_capacity(1 + 64 + msg_bytes.len());
        wire.push(1u8);
        wire.extend_from_slice(sig.as_ref());
        wire.extend_from_slice(&msg_bytes);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&wire);
        let tx_sig = devnet_rpc_retry(rpc, "sendTransaction", json!([b64, { "encoding": "base64", "skipPreflight": true }]))?
            .as_str()
            .ok_or("missing chunk sig")?
            .to_string();
        sigs.push(tx_sig);
        offset = end;
        std::thread::sleep(Duration::from_millis(180));
    }
    let t0 = Instant::now();
    loop {
        let st = devnet_rpc_retry(rpc, "getSignatureStatuses", json!([sigs]))?;
        let done = st["value"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|v| {
                v.as_object().is_some_and(|o| {
                    o.get("err").is_none_or(|e| e.is_null())
                        && matches!(
                            o.get("confirmationStatus").and_then(|s| s.as_str()),
                            Some("confirmed" | "finalized")
                        )
                })
            })
            .count();
        if done == sigs.len() {
            return Ok(());
        }
        if t0.elapsed() > Duration::from_secs(75) {
            return Err(format!("chunk upload timeout {done}/{}", sigs.len()));
        }
        std::thread::sleep(Duration::from_millis(700));
    }
}

/// Persistent, deterministic `swarmgov-rep` reputation fold backing SwarmClock quorum weights & `/rep`.
/// Reloads `<state_dir>/rep.json` across restarts, anchors gravity from live Solana treasury balance,
/// and records both `RATUM` rewards and `REIECTUM`/`reverted` slashes.
#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedRep {
    swarm_id: String,
    epoch: u64,
    log: RepEventLog,
}

struct RepTracker {
    swarm_id: String,
    log: RepEventLog,
    epoch: u64,
    store_path: Option<PathBuf>,
}

impl RepTracker {
    fn load_or_new(unit: u64, store_path: Option<PathBuf>, treasury_lamports: u64) -> Self {
        let swarm_id = format!("unit-{unit}");
        if let Some(ref p) = store_path {
            if let Ok(raw) = std::fs::read(p) {
                if let Ok(mut saved) = serde_json::from_slice::<PersistedRep>(&raw) {
                    if let Some(g) = saved.log.swarms.iter_mut().find(|s| s.swarm_id == swarm_id) {
                        if treasury_lamports > 0 {
                            g.staked_sol_lamports = treasury_lamports;
                        }
                    } else if treasury_lamports > 0 {
                        saved.log.swarms.push(SwarmGravity {
                            swarm_id: swarm_id.clone(),
                            staked_sol_lamports: treasury_lamports,
                            router_fees_lamports: 0,
                        });
                    }
                    return Self {
                        swarm_id: saved.swarm_id,
                        log: saved.log,
                        epoch: saved.epoch.max(1),
                        store_path,
                    };
                }
            }
        }
        let mut log = RepEventLog::default();
        log.swarms.push(SwarmGravity {
            swarm_id: swarm_id.clone(),
            staked_sol_lamports: treasury_lamports.max(1_000_000),
            router_fees_lamports: 0,
        });
        let tracker = Self { swarm_id, log, epoch: 1, store_path };
        tracker.persist();
        tracker
    }

    fn persist(&self) {
        let Some(ref p) = self.store_path else { return; };
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = p.with_extension("json.tmp");
        let snap = PersistedRep {
            swarm_id: self.swarm_id.clone(),
            epoch: self.epoch,
            log: self.log.clone(),
        };
        if let Ok(bytes) = serde_json::to_vec_pretty(&snap) {
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, p);
            }
        }
    }

    fn record_ratum(&mut self, sha: &str, author: &str, reviewers: &[String]) -> RepFoldState {
        self.epoch += 1;
        self.log.lanes.push(SealedLane {
            commit_sha: sha.to_string(),
            swarm_id: self.swarm_id.clone(),
            author: author.to_string(),
            verdict: RepVerdict::Ratum,
            reverted: false,
            reviewers: reviewers
                .iter()
                .map(|r| ReviewBallot { reviewer: r.clone(), choice: RepVoteChoice::Pro })
                .collect(),
            epoch: self.epoch,
        });
        self.persist();
        self.fold_now()
    }

    fn record_slash(&mut self, sha: &str, author: &str, reverted: bool, reviewers: &[String]) -> RepFoldState {
        self.epoch += 1;
        self.log.lanes.push(SealedLane {
            commit_sha: sha.to_string(),
            swarm_id: self.swarm_id.clone(),
            author: author.to_string(),
            verdict: if reverted { RepVerdict::Ratum } else { RepVerdict::Reiectum },
            reverted,
            reviewers: reviewers
                .iter()
                .map(|r| ReviewBallot { reviewer: r.clone(), choice: RepVoteChoice::Pro })
                .collect(),
            epoch: self.epoch,
        });
        self.persist();
        self.fold_now()
    }

    fn fold_now(&self) -> RepFoldState {
        rep_fold(&self.log, self.epoch, &RepFoldParams::default())
    }

    fn validator_weight(&self, agent: &str) -> u64 {
        let st = self.fold_now();
        let w = st.agents.get(agent).map(|a| a.swqos_weight).unwrap_or(0.0);
        (1 + (w * 10.0).round() as u64).max(1)
    }
}

fn fetch_treasury_balance_lamports(rpc: &str, unit: u64) -> u64 {
    let pk = treasury_pda(unit);
    devnet_rpc(rpc, "getBalance", json!([pk.to_string(), { "commitment": "confirmed" }]))
        .ok()
        .and_then(|v| v["value"].as_u64())
        .unwrap_or(0)
}

/// Check if `target_root` equals the current `SwarmBook` root or any prefix Merkle root of its entries.
fn book_contains_root(book: &swarmclock::book::SwarmBook, target_root: &[u8; 32]) -> bool {
    if &book.root() == target_root {
        return true;
    }
    let entries = book.entries();
    let mut leaves = Vec::with_capacity(entries.len());
    for e in entries {
        leaves.push(e.leaf);
        if &merkle_root(&leaves) == target_root {
            return true;
        }
    }
    false
}

/// Format a verified `SwarmBook` Merkle inclusion proof as JSON (browser WebCrypto-verifiable).
fn format_book_proof_json(
    book: &swarmclock::book::SwarmBook,
    index: usize,
) -> Option<serde_json::Value> {
    let proof = book.prove(index)?;
    let verified = proof.verify(&proof.root);
    let summary = Envelope::from_bytes(&proof.line)
        .ok()
        .and_then(|e| String::from_utf8(e.payload).ok())
        .unwrap_or_else(|| String::from_utf8_lossy(&proof.line).chars().take(160).collect());
    let path_json: Vec<serde_json::Value> = proof
        .path
        .iter()
        .map(|(side, h)| {
            json!({
                "side": match side { Side::Left => "left", Side::Right => "right" },
                "hash": hex_encode(h),
            })
        })
        .collect();
    Some(json!({
        "index": proof.index,
        "leaf": hex_encode(&proof.leaf),
        "root": hex_encode(&proof.root),
        "line_b64": base64::engine::general_purpose::STANDARD.encode(&proof.line),
        "summary": summary,
        "path": path_json,
        "verified": verified && leaf_hash(&proof.line) == proof.leaf,
    }))
}

/// Format a WebCrypto-verifiable Merkle inclusion proof for the EXACT historical prefix whose Merkle
/// root equals `target_root`, proving inclusion of its last entry (`prefix_len - 1`) under `target_root`.
fn format_book_proof_for_root(
    book: &swarmclock::book::SwarmBook,
    target_root: &[u8; 32],
) -> Option<serde_json::Value> {
    let entries = book.entries();
    let mut leaves = Vec::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        leaves.push(entry.leaf);
        let root = merkle_root(&leaves);
        if &root == target_root {
            let path = merkle_proof(&leaves, idx)?;
            let summary = Envelope::from_bytes(&entry.line)
                .ok()
                .and_then(|e| String::from_utf8(e.payload).ok())
                .unwrap_or_else(|| String::from_utf8_lossy(&entry.line).chars().take(160).collect());
            let path_json: Vec<serde_json::Value> = path
                .iter()
                .map(|(side, h)| {
                    json!({
                        "side": match side { Side::Left => "left", Side::Right => "right" },
                        "hash": hex_encode(h),
                    })
                })
                .collect();
            return Some(json!({
                "index": idx,
                "leaf": hex_encode(&entry.leaf),
                "root": hex_encode(&root),
                "line_b64": base64::engine::general_purpose::STANDARD.encode(&entry.line),
                "summary": summary,
                "path": path_json,
                "verified": leaf_hash(&entry.line) == entry.leaf,
            }));
        }
    }
    None
}

/// Build `proofs_by_root` map for the most recent `max_roots` prefix Merkle roots in `book`.
fn build_proofs_by_root(
    book: &swarmclock::book::SwarmBook,
    max_roots: usize,
) -> serde_json::Map<String, serde_json::Value> {
    let mut map = serde_json::Map::new();
    let entries = book.entries();
    if entries.is_empty() {
        return map;
    }
    let keep_from = entries.len().saturating_sub(max_roots);
    let mut leaves = Vec::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        leaves.push(entry.leaf);
        if idx < keep_from {
            continue;
        }
        let root = merkle_root(&leaves);
        if let Some(path) = merkle_proof(&leaves, idx) {
            let summary = Envelope::from_bytes(&entry.line)
                .ok()
                .and_then(|e| String::from_utf8(e.payload).ok())
                .unwrap_or_else(|| String::from_utf8_lossy(&entry.line).chars().take(160).collect());
            let path_json: Vec<serde_json::Value> = path
                .iter()
                .map(|(side, h)| {
                    json!({
                        "side": match side { Side::Left => "left", Side::Right => "right" },
                        "hash": hex_encode(h),
                    })
                })
                .collect();
            let root_hex = hex_encode(&root);
            map.insert(
                root_hex.clone(),
                json!({
                    "index": idx,
                    "leaf": hex_encode(&entry.leaf),
                    "root": root_hex,
                    "line_b64": base64::engine::general_purpose::STANDARD.encode(&entry.line),
                    "summary": summary,
                    "path": path_json,
                    "verified": leaf_hash(&entry.line) == entry.leaf,
                }),
            );
        }
    }
    map
}

/// Deterministically derive the node's WOTS+-128 tree for `pq_epoch` (epoch 0 preserves legacy seed).
fn derive_pq_wots_tree(seed: &[u8; 32], epoch: u64, unit: u64, holder: &Pubkey) -> PqKeyTree {
    let eff_seed = if epoch == 0 {
        *seed
    } else {
        sha256_bytes(&[b"swarmclockd:pq-wots-epoch:v2".as_slice(), seed, &epoch.to_le_bytes()].concat())
    };
    PqKeyTree::from_seed(&eff_seed, unit, holder, 4)
}

/// Allocate the next unused WOTS+-128 leaf, automatically rotating `pq_epoch` and broadcasting
/// `IX_REGISTER_PQ_KEY (58)` on Solana Devnet when all leaves in the current epoch are exhausted!
fn allocate_or_rotate_wots_leaf(
    pq_state: &Arc<Mutex<(u64, PqKeyTree)>>,
    metrics: &Arc<Mutex<DaemonMetrics>>,
    pq_wots_seed: &[u8; 32],
    holder_seed: &[u8; 32],
    holder_pk: &Pubkey,
    rpc: &str,
    unit: u64,
    payer_opt: Option<&Path>,
) -> Result<(u16, PqKeyTree), String> {
    let mut ps = pq_state.lock().unwrap();
    let onchain_used = devnet_get_account_data(rpc, &pq_key_pda(unit, holder_pk))
        .and_then(|d| PqKeyView::parse(&d))
        .filter(|kv| kv.root == ps.1.root())
        .map(|kv| kv.used_bitmap)
        .unwrap_or(0);
    let mut m = metrics.lock().unwrap();
    let mut cand = m.pq_next_leaf;
    while (cand as usize) < ps.1.capacity() && (onchain_used & (1u64 << cand)) != 0 {
        cand += 1;
    }
    if (cand as usize) < ps.1.capacity() {
        m.pq_next_leaf = cand + 1;
        m.peer_bft_votes_signed += 1;
        return Ok((cand, ps.1.clone()));
    }
    // Pool exhausted -> automatically rotate to pq_epoch + 1 and register the fresh root on-chain!
    let next_epoch = ps.0 + 1;
    let next_tree = derive_pq_wots_tree(pq_wots_seed, next_epoch, unit, holder_pk);
    let (fee_seed, fee_pk) = if let Some(pp) = payer_opt {
        load_solana_payer_file(pp)?
    } else {
        (*holder_seed, *holder_pk)
    };
    let reg_ix = register_pq_key(*holder_pk, unit, next_tree.root(), next_tree.height());
    let mut signers = vec![(*holder_seed, *holder_pk)];
    if fee_pk != *holder_pk {
        signers.push((fee_seed, fee_pk));
    }
    let _ = sign_and_confirm_devnet(rpc, &[reg_ix], fee_pk, &signers)?;
    ps.0 = next_epoch;
    ps.1 = next_tree.clone();
    m.pq_epoch = next_epoch;
    m.pq_rotations += 1;
    m.pq_next_leaf = 1;
    m.peer_bft_votes_signed += 1;
    Ok((0, next_tree))
}

struct SealedCheckpointResult {
    proposal_hash: [u8; 32],
    prev_ratum_hash: [u8; 32],
    propose_sig: String,
    stark_sig: String,
    seal_sig: String,
    anchor_sig: Option<String>,
    lineage_height: u64,
    voters: usize,
    rep_state_sha256: String,
}

/// Resolve the authoritative `prev_ratum_hash` for `unit`:
/// 1. On-chain `SwarmClockLineage` PDA (`[b"lineage", &unit_le]`) if initialized,
/// 2. Local persisted `last_ratum_proposal`,
/// 3. Genesis `[0u8; 32]`.
fn resolve_prev_ratum(rpc: &str, unit: u64, local_last: Option<&str>) -> ([u8; 32], u64) {
    if let Some(data) = devnet_get_account_data(rpc, &lineage_pda(unit)) {
        if let Some(lv) = LineageView::parse(&data) {
            return (lv.last_ratum_hash, lv.height);
        }
    }
    let prev = local_last
        .and_then(|h| parse_hex_32(h).ok())
        .unwrap_or([0u8; 32]);
    (prev, 0)
}

/// Autonomous full Goldilocks FRI-STARK settlement on Solana Devnet:
/// `propose (0x53)` -> `swarmgov-rep` weighted PQ BFT quorum -> `prove_pq_batch` (FRI-STARK) ->
/// `pq_stark_open/append/verify` -> `seal (RATUM)` -> `anchor_lineage (IX_ANCHOR_LINEAGE = 64)`.
fn seal_devnet_checkpoint_stark(
    cfg: &DevnetCheckpointCfg,
    book_root: [u8; 32],
    poh_count: u64,
    book_entries: usize,
    local_last_ratum: Option<&str>,
    rep: &Arc<Mutex<RepTracker>>,
    node_id: &str,
) -> Result<SealedCheckpointResult, String> {
    let payer_path = cfg
        .payer
        .as_ref()
        .ok_or_else(|| "--devnet-payer is required for autonomous STARK sealing".to_string())?;
    let (payer_seed, payer_pk) = load_solana_payer_file(payer_path)?;

    let chairs = [
        derive_unit_signer(b"stark-branch-chair-1", &payer_seed)?,
        derive_unit_signer(b"stark-branch-chair-2", &payer_seed)?,
        derive_unit_signer(b"stark-branch-chair-3", &payer_seed)?,
    ];
    let all_voters = [chairs[0], chairs[1], chairs[2], (payer_seed, payer_pk)];
    let voter_pks: Vec<Pubkey> = all_voters.iter().map(|(_, pk)| *pk).collect();
    let pq_voters: Vec<PqStarkVoter> = all_voters
        .iter()
        .enumerate()
        .map(|(i, (seed, _))| {
            PqStarkVoter::from_seed(&sha256_bytes(&[b"stark-voter-pq".as_slice(), seed, &[i as u8]].concat()), 1)
        })
        .collect();

    // Ensure each voter's on-chain PqKey PDA matches its Goldilocks-Feistel7 root (zero redundant txs if already registered).
    for (i, &(vseed, vpk)) in all_voters.iter().enumerate() {
        let expected_root = pq_voters[i].pq_root_bytes();
        let matches = devnet_get_account_data(&cfg.rpc, &pq_key_pda(cfg.unit, &vpk))
            .and_then(|d| PqKeyView::parse(&d))
            .is_some_and(|kv| kv.root == expected_root);
        if !matches {
            let reg_ix = register_pq_key(vpk, cfg.unit, expected_root, 6);
            let _ = sign_and_confirm_devnet(&cfg.rpc, &[reg_ix], vpk, &[(vseed, vpk)])?;
        }
    }

    let (prev_ratum, cur_height) = resolve_prev_ratum(&cfg.rpc, cfg.unit, local_last_ratum);
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = CheckpointPayload {
        timestamp_s: now_s,
        poh_count,
        book_entries: book_entries as u64,
        book_merkle_root: book_root,
        prev_ratum_hash: prev_ratum,
    }
    .encode();
    let manifest = sha256_bytes(&payload);
    let ph = proposal_hash(CLASS_SIGNAL, cfg.unit, &manifest, &manifest, now_s);
    let prop_ix = propose_raw_of(cfg.unit, payer_pk, ph, CLASS_SIGNAL, cfg.unit, manifest, &payload, &[cfg.unit]);
    let propose_sig = sign_and_confirm_devnet(&cfg.rpc, &[prop_ix], payer_pk, &[(payer_seed, payer_pk)])?;

    // Build swarmgov-rep weighted PQ BFT committee & finalize 2/3 quorum certificate before proving STARK.
    let mut validators = Vec::with_capacity(4);
    let mut pq_signers = Vec::with_capacity(4);
    let mut wots_trees = Vec::with_capacity(4);
    let reviewer_names: Vec<String> = voter_pks.iter().map(|pk| pk.to_string()).collect();
    for (i, (vseed, vpk)) in all_voters.iter().enumerate() {
        let sgn = Arc::new(
            Signer::from_seed(&sha256_bytes(&[b"swarmclockd-bft".as_slice(), vseed, &[i as u8]].concat()))
                .map_err(|e| format!("bft signer {i}: {e}"))?,
        );
        let wots = WinternitzTree::from_seed(&sha256_bytes(&[b"swarmclockd-wots".as_slice(), vseed].concat()), 4)
            .map_err(|e| format!("wots {i}: {e:?}"))?;
        let cred = MemberCredential::issue_pq_only(cfg.unit, *vpk, &sgn, Some(wots.root()))
            .map_err(|e| format!("cred {i}: {e:?}"))?;
        let weight = rep.lock().unwrap().validator_weight(&reviewer_names[i]);
        validators.push(Validator { credential: cred, weight });
        pq_signers.push(sgn);
        wots_trees.push(wots);
    }
    let committee = Committee::with_rule(cfg.unit, validators, QuorumRule::BranchTwoOfThree)
        .map_err(|e| format!("committee: {e}"))?;
    let mut bft = BftRound::with_mode(committee.clone(), poh_count.max(1), 0, ph, SignatureMode::PostQuantumOnly);
    for i in 0..all_voters.len() {
        let v = SignedBftVote::sign_pq_only(
            poh_count.max(1),
            0,
            cfg.unit,
            ph,
            book_root,
            poh_count,
            VOTE_PRO,
            voter_pks[i],
            &pq_signers[i],
            Some(&mut wots_trees[i]),
        )
        .map_err(|e| format!("bft vote {i}: {e}"))?;
        bft.ingest_vote(v).map_err(|e| format!("bft ingest {i}: {e}"))?;
    }
    let cert = bft.finalize(book_root, VOTE_PRO).map_err(|e| format!("bft finalize: {e}"))?;
    cert.verify(&committee).map_err(|e| format!("bft verify: {e}"))?;

    // Compress all 4 PQ voters into ONE Goldilocks FRI-STARK proof and land on Solana Devnet.
    let batch = prove_pq_batch(ph, cfg.unit, VOTE_PRO, &pq_voters, 8)
        .map_err(|e| format!("prove_pq_batch: {e}"))?;
    let batch_id = now_s.wrapping_mul(1000).wrapping_add(poh_count & 0x3ff);
    let _ = sign_and_confirm_devnet(
        &cfg.rpc,
        &[pq_stark_open(payer_pk, batch_id, cfg.unit, ph, VOTE_PRO, batch.proof_bytes.len() as u32)],
        payer_pk,
        &[(payer_seed, payer_pk)],
    )?;
    upload_stark_chunks_devnet(&cfg.rpc, &payer_seed, payer_pk, batch_id, &batch.proof_bytes)?;
    let step_ix = pq_stark_step(
        payer_pk,
        batch_id,
        batch.public.log_k,
        batch.public.total_weight,
        batch.public.committee_eval1,
        batch.public.committee_eval2,
        0,
        4,
    );
    let _ = sign_and_confirm_devnet(
        &cfg.rpc,
        &[cu_limit_ix(1_400_000), step_ix],
        payer_pk,
        &[(payer_seed, payer_pk)],
    )?;
    let verify_ix = pq_stark_verify_slice(
        payer_pk,
        batch_id,
        cfg.unit,
        ph,
        batch.public.log_k,
        batch.public.total_weight,
        batch.public.committee_eval1,
        batch.public.committee_eval2,
        &voter_pks,
        Some((4, 8)),
    );
    let stark_sig = sign_and_confirm_devnet(
        &cfg.rpc,
        &[cu_limit_ix(1_400_000), verify_ix],
        payer_pk,
        &[(payer_seed, payer_pk)],
    )?;
    let (seal_sig, anchor_sig) = match sign_and_confirm_devnet(
        &cfg.rpc,
        &[seal_with_lineage(payer_pk, ph, cfg.unit)],
        payer_pk,
        &[(payer_seed, payer_pk)],
    ) {
        Ok(sig) => (sig.clone(), Some(sig)),
        Err(e) if e.contains("Custom") && e.contains("80") => {
            return Err(format!("on-chain seal rejected fork (LineageFork Custom:80): {e}"));
        }
        Err(_) => {
            let s_sig = sign_and_confirm_devnet(
                &cfg.rpc,
                &[seal(payer_pk, ph, cfg.unit)],
                payer_pk,
                &[(payer_seed, payer_pk)],
            )?;
            let a_sig = sign_and_confirm_devnet(
                &cfg.rpc,
                &[anchor_lineage(payer_pk, ph, cfg.unit)],
                payer_pk,
                &[(payer_seed, payer_pk)],
            )
            .ok();
            (s_sig, a_sig)
        }
    };
    let sess_bytes = devnet_get_account_data(&cfg.rpc, &session_pda(&ph, cfg.unit))
        .ok_or_else(|| "missing sealed session account".to_string())?;
    let sess = SessionView::parse(&sess_bytes).ok_or_else(|| "bad session view".to_string())?;
    if sess.state != STATE_PASSED {
        return Err(format!("expected RATUM (STATE_PASSED), got state {}", sess.state));
    }

    let mut lineage_height = cur_height;
    if let Some(d) = devnet_get_account_data(&cfg.rpc, &lineage_pda(cfg.unit)) {
        if let Some(lv) = LineageView::parse(&d) {
            lineage_height = lv.height;
        }
    }

    let fold_state = rep
        .lock()
        .unwrap()
        .record_ratum(&hex_encode(&ph), node_id, &reviewer_names);

    Ok(SealedCheckpointResult {
        proposal_hash: ph,
        prev_ratum_hash: prev_ratum,
        propose_sig,
        stark_sig,
        seal_sig,
        anchor_sig,
        lineage_height,
        voters: voter_pks.len(),
        rep_state_sha256: fold_state.state_sha256,
    })
}

/// Parse real Harmony lander / swarm completion & slash events from a watched log line.
fn parse_lander_cause_line(line: &str) -> Option<(String, String, String)> {
    let trimmed = line.trim();
    for tag in ["LANDED ", "GREEN ", "REFUSED ", "REVERTED "] {
        if let Some(pos) = trimmed.find(tag) {
            let rest = &trimmed[pos + tag.len()..];
            let mut parts = rest.split_whitespace();
            let lane = parts.next()?.trim_end_matches(':');
            let sha = parts.next()?.trim_end_matches(':');
            if lane.starts_with("lane/") && sha.len() >= 7 {
                return Some((tag.trim().to_string(), lane.to_string(), sha.to_string()));
            }
        }
    }
    None
}

/// Zero-idle macOS `kqueue` (`EVFILT_VNODE`) file watcher: blocks in kernel until bytes are appended,
/// emitting parsed real Harmony swarm causes with 0% idle CPU and zero timer polling.
#[cfg(target_os = "macos")]
fn spawn_kqueue_cause_watcher(path: PathBuf, tx: tokio::sync::mpsc::UnboundedSender<String>) {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KEvent {
        ident: usize,
        filter: i16,
        flags: u16,
        fflags: u32,
        data: isize,
        udata: *mut core::ffi::c_void,
    }
    extern "C" {
        fn kqueue() -> i32;
        fn kevent(
            kq: i32,
            changelist: *const KEvent,
            nchanges: i32,
            eventlist: *mut KEvent,
            nevents: i32,
            timeout: *const core::ffi::c_void,
        ) -> i32;
        fn close(fd: i32) -> i32;
    }
    const EVFILT_VNODE: i16 = -4;
    const EV_ADD: u16 = 0x0001;
    const EV_CLEAR: u16 = 0x0020;
    const NOTE_DELETE: u32 = 0x0001;
    const NOTE_WRITE: u32 = 0x0002;
    const NOTE_EXTEND: u32 = 0x0004;
    const NOTE_RENAME: u32 = 0x0020;

    std::thread::spawn(move || {
        use std::os::unix::io::AsRawFd;
        let Ok(mut file) = std::fs::File::open(&path) else { return; };
        let Ok(mut offset) = file.seek(SeekFrom::End(0)) else { return; };
        let kq = unsafe { kqueue() };
        if kq < 0 {
            return;
        }
        let mut seen: HashSet<String> = HashSet::new();
        let change = KEvent {
            ident: file.as_raw_fd() as usize,
            filter: EVFILT_VNODE,
            flags: EV_ADD | EV_CLEAR,
            fflags: NOTE_WRITE | NOTE_EXTEND | NOTE_RENAME | NOTE_DELETE,
            data: 0,
            udata: core::ptr::null_mut(),
        };
        let mut ev = change;
        let _ = unsafe { kevent(kq, &change, 1, core::ptr::null_mut(), 0, core::ptr::null()) };
        let mut partial = String::new();
        loop {
            let n = unsafe { kevent(kq, core::ptr::null(), 0, &mut ev, 1, core::ptr::null()) };
            if n <= 0 {
                break;
            }
            if let Ok(meta) = file.metadata() {
                if meta.len() < offset {
                    offset = 0;
                    let _ = file.seek(SeekFrom::Start(0));
                }
            }
            let mut chunk = String::new();
            if file.read_to_string(&mut chunk).is_ok() && !chunk.is_empty() {
                offset = file.stream_position().unwrap_or(offset);
                partial.push_str(&chunk);
                while let Some(nl) = partial.find('\n') {
                    let line = partial[..nl].to_string();
                    partial.drain(..=nl);
                    if let Some((event, lane, sha)) = parse_lander_cause_line(&line) {
                        let key = format!("{event}:{lane}:{sha}");
                        if seen.insert(key) {
                            let body = json!({
                                "source": "harmony-lander",
                                "event": format!("{event} {lane}"),
                                "lane": lane,
                                "commit": sha,
                            })
                            .to_string();
                            if tx.send(body).is_err() {
                                unsafe { close(kq) };
                                return;
                            }
                        }
                    }
                }
            }
            if ev.fflags & (NOTE_DELETE | NOTE_RENAME) != 0 {
                if let Ok(mut reopened) = std::fs::File::open(&path) {
                    offset = reopened.seek(SeekFrom::End(0)).unwrap_or(0);
                    file = reopened;
                    let re = KEvent {
                        ident: file.as_raw_fd() as usize,
                        filter: EVFILT_VNODE,
                        flags: EV_ADD | EV_CLEAR,
                        fflags: NOTE_WRITE | NOTE_EXTEND | NOTE_RENAME | NOTE_DELETE,
                        data: 0,
                        udata: core::ptr::null_mut(),
                    };
                    let _ = unsafe { kevent(kq, &re, 1, core::ptr::null_mut(), 0, core::ptr::null()) };
                }
            }
        }
        unsafe { close(kq) };
    });
}

#[cfg(not(target_os = "macos"))]
fn spawn_kqueue_cause_watcher(_path: PathBuf, _tx: tokio::sync::mpsc::UnboundedSender<String>) {}

async fn run_serve(args: &[String]) -> Result<(), String> {
    let listen = arg_val(args, "--listen").unwrap_or_else(|| "127.0.0.1:8944".into());
    let iroh_bind: SocketAddr = arg_val(args, "--iroh-bind")
        .unwrap_or_else(|| "127.0.0.1:0".into())
        .parse()
        .map_err(|e| format!("bad --iroh-bind: {e}"))?;
    let state_path = arg_val(args, "--state").map(PathBuf::from).unwrap_or_else(default_state_path);
    let mut initial_peers = arg_vals(args, "--peer");
    let mut restored_wal: Vec<Vec<u8>> = Vec::new();
    let mut restored_causes: u64 = 0;
    let mut restored_metrics = DaemonMetrics::default();
    if let Ok(raw) = std::fs::read(&state_path) {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) {
            if let Some(arr) = v.get("peers").and_then(|x| x.as_array()) {
                for p in arr.iter().filter_map(|x| x.as_str()) {
                    if !initial_peers.iter().any(|existing| existing == p) {
                        initial_peers.push(p.to_string());
                    }
                }
            }
            if let Some(wal) = v.get("book_wal_b64").and_then(|x| x.as_array()) {
                for item in wal.iter().filter_map(|x| x.as_str()) {
                    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(item) {
                        restored_wal.push(bytes);
                    }
                }
            }
            restored_causes = v.get("causes_processed").and_then(|x| x.as_u64()).unwrap_or(0);
            restored_metrics.gossip_sent = v.get("gossip_sent").and_then(|x| x.as_u64()).unwrap_or(0);
            restored_metrics.gossip_admitted = v.get("gossip_admitted").and_then(|x| x.as_u64()).unwrap_or(0);
            restored_metrics.wal_synced_entries =
                v.get("wal_synced_entries").and_then(|x| x.as_u64()).unwrap_or(0);
            restored_metrics.checkpoints_submitted =
                v.get("checkpoints_submitted").and_then(|x| x.as_u64()).unwrap_or(0);
            restored_metrics.checkpoints_sealed =
                v.get("checkpoints_sealed").and_then(|x| x.as_u64()).unwrap_or(0);
            restored_metrics.lineage_height =
                v.get("lineage_height").and_then(|x| x.as_u64()).unwrap_or(0);
            restored_metrics.watched_causes_ingested =
                v.get("watched_causes_ingested").and_then(|x| x.as_u64()).unwrap_or(0);
            restored_metrics.last_checkpoint_root =
                v.get("last_checkpoint_root").and_then(|x| x.as_str()).map(String::from);
            restored_metrics.last_checkpoint_sig =
                v.get("last_checkpoint_sig").and_then(|x| x.as_str()).map(String::from);
            restored_metrics.last_checkpoint_proposal =
                v.get("last_checkpoint_proposal").and_then(|x| x.as_str()).map(String::from);
            restored_metrics.last_ratum_proposal =
                v.get("last_ratum_proposal").and_then(|x| x.as_str()).map(String::from);
            restored_metrics.equivocations_rejected =
                v.get("equivocations_rejected").and_then(|x| x.as_u64()).unwrap_or(0);
            restored_metrics.lineage_mismatches_rejected =
                v.get("lineage_mismatches_rejected").and_then(|x| x.as_u64()).unwrap_or(0);
            restored_metrics.peer_bft_votes_signed =
                v.get("peer_bft_votes_signed").and_then(|x| x.as_u64()).unwrap_or(0);
            restored_metrics.pq_epoch =
                v.get("pq_epoch").and_then(|x| x.as_u64()).unwrap_or(0);
            restored_metrics.pq_rotations =
                v.get("pq_rotations").and_then(|x| x.as_u64()).unwrap_or(0);
            restored_metrics.pq_next_leaf =
                v.get("pq_next_leaf").and_then(|x| x.as_u64()).unwrap_or(0) as u16;
            restored_metrics.last_r2_sync_slot = v.get("last_r2_sync_slot").and_then(|x| x.as_u64());
            restored_metrics.rep_state_sha256 =
                v.get("rep_state_sha256").and_then(|x| x.as_str()).map(String::from);
        }
    }
    let ident = load_or_create_identity(&state_path)?;
    let signer = ident.signer.clone();
    let iroh_key = ident.iroh_key.clone();
    let holder_seed = ident.holder_seed;
    let holder_pk = ident.holder_pk;
    let pq_wots_seed = ident.pq_wots_seed;
    let auto_seal = args.iter().any(|a| a == "--auto-seal");
    let auto_peer_bft = args.iter().any(|a| a == "--auto-peer-bft");
    let devnet_cfg = DevnetCheckpointCfg {
        rpc: arg_val(args, "--devnet-rpc").unwrap_or_else(|| "https://api.devnet.solana.com".into()),
        unit: arg_val(args, "--devnet-unit").and_then(|s| s.parse().ok()).unwrap_or(20261130),
        payer: arg_val(args, "--devnet-payer").map(PathBuf::from),
        every: arg_val(args, "--checkpoint-every").and_then(|s| s.parse().ok()).unwrap_or(0),
        auto_seal,
        auto_peer_bft,
        watch_causes: arg_val(args, "--watch-causes").map(PathBuf::from),
        r2_sync_dir: arg_val(args, "--r2-sync-dir").map(PathBuf::from),
        agora_urls: arg_vals(args, "--agora-url"),
        agora_seat_seed: ident.agora_seat_seed,
    };
    let pq_state = Arc::new(Mutex::new((
        restored_metrics.pq_epoch,
        derive_pq_wots_tree(&pq_wots_seed, restored_metrics.pq_epoch, devnet_cfg.unit, &holder_pk),
    )));
    let stark_kp = Arc::new(PqStarkKeypair::from_seed(&ident.pq_stark_seed, 1));
    let stark_root_hex = hex_encode(&stark_kp.pq_root_bytes());
    let metrics = Arc::new(Mutex::new(restored_metrics));
    let state_slot: Arc<Mutex<Option<Arc<Mutex<SwarmState>>>>> = Arc::new(Mutex::new(None));

    // Trustless `ec/swarmclock-bft/v1` callback: peer independently verifies local SwarmBook root AND
    // on-chain Solana SwarmClockLineage PDA before signing with its OWN private WOTS+-128 + ML-DSA-87
    // + Chained DM4-FORS public signature (zero shared private keys; auto-rotates WOTS+ epoch on exhaustion).
    let bft_cb: BftVoteCallback = {
        let state_slot = state_slot.clone();
        let pq_state = pq_state.clone();
        let stark_kp = stark_kp.clone();
        let signer_cb = signer.clone();
        let metrics_cb = metrics.clone();
        let rpc_cb = devnet_cfg.rpc.clone();
        let payer_cb = devnet_cfg.payer.clone();
        let unit_cb = devnet_cfg.unit;
        let holder_bytes = holder_pk.to_bytes();
        Arc::new(move |req: BftVoteRequest| {
            let cur_root_h = {
                let ps = pq_state.lock().unwrap();
                (ps.1.root(), ps.1.height())
            };
            let refuse = |why: String| BftVoteResponse {
                accepted: false,
                reason: Some(why),
                holder: holder_bytes,
                pq_root: cur_root_h.0,
                pq_height: cur_root_h.1,
                leaf_idx: 0,
                wots_sig: vec![],
                auth_path: vec![],
                mldsa_pk: vec![],
                mldsa_sig: vec![],
                stark_pub_sig: None,
            };
            if req.unit != unit_cb {
                metrics_cb.lock().unwrap().lineage_mismatches_rejected += 1;
                return refuse(format!("unit_mismatch: want {unit_cb}, got {}", req.unit));
            }
            let book_ok = state_slot
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|st| book_contains_root(&st.lock().unwrap().book, &req.book_merkle_root));
            if !book_ok {
                metrics_cb.lock().unwrap().lineage_mismatches_rejected += 1;
                return refuse("book_merkle_root_not_in_local_swarmbook".into());
            }
            let (onchain_prev, _h) = resolve_prev_ratum(&rpc_cb, unit_cb, None);
            if req.prev_ratum_hash != onchain_prev {
                metrics_cb.lock().unwrap().lineage_mismatches_rejected += 1;
                return refuse(format!(
                    "lineage_fork_rejected: prev {} != L1 head {}",
                    &hex_encode(&req.prev_ratum_hash)[..12],
                    &hex_encode(&onchain_prev)[..12]
                ));
            }
            let (leaf_idx, active_tree) = match allocate_or_rotate_wots_leaf(
                &pq_state,
                &metrics_cb,
                &pq_wots_seed,
                &holder_seed,
                &holder_pk,
                &rpc_cb,
                unit_cb,
                payer_cb.as_deref(),
            ) {
                Ok(v) => v,
                Err(e) => return refuse(format!("pq_wots_rotate_failed: {e}")),
            };
            let wsig = active_tree.sign_vote(&req.proposal_hash, req.choice, leaf_idx);
            let Ok(mldsa_sig) = signer_cb.sign("swarmclock:bft-quic:v1", &req.proposal_hash) else {
                return refuse("mldsa_sign_failed".into());
            };
            let stark_pub = stark_kp.sign_vote(&req.proposal_hash, req.unit, req.choice);
            BftVoteResponse {
                accepted: true,
                reason: None,
                holder: holder_bytes,
                pq_root: active_tree.root(),
                pq_height: active_tree.height(),
                leaf_idx: wsig.leaf_idx,
                wots_sig: wsig.wots_sig.to_vec(),
                auth_path: wsig.auth_path,
                mldsa_pk: signer_cb.public_key().to_vec(),
                mldsa_sig,
                stark_pub_sig: Some(stark_pub),
            }
        })
    };

    let mut node = SwarmNode::bind_with_bft_handler(
        PohClock::from_genesis("swarmclockd-v1"),
        SwarmMembrane::new(default_policy("swarm"), 64),
        signer.clone(),
        iroh_key,
        iroh_bind,
        Some(bft_cb),
    )
    .await
    .map_err(|e| format!("bind iroh swarm node: {e}"))?;
    let node_id = node.id().to_string();
    let iroh_addrs: Vec<String> = node
        .addr()
        .ip_addrs()
        .map(|a| format!("{node_id}@{a}"))
        .collect();
    let state = node.state();
    *state_slot.lock().unwrap() = Some(state.clone());
    if !restored_wal.is_empty() {
        let mut g = state.lock().unwrap();
        let SwarmState { clock, book, .. } = &mut *g;
        for entry_bytes in restored_wal {
            let _ = book.append(entry_bytes, clock);
        }
    }
    let _driver = ClockDriver::spawn(state.clone(), ClockDrive::OnCause);
    let _handle = _driver.handle();
    let causes = Arc::new(AtomicU64::new(restored_causes));
    let peers: Arc<Mutex<Vec<(String, EndpointAddr)>>> = Arc::new(Mutex::new(Vec::new()));
    for spec in initial_peers {
        if let Ok(addr) = parse_peer_spec(&spec) {
            peers.lock().unwrap().push((spec, addr));
        }
    }
    let rep_path = state_path.parent().unwrap_or_else(|| Path::new(".")).join("rep.json");
    let rep_tracker = Arc::new(Mutex::new(RepTracker::load_or_new(
        devnet_cfg.unit,
        Some(rep_path),
        0,
    )));
    {
        let rep_bg = rep_tracker.clone();
        let rpc_bg = devnet_cfg.rpc.clone();
        let unit_bg = devnet_cfg.unit;
        tokio::task::spawn_blocking(move || {
            let bal = fetch_treasury_balance_lamports(&rpc_bg, unit_bg);
            if bal > 0 {
                let mut rt = rep_bg.lock().unwrap();
                let sid = rt.swarm_id.clone();
                if let Some(g) = rt.log.swarms.iter_mut().find(|s| s.swarm_id == sid) {
                    g.staked_sol_lamports = bal;
                }
                rt.persist();
            }
        });
    }
    {
        let fold_init = rep_tracker.lock().unwrap().fold_now();
        metrics.lock().unwrap().rep_state_sha256 = Some(fold_init.state_sha256);
    }
    {
        let plist: Vec<String> = peers.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
        let m = metrics.lock().unwrap().clone();
        persist_state(&state_path, &node_id, &iroh_addrs, &state, restored_causes, &plist, &m);
    }

    let listener = TcpListener::bind(&listen)
        .await
        .map_err(|e| format!("bind {listen}: {e}"))?;
    let bound = listener.local_addr().map_err(|e| e.to_string())?;
    println!(
        "{}",
        json!({
            "event": "swarmclockd_ready",
            "listen": bound.to_string(),
            "iroh_node_id": node_id,
            "iroh_addrs": iroh_addrs,
            "state_file": state_path.display().to_string(),
            "drive": "OnCause",
            "idle_polling": false,
            "persistent_identity": true,
            "devnet_unit": devnet_cfg.unit,
            "devnet_signer_enabled": devnet_cfg.payer.is_some(),
            "auto_seal_enabled": devnet_cfg.auto_seal && devnet_cfg.payer.is_some(),
            "watch_causes": devnet_cfg.watch_causes.as_ref().map(|p| p.display().to_string()),
            "peers": peers.lock().unwrap().iter().map(|(s, _)| s.clone()).collect::<Vec<_>>(),
        })
    );

    let (gossip_tx, mut gossip_rx) = tokio::sync::mpsc::unbounded_channel::<Envelope>();
    let (watched_tx, mut watched_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    type BftPeerCall = (
        EndpointAddr,
        BftVoteRequest,
        tokio::sync::oneshot::Sender<Result<(BftVoteResponse, bool), String>>,
    );
    let (bft_req_tx, mut bft_req_rx) = tokio::sync::mpsc::unbounded_channel::<BftPeerCall>();
    type SyncPeerCall = (
        EndpointAddr,
        tokio::sync::oneshot::Sender<Result<(usize, [u8; 32], [u8; 32], bool), String>>,
    );
    let (sync_req_tx, mut sync_req_rx) = tokio::sync::mpsc::unbounded_channel::<SyncPeerCall>();
    // One-shot startup WAL catch-up against all configured peers over `ec/swarmclock-sync/v1` (zero idle polling!)
    {
        let startup_peers: Vec<EndpointAddr> = peers.lock().unwrap().iter().map(|(_, a)| a.clone()).collect();
        let stx = sync_req_tx.clone();
        if !startup_peers.is_empty() {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(600)).await;
                for pa in startup_peers {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    if stx.send((pa, tx)).is_ok() {
                        let _ = tokio::time::timeout(Duration::from_secs(6), rx).await;
                    }
                }
            });
        }
    }
    if let Some(ref watch_path) = devnet_cfg.watch_causes {
        spawn_kqueue_cause_watcher(watch_path.clone(), watched_tx.clone());
    }

    loop {
        tokio::select! {
            adm = node.recv() => {
                if adm.is_some() {
                    let n = causes.fetch_add(1, Ordering::SeqCst) + 1;
                    let plist: Vec<String> = peers.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                    let m = metrics.lock().unwrap().clone();
                    persist_state(&state_path, &node_id, &iroh_addrs, &state, n, &plist, &m);
                }
            }
            Some(watched_body) = watched_rx.recv() => {
                // Zero-idle kernel kqueue cause arrived (real Harmony lander event) -> ML-DSA-87 seal + QUIC gossip + Agora DISCUSSIO + auto-seal RATUM
                let (admitted_root, poh_count, book_entries, sealed_env) = {
                    let mut g = state.lock().unwrap();
                    let head = g.clock.head();
                    match Envelope::seal(
                        &signer,
                        EnvelopeKind::Cause,
                        devnet_cfg.unit,
                        head,
                        Labels::new(Conf::C1Hive, Integ::T2Verified),
                        &Compartments::of(["swarm"]),
                        false,
                        watched_body.as_bytes().to_vec(),
                    ) {
                        Ok(env) => {
                            let ok = matches!(
                                g.membrane.inspect(Gate::IngressInspector, &env, &signer),
                                Ok(o) if o.decision.verdict != Verdict::Deny
                            );
                            if ok {
                                if let Ok(bytes) = env.to_bytes() {
                                    let SwarmState { clock, book, .. } = &mut *g;
                                    let _ = book.append(bytes, clock);
                                }
                                (g.book.root(), g.clock.head().count, g.book.len(), Some(env))
                            } else {
                                (g.book.root(), g.clock.head().count, g.book.len(), None)
                            }
                        }
                        Err(_) => (g.book.root(), g.clock.head().count, g.book.len(), None),
                    }
                };
                if let Some(env) = sealed_env {
                    let _ = gossip_tx.send(env);
                }
                let cnt = causes.fetch_add(1, Ordering::SeqCst) + 1;
                metrics.lock().unwrap().watched_causes_ingested += 1;
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&watched_body) {
                    if let (Some(sha), Some(ev)) = (v["commit"].as_str(), v["event"].as_str()) {
                        let fs = if ev.starts_with("REVERTED") {
                            rep_tracker.lock().unwrap().record_slash(sha, &node_id, true, &[])
                        } else if ev.starts_with("REFUSED") {
                            rep_tracker.lock().unwrap().record_slash(sha, &node_id, false, &[])
                        } else {
                            rep_tracker.lock().unwrap().record_ratum(sha, &node_id, &[])
                        };
                        metrics.lock().unwrap().rep_state_sha256 = Some(fs.state_sha256);
                        if !devnet_cfg.agora_urls.is_empty() {
                            let dcfg_bg = devnet_cfg.clone();
                            let met_bg = metrics.clone();
                            let who = format!("SwarmClock {}", &node_id[..6]);
                            let summary = format!(
                                "Live colony cause · {ev} ({}) · PoH #{poh_count} · root {}…",
                                &sha[..sha.len().min(10)],
                                &hex_encode(&admitted_root)[..10]
                            );
                            tokio::task::spawn_blocking(move || {
                                let res = announce_agora_discussio(&dcfg_bg, &summary, &who);
                                let sent = res.iter().filter(|r| r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)).count() as u64;
                                if sent > 0 {
                                    met_bg.lock().unwrap().agora_pulses_sent += sent;
                                }
                            });
                        }
                    }
                }
                if devnet_cfg.every > 0 && cnt % devnet_cfg.every == 0 && devnet_cfg.auto_seal && devnet_cfg.payer.is_some() {
                    let dcfg_bg = devnet_cfg.clone();
                    let met_bg = metrics.clone();
                    let rep_bg = rep_tracker.clone();
                    let nid_bg = node_id.clone();
                    let sp_bg = state_path.clone();
                    let addrs_bg = iroh_addrs.clone();
                    let st_bg = state.clone();
                    let ps_bg = peers.clone();
                    let c_bg = causes.clone();
                    tokio::task::spawn_blocking(move || {
                        let last_r = met_bg.lock().unwrap().last_ratum_proposal.clone();
                        if let Ok(res) = seal_devnet_checkpoint_stark(
                            &dcfg_bg,
                            admitted_root,
                            poh_count,
                            book_entries,
                            last_r.as_deref(),
                            &rep_bg,
                            &nid_bg,
                        ) {
                            let (lp_bg, pbr_bg) = {
                                let g = st_bg.lock().unwrap();
                                (
                                    if g.book.is_empty() { None } else { format_book_proof_json(&g.book, g.book.len() - 1) },
                                    build_proofs_by_root(&g.book, 64),
                                )
                            };
                            let r2_slot = dcfg_bg
                                .r2_sync_dir
                                .as_ref()
                                .and_then(|dir| sync_votes_to_r2(&dcfg_bg.rpc, dir, lp_bg, pbr_bg).ok());
                            let ph_hex = hex_encode(&res.proposal_hash);
                            if !dcfg_bg.agora_urls.is_empty() {
                                let msg = format!(
                                    "RATUM STARK checkpoint sealed · PoH #{poh_count} · root {}… ← {}… · {} PQ voters",
                                    &hex_encode(&admitted_root)[..10],
                                    &hex_encode(&res.prev_ratum_hash)[..10],
                                    res.voters
                                );
                                let _ = announce_agora_discussio(&dcfg_bg, &msg, &format!("SwarmClock {}", &nid_bg[..6]));
                            }
                            {
                                let mut m = met_bg.lock().unwrap();
                                m.checkpoints_submitted += 1;
                                m.checkpoints_sealed += 1;
                                m.lineage_height = res.lineage_height;
                                m.last_checkpoint_root = Some(hex_encode(&admitted_root));
                                m.last_checkpoint_sig = Some(res.seal_sig);
                                m.last_checkpoint_proposal = Some(ph_hex.clone());
                                m.last_ratum_proposal = Some(ph_hex);
                                m.rep_state_sha256 = Some(res.rep_state_sha256);
                                if let Some(s) = r2_slot {
                                    m.last_r2_sync_slot = Some(s);
                                }
                            }
                            let plist: Vec<String> = ps_bg.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                            let m = met_bg.lock().unwrap().clone();
                            persist_state(&sp_bg, &nid_bg, &addrs_bg, &st_bg, c_bg.load(Ordering::SeqCst), &plist, &m);
                        }
                    });
                }
                let plist: Vec<String> = peers.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                let m = metrics.lock().unwrap().clone();
                persist_state(&state_path, &node_id, &iroh_addrs, &state, cnt, &plist, &m);
            }
            Some((peer_addr, bft_req, reply_tx)) = bft_req_rx.recv() => {
                let res = node
                    .request_bft_vote(peer_addr, &bft_req)
                    .await
                    .map_err(|e| e.to_string());
                let _ = reply_tx.send(res);
            }
            Some((peer_addr, reply_tx)) = sync_req_rx.recv() => {
                let res = node
                    .sync_from_peer(peer_addr)
                    .await
                    .map_err(|e| e.to_string());
                if let Ok((appended, _, _, true)) = &res {
                    if *appended > 0 {
                        metrics.lock().unwrap().wal_synced_entries += *appended as u64;
                        let n = causes.load(Ordering::SeqCst);
                        let plist: Vec<String> = peers.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                        let m = metrics.lock().unwrap().clone();
                        persist_state(&state_path, &node_id, &iroh_addrs, &state, n, &plist, &m);
                    }
                }
                let _ = reply_tx.send(res);
            }
            Some(env) = gossip_rx.recv() => {
                let peer_snapshot: Vec<EndpointAddr> =
                    peers.lock().unwrap().iter().map(|(_, a)| a.clone()).collect();
                for peer in peer_snapshot {
                    metrics.lock().unwrap().gossip_sent += 1;
                    if let Ok((true, true)) = node.send_envelope(peer, &env).await {
                        metrics.lock().unwrap().gossip_admitted += 1;
                    }
                }
                let n = causes.load(Ordering::SeqCst);
                let plist: Vec<String> = peers.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                let m = metrics.lock().unwrap().clone();
                persist_state(&state_path, &node_id, &iroh_addrs, &state, n, &plist, &m);
            }
            res = listener.accept() => {
                let Ok((mut sock, _)) = res else { continue; };
                let st = state.clone();
                let sp = state_path.clone();
                let nid = node_id.clone();
                let addrs = iroh_addrs.clone();
                let sgn = signer.clone();
                let c = causes.clone();
                let ps = peers.clone();
                let met = metrics.clone();
                let rep = rep_tracker.clone();
                let gtx = gossip_tx.clone();
                let btx = bft_req_tx.clone();
                let stx = sync_req_tx.clone();
                let pq_st = pq_state.clone();
                let skp = stark_kp.clone();
                let sk_rh = stark_root_hex.clone();
                let h_pk = holder_pk;
                let h_seed = holder_seed;
                let pw_seed = pq_wots_seed;
                let dcfg = devnet_cfg.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let body_raw = req.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("");
                    let body_json = if first.starts_with("POST /cause") {
                        // Seal a post-quantum ML-DSA-87 Envelope, inspect through Membrane,
                        // append directly to SwarmBook (advancing BOTH poh_count & book_merkle_root),
                        // and gossip the signed envelope to all peers over ML-KEM-1024 QUIC!
                        let (admitted_root, poh_count, book_entries, sealed_env) = {
                            let mut g = st.lock().unwrap();
                            let head = g.clock.head();
                            match Envelope::seal(
                                &sgn,
                                EnvelopeKind::Cause,
                                dcfg.unit,
                                head,
                                Labels::new(Conf::C1Hive, Integ::T2Verified),
                                &Compartments::of(["swarm"]),
                                false,
                                body_raw.as_bytes().to_vec(),
                            ) {
                                Ok(env) => {
                                    let ok = matches!(
                                        g.membrane.inspect(Gate::IngressInspector, &env, &sgn),
                                        Ok(o) if o.decision.verdict != Verdict::Deny
                                    );
                                    if ok {
                                        if let Ok(bytes) = env.to_bytes() {
                                            let SwarmState { clock, book, .. } = &mut *g;
                                            let _ = book.append(bytes, clock);
                                        }
                                        (g.book.root(), g.clock.head().count, g.book.len(), Some(env))
                                    } else {
                                        (g.book.root(), g.clock.head().count, g.book.len(), None)
                                    }
                                }
                                Err(_) => (g.book.root(), g.clock.head().count, g.book.len(), None),
                            }
                        };
                        if let Some(env) = sealed_env {
                            let _ = gtx.send(env);
                        }
                        if !dcfg.agora_urls.is_empty() {
                            let dcfg_bg = dcfg.clone();
                            let met_bg = met.clone();
                            let note = serde_json::from_str::<serde_json::Value>(body_raw)
                                .ok()
                                .and_then(|v| {
                                    v.get("task")
                                        .or_else(|| v.get("event"))
                                        .or_else(|| v.get("text"))
                                        .and_then(|s| s.as_str())
                                        .map(String::from)
                                })
                                .unwrap_or_else(|| body_raw.trim().chars().take(96).collect());
                            let summary = format!(
                                "P2P ML-DSA-87 cause · PoH #{poh_count} · {book_entries} entries · root {}…{}",
                                &hex_encode(&admitted_root)[..10],
                                if note.is_empty() { String::new() } else { format!(" · {note}") }
                            );
                            let who = format!("SwarmClock {}", &nid[..6]);
                            tokio::task::spawn_blocking(move || {
                                let res = announce_agora_discussio(&dcfg_bg, &summary, &who);
                                let sent = res.iter().filter(|r| r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)).count() as u64;
                                if sent > 0 {
                                    met_bg.lock().unwrap().agora_pulses_sent += sent;
                                }
                            });
                        }
                        let cnt = c.fetch_add(1, Ordering::SeqCst) + 1;
                        let mut cp_receipt = None;
                        if dcfg.every > 0 && cnt % dcfg.every == 0 {
                            if dcfg.auto_seal && dcfg.payer.is_some() {
                                let dcfg_bg = dcfg.clone();
                                let met_bg = met.clone();
                                let rep_bg = rep.clone();
                                let nid_bg = nid.clone();
                                let sp_bg = sp.clone();
                                let addrs_bg = addrs.clone();
                                let st_bg = st.clone();
                                let ps_bg = ps.clone();
                                let c_bg = c.clone();
                                tokio::task::spawn_blocking(move || {
                                    let last_r = met_bg.lock().unwrap().last_ratum_proposal.clone();
                                    if let Ok(res) = seal_devnet_checkpoint_stark(
                                        &dcfg_bg,
                                        admitted_root,
                                        poh_count,
                                        book_entries,
                                        last_r.as_deref(),
                                        &rep_bg,
                                        &nid_bg,
                                    ) {
                                        let (lp_bg, pbr_bg) = {
                                            let g = st_bg.lock().unwrap();
                                            (
                                                if g.book.is_empty() { None } else { format_book_proof_json(&g.book, g.book.len() - 1) },
                                                build_proofs_by_root(&g.book, 64),
                                            )
                                        };
                                        let r2_slot = dcfg_bg
                                            .r2_sync_dir
                                            .as_ref()
                                            .and_then(|dir| sync_votes_to_r2(&dcfg_bg.rpc, dir, lp_bg, pbr_bg).ok());
                                        let ph_hex = hex_encode(&res.proposal_hash);
                                        if !dcfg_bg.agora_urls.is_empty() {
                                            let msg = format!(
                                                "RATUM STARK checkpoint sealed · PoH #{poh_count} · root {}… ← {}… · {} PQ voters",
                                                &hex_encode(&admitted_root)[..10],
                                                &hex_encode(&res.prev_ratum_hash)[..10],
                                                res.voters
                                            );
                                            let _ = announce_agora_discussio(&dcfg_bg, &msg, &format!("SwarmClock {}", &nid_bg[..6]));
                                        }
                                        {
                                            let mut m = met_bg.lock().unwrap();
                                            m.checkpoints_submitted += 1;
                                            m.checkpoints_sealed += 1;
                                            m.lineage_height = res.lineage_height;
                                            m.last_checkpoint_root = Some(hex_encode(&admitted_root));
                                            m.last_checkpoint_sig = Some(res.seal_sig);
                                            m.last_checkpoint_proposal = Some(ph_hex.clone());
                                            m.last_ratum_proposal = Some(ph_hex);
                                            m.rep_state_sha256 = Some(res.rep_state_sha256);
                                            if let Some(s) = r2_slot {
                                                m.last_r2_sync_slot = Some(s);
                                            }
                                        }
                                        let plist: Vec<String> = ps_bg.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                                        let m = met_bg.lock().unwrap().clone();
                                        persist_state(&sp_bg, &nid_bg, &addrs_bg, &st_bg, c_bg.load(Ordering::SeqCst), &plist, &m);
                                    }
                                });
                                cp_receipt = Some("auto-seal:dispatched".into());
                            } else {
                                let prev_ratum = met
                                    .lock()
                                    .unwrap()
                                    .last_ratum_proposal
                                    .as_deref()
                                    .and_then(|h| parse_hex_32(h).ok())
                                    .unwrap_or([0u8; 32]);
                                if let Ok((sig, ph)) = emit_devnet_checkpoint_receipt(
                                    &dcfg,
                                    admitted_root,
                                    poh_count,
                                    book_entries,
                                    prev_ratum,
                                ) {
                                    let (lp, pbr) = {
                                        let g = st.lock().unwrap();
                                        (
                                            if g.book.is_empty() { None } else { format_book_proof_json(&g.book, g.book.len() - 1) },
                                            build_proofs_by_root(&g.book, 64),
                                        )
                                    };
                                    let r2_slot = dcfg
                                        .r2_sync_dir
                                        .as_ref()
                                        .and_then(|dir| sync_votes_to_r2(&dcfg.rpc, dir, lp, pbr).ok());
                                    let mut m = met.lock().unwrap();
                                    m.checkpoints_submitted += 1;
                                    m.last_checkpoint_root = Some(hex_encode(&admitted_root));
                                    m.last_checkpoint_sig = Some(sig.clone());
                                    if let Some(p) = ph {
                                        m.last_checkpoint_proposal = Some(hex_encode(&p));
                                    }
                                    if let Some(s) = r2_slot {
                                        m.last_r2_sync_slot = Some(s);
                                    }
                                    cp_receipt = Some(sig);
                                }
                            }
                        }
                        let plist: Vec<String> = ps.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                        let m = met.lock().unwrap().clone();
                        persist_state(&sp, &nid, &addrs, &st, cnt, &plist, &m);
                        json!({
                            "ok": true,
                            "causes": cnt,
                            "poh_count": poh_count,
                            "book_entries": book_entries,
                            "book_merkle_root": hex_encode(&admitted_root),
                            "checkpoint": cp_receipt
                        })
                    } else if first.starts_with("POST /peer") {
                        let spec = serde_json::from_str::<serde_json::Value>(body_raw)
                            .ok()
                            .and_then(|v| v.get("peer").and_then(|p| p.as_str()).map(String::from))
                            .unwrap_or_else(|| body_raw.trim().to_string());
                        match parse_peer_spec(&spec) {
                            Ok(addr) => {
                                let mut guard = ps.lock().unwrap();
                                if !guard.iter().any(|(s, _)| s == &spec) {
                                    guard.push((spec.clone(), addr));
                                }
                                let plist: Vec<String> = guard.iter().map(|(s, _)| s.clone()).collect();
                                drop(guard);
                                let cnt = c.load(Ordering::SeqCst);
                                let m = met.lock().unwrap().clone();
                                persist_state(&sp, &nid, &addrs, &st, cnt, &plist, &m);
                                json!({ "ok": true, "peer": spec, "peers": plist })
                            }
                            Err(e) => json!({ "ok": false, "error": e }),
                        }
                    } else if first.starts_with("POST /checkpoint") {
                        let (root, poh_count, book_entries) = {
                            let g = st.lock().unwrap();
                            (g.book.root(), g.clock.head().count, g.book.len())
                        };
                        let prev_ratum = met
                            .lock()
                            .unwrap()
                            .last_ratum_proposal
                            .as_deref()
                            .and_then(|h| parse_hex_32(h).ok())
                            .unwrap_or([0u8; 32]);
                        match emit_devnet_checkpoint_receipt(&dcfg, root, poh_count, book_entries, prev_ratum) {
                            Ok((sig, ph)) => {
                                let (lp, pbr) = {
                                    let g = st.lock().unwrap();
                                    (
                                        if g.book.is_empty() { None } else { format_book_proof_json(&g.book, g.book.len() - 1) },
                                        build_proofs_by_root(&g.book, 64),
                                    )
                                };
                                let r2_slot = dcfg
                                    .r2_sync_dir
                                    .as_ref()
                                    .and_then(|dir| sync_votes_to_r2(&dcfg.rpc, dir, lp, pbr).ok());
                                let ph_hex = ph.map(|p| hex_encode(&p));
                                {
                                    let mut m = met.lock().unwrap();
                                    m.checkpoints_submitted += 1;
                                    m.last_checkpoint_root = Some(hex_encode(&root));
                                    m.last_checkpoint_sig = Some(sig.clone());
                                    if let Some(ref p) = ph_hex {
                                        m.last_checkpoint_proposal = Some(p.clone());
                                    }
                                    if let Some(s) = r2_slot {
                                        m.last_r2_sync_slot = Some(s);
                                    }
                                }
                                let cnt = c.load(Ordering::SeqCst);
                                let plist: Vec<String> = ps.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                                let m = met.lock().unwrap().clone();
                                persist_state(&sp, &nid, &addrs, &st, cnt, &plist, &m);
                                json!({
                                    "ok": true,
                                    "checkpoint": sig,
                                    "proposal_hash": ph_hex,
                                    "prev_ratum_hash": hex_encode(&prev_ratum),
                                    "book_merkle_root": hex_encode(&root),
                                    "poh_count": poh_count,
                                    "book_entries": book_entries,
                                    "r2_synced_slot": r2_slot
                                })
                            }
                            Err(e) => json!({ "ok": false, "error": e }),
                        }
                    } else if first.starts_with("GET /entries") {
                        let g = st.lock().unwrap();
                        let rows: Vec<serde_json::Value> = g
                            .book
                            .entries()
                            .iter()
                            .rev()
                            .take(32)
                            .map(|e| {
                                let summary = Envelope::from_bytes(&e.line)
                                    .ok()
                                    .and_then(|env| String::from_utf8(env.payload).ok())
                                    .unwrap_or_else(|| {
                                        String::from_utf8_lossy(&e.line).chars().take(160).collect()
                                    });
                                json!({
                                    "index": e.index,
                                    "poh_count": e.poh_count,
                                    "leaf": hex_encode(&e.leaf),
                                    "summary": summary,
                                })
                            })
                            .collect();
                        json!({
                            "ok": true,
                            "unit": dcfg.unit,
                            "book_entries": g.book.len(),
                            "book_merkle_root": hex_encode(&g.book.root()),
                            "entries": rows,
                        })
                    } else if first.starts_with("GET /proof") || first.starts_with("GET /prove/") {
                        let path_part = first.split_whitespace().nth(1).unwrap_or("/prove/0");
                        let root_opt: Option<[u8; 32]> = path_part
                            .split_once("root=")
                            .and_then(|(_, q)| q.split('&').next())
                            .and_then(|s| parse_hex_32(s).ok());
                        let idx_opt: Option<usize> = if let Some(s) = path_part.strip_prefix("/prove/") {
                            s.parse().ok()
                        } else if let Some(q) = path_part.split_once("index=").map(|x| x.1) {
                            q.split('&').next().and_then(|s| s.parse().ok())
                        } else {
                            None
                        };
                        let g = st.lock().unwrap();
                        let m = met.lock().unwrap().clone();
                        if let Some(target_root) = root_opt {
                            match format_book_proof_for_root(&g.book, &target_root) {
                                Some(hex_proof) => json!({
                                    "ok": true,
                                    "unit": dcfg.unit,
                                    "proposal_hash": m.last_ratum_proposal.or(m.last_checkpoint_proposal),
                                    "book_merkle_root": hex_encode(&target_root),
                                    "merkle": hex_proof,
                                }),
                                None => json!({ "ok": false, "error": format!("root {} not found in local book", hex_encode(&target_root)) }),
                            }
                        } else {
                            let idx = idx_opt.unwrap_or_else(|| g.book.len().saturating_sub(1));
                            match (g.book.prove(idx), format_book_proof_json(&g.book, idx)) {
                                (Some(proof), Some(hex_proof)) => json!({
                                    "ok": true,
                                    "unit": dcfg.unit,
                                    "proposal_hash": m.last_ratum_proposal.or(m.last_checkpoint_proposal),
                                    "book_merkle_root": hex_encode(&g.book.root()),
                                    "proof": proof,
                                    "merkle": hex_proof,
                                }),
                                _ => json!({ "ok": false, "error": format!("book entry {idx} out of range (len={})", g.book.len()) }),
                            }
                        }
                    } else if first.starts_with("POST /sync-peers") {
                        let peer_list: Vec<(String, EndpointAddr)> = ps.lock().unwrap().clone();
                        let mut reports = Vec::new();
                        let mut total_appended = 0usize;
                        for (pspec, paddr) in &peer_list {
                            let (rtx, rrx) = tokio::sync::oneshot::channel();
                            let _ = stx.send((paddr.clone(), rtx));
                            match tokio::time::timeout(Duration::from_secs(10), rrx).await {
                                Ok(Ok(Ok((appended, rroot, lroot, agreed_pq)))) => {
                                    total_appended += appended;
                                    reports.push(json!({
                                        "peer": pspec,
                                        "ok": true,
                                        "appended": appended,
                                        "agreed_ml_kem_1024": agreed_pq,
                                        "remote_root": hex_encode(&rroot),
                                        "local_root": hex_encode(&lroot),
                                        "converged": rroot == lroot,
                                    }));
                                }
                                Ok(Ok(Err(e))) => reports.push(json!({ "peer": pspec, "ok": false, "error": e })),
                                _ => reports.push(json!({ "peer": pspec, "ok": false, "error": "sync_timeout" })),
                            }
                        }
                        let (entries, root_hex) = {
                            let g = st.lock().unwrap();
                            (g.book.len(), hex_encode(&g.book.root()))
                        };
                        json!({
                            "ok": true,
                            "appended": total_appended,
                            "book_entries": entries,
                            "book_merkle_root": root_hex,
                            "peers": reports,
                        })
                    } else if first.starts_with("POST /register-pq-stark") {
                        let rpc = dcfg.rpc.clone();
                        let unit = dcfg.unit;
                        let payer_opt = dcfg.payer.clone();
                        let root_bytes = skp.pq_root_bytes();
                        let reg_res = tokio::task::spawn_blocking(move || {
                            let (fee_seed, fee_pk) = if let Some(ref pp) = payer_opt {
                                load_solana_payer_file(pp)?
                            } else {
                                (h_seed, h_pk)
                            };
                            let ix = register_pq_key(h_pk, unit, root_bytes, 6);
                            let mut signers = vec![(h_seed, h_pk)];
                            if fee_pk != h_pk {
                                signers.push((fee_seed, fee_pk));
                            }
                            sign_and_confirm_devnet(&rpc, &[ix], fee_pk, &signers)
                        })
                        .await
                        .map_err(|e| format!("join register-pq-stark: {e}"))
                        .and_then(|x| x);
                        match reg_res {
                            Ok(sig) => json!({
                                "ok": true,
                                "scheme": "Chained-DM4-FORS-PQSTARK2",
                                "holder": h_pk.to_string(),
                                "pq_stark_root": sk_rh,
                                "sig": sig,
                            }),
                            Err(e) => json!({ "ok": false, "error": e }),
                        }
                    } else if first.starts_with("POST /register-pq") {
                        let rpc = dcfg.rpc.clone();
                        let unit = dcfg.unit;
                        let payer_opt = dcfg.payer.clone();
                        let (cur_epoch, root_bytes, height) = {
                            let ps = pq_st.lock().unwrap();
                            (ps.0, ps.1.root(), ps.1.height())
                        };
                        let root_hex = hex_encode(&root_bytes);
                        let reg_res = tokio::task::spawn_blocking(move || {
                            let (fee_seed, fee_pk) = if let Some(ref pp) = payer_opt {
                                load_solana_payer_file(pp)?
                            } else {
                                (h_seed, h_pk)
                            };
                            let ix = register_pq_key(h_pk, unit, root_bytes, height);
                            let mut signers = vec![(h_seed, h_pk)];
                            if fee_pk != h_pk {
                                signers.push((fee_seed, fee_pk));
                            }
                            sign_and_confirm_devnet(&rpc, &[ix], fee_pk, &signers)
                        })
                        .await
                        .map_err(|e| format!("join register-pq: {e}"))
                        .and_then(|x| x);
                        match reg_res {
                            Ok(sig) => json!({
                                "ok": true,
                                "holder": h_pk.to_string(),
                                "pq_epoch": cur_epoch,
                                "pq_root": root_hex,
                                "pq_height": height,
                                "sig": sig,
                            }),
                            Err(e) => json!({ "ok": false, "error": e }),
                        }
                    } else if first.starts_with("POST /seal-peer-stark") {
                        // Trustless multi-peer public-signature "PQSTARK2" Goldilocks FRI-STARK settlement:
                        // Every peer keeps its Chained DM4-FORS private key strictly local and sends ONLY its
                        // message-bound public signature (`PqStarkPubSig`) over ML-KEM-1024 QUIC!
                        let (root, poh_count, book_entries, latest_proof, proofs_by_root) = {
                            let g = st.lock().unwrap();
                            let lp = if g.book.is_empty() { None } else { format_book_proof_json(&g.book, g.book.len() - 1) };
                            let pbr = build_proofs_by_root(&g.book, 64);
                            (g.book.root(), g.clock.head().count, g.book.len(), lp, pbr)
                        };
                        let peer_list: Vec<(String, EndpointAddr)> = ps.lock().unwrap().clone();
                        let payer_opt = dcfg.payer.clone();
                        let rpc = dcfg.rpc.clone();
                        let unit = dcfg.unit;
                        let last_r = met.lock().unwrap().last_ratum_proposal.clone();
                        let prop_res = tokio::task::spawn_blocking(move || {
                            let payer_path = payer_opt
                                .as_ref()
                                .ok_or_else(|| "--devnet-payer required for /seal-peer-stark".to_string())?;
                            let (pseed, ppk) = load_solana_payer_file(payer_path)?;
                            let (prev_ratum, cur_h) = resolve_prev_ratum(&rpc, unit, last_r.as_deref());
                            let now_s = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap()
                                .as_secs();
                            let payload = CheckpointPayload {
                                timestamp_s: now_s,
                                poh_count,
                                book_entries: book_entries as u64,
                                book_merkle_root: root,
                                prev_ratum_hash: prev_ratum,
                            }
                            .encode();
                            let manifest = sha256_bytes(&payload);
                            let ph = proposal_hash(CLASS_SIGNAL, unit, &manifest, &manifest, now_s);
                            let prop_ix = propose_raw_of(unit, ppk, ph, CLASS_SIGNAL, unit, manifest, &payload, &[unit]);
                            let prop_sig = sign_and_confirm_devnet(&rpc, &[prop_ix], ppk, &[(pseed, ppk)])?;
                            Ok::<([u8; 32], [u8; 32], u64, String, [u8; 32], Pubkey), String>((
                                ph, prev_ratum, cur_h, prop_sig, pseed, ppk,
                            ))
                        })
                        .await
                        .map_err(|e| format!("join propose: {e}"))
                        .and_then(|x| x);
                        match prop_res {
                            Err(e) => json!({ "ok": false, "error": e }),
                            Ok((ph, prev_ratum, _cur_h, propose_sig, pseed, ppk)) => {
                                let bft_req = BftVoteRequest {
                                    unit,
                                    proposal_hash: ph,
                                    book_merkle_root: root,
                                    poh_count,
                                    prev_ratum_hash: prev_ratum,
                                    choice: VOTE_PRO,
                                };
                                let mut pub_sigs: Vec<PqStarkPubSig> = Vec::new();
                                let mut voter_holders: Vec<Pubkey> = Vec::new();
                                let mut peer_reports: Vec<serde_json::Value> = Vec::new();

                                // 1. Local node signs with its own private Chained DM4-FORS keypair
                                let local_sig = skp.sign_vote(&ph, unit, VOTE_PRO);
                                if local_sig.verify(&ph, unit, VOTE_PRO) {
                                    pub_sigs.push(local_sig);
                                    voter_holders.push(h_pk);
                                    peer_reports.push(json!({
                                        "peer": "self",
                                        "holder": h_pk.to_string(),
                                        "accepted": true,
                                        "pub_stark_verified": true,
                                    }));
                                }
                                // 2. Collect ONLY PUBLIC `PqStarkPubSig`s from remote peers over ML-KEM-1024 QUIC!
                                for (pspec, paddr) in &peer_list {
                                    let (rtx, rrx) = tokio::sync::oneshot::channel();
                                    let _ = btx.send((paddr.clone(), bft_req.clone(), rtx));
                                    match tokio::time::timeout(Duration::from_secs(15), rrx).await {
                                        Ok(Ok(Ok((resp, agreed_pq)))) if resp.accepted => {
                                            let holder = Pubkey::new_from_array(resp.holder);
                                            let mldsa_ok = swarmclock_sign::verify(
                                                &resp.mldsa_pk,
                                                "swarmclock:bft-quic:v1",
                                                &ph,
                                                &resp.mldsa_sig,
                                            );
                                            if let Some(psig) = resp.stark_pub_sig {
                                                let sig_ok = psig.verify(&ph, unit, VOTE_PRO);
                                                if agreed_pq && mldsa_ok && sig_ok {
                                                    pub_sigs.push(psig);
                                                    voter_holders.push(holder);
                                                    peer_reports.push(json!({
                                                        "peer": pspec,
                                                        "holder": holder.to_string(),
                                                        "agreed_ml_kem_1024": agreed_pq,
                                                        "mldsa_verified": mldsa_ok,
                                                        "pub_stark_verified": sig_ok,
                                                        "accepted": true,
                                                    }));
                                                } else {
                                                    peer_reports.push(json!({ "peer": pspec, "accepted": false, "reason": "pub_stark_sig_invalid" }));
                                                }
                                            } else {
                                                peer_reports.push(json!({ "peer": pspec, "accepted": false, "reason": "missing_stark_pub_sig" }));
                                            }
                                        }
                                        Ok(Ok(Ok((resp, _)))) => peer_reports.push(json!({ "peer": pspec, "accepted": false, "reason": resp.reason })),
                                        _ => peer_reports.push(json!({ "peer": pspec, "accepted": false, "reason": "peer_timeout_or_unreachable" })),
                                    }
                                }
                                // 3. Aggregate ALL public signatures into ONE "PQSTARK2" FRI-STARK proof and land on Devnet!
                                let rpc_l = dcfg.rpc.clone();
                                let land_res = tokio::task::spawn_blocking(move || {
                                    // Include floor seat's own Chained DM4-FORS public sig if floor != node holder
                                    if !voter_holders.iter().any(|pk| *pk == ppk) {
                                        let floor_seed = sha256_bytes(&[b"swarmclockd:floor-pq-stark:v2".as_slice(), &pseed].concat());
                                        let floor_kp = PqStarkKeypair::from_seed(&floor_seed, 1);
                                        let expected_root = floor_kp.pq_root_bytes();
                                        let matches = devnet_get_account_data(&rpc_l, &pq_key_pda(unit, &ppk))
                                            .and_then(|d| PqKeyView::parse(&d))
                                            .is_some_and(|kv| kv.root == expected_root);
                                        if !matches {
                                            let reg_ix = register_pq_key(ppk, unit, expected_root, 6);
                                            let _ = sign_and_confirm_devnet(&rpc_l, &[reg_ix], ppk, &[(pseed, ppk)])?;
                                        }
                                        pub_sigs.push(floor_kp.sign_vote(&ph, unit, VOTE_PRO));
                                        voter_holders.push(ppk);
                                    }
                                    let batch = prove_pq_pub_batch(ph, unit, VOTE_PRO, &pub_sigs, 8)
                                        .map_err(|e| format!("prove_pq_pub_batch: {e}"))?;
                                    let now_ms = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .unwrap()
                                        .as_millis() as u64;
                                    let batch_id = now_ms;
                                    let _ = sign_and_confirm_devnet(
                                        &rpc_l,
                                        &[pq_stark_open(ppk, batch_id, unit, ph, VOTE_PRO, batch.proof_bytes.len() as u32)],
                                        ppk,
                                        &[(pseed, ppk)],
                                    )?;
                                    upload_stark_chunks_devnet(&rpc_l, &pseed, ppk, batch_id, &batch.proof_bytes)?;
                                    let step_ix = pq_stark_step(
                                        ppk,
                                        batch_id,
                                        batch.public.log_k,
                                        batch.public.total_weight,
                                        batch.public.committee_eval1,
                                        batch.public.committee_eval2,
                                        0,
                                        4,
                                    );
                                    let step_sig = sign_and_confirm_devnet(
                                        &rpc_l,
                                        &[cu_limit_ix(1_400_000), step_ix],
                                        ppk,
                                        &[(pseed, ppk)],
                                    )?;
                                    let verify_ix = pq_stark_verify_slice(
                                        ppk,
                                        batch_id,
                                        unit,
                                        ph,
                                        batch.public.log_k,
                                        batch.public.total_weight,
                                        batch.public.committee_eval1,
                                        batch.public.committee_eval2,
                                        &voter_holders,
                                        Some((4, 8)),
                                    );
                                    let verify_sig = sign_and_confirm_devnet(
                                        &rpc_l,
                                        &[cu_limit_ix(1_400_000), verify_ix],
                                        ppk,
                                        &[(pseed, ppk)],
                                    )?;
                                    let seal_sig = sign_and_confirm_devnet(
                                        &rpc_l,
                                        &[seal_with_lineage(ppk, ph, unit)],
                                        ppk,
                                        &[(pseed, ppk)],
                                    )?;
                                    let sess_bytes = devnet_get_account_data(&rpc_l, &session_pda(&ph, unit))
                                        .ok_or_else(|| "missing sealed session".to_string())?;
                                    let sess = SessionView::parse(&sess_bytes).ok_or("bad session")?;
                                    if sess.state != STATE_PASSED {
                                        return Err(format!("expected RATUM, got state {}", sess.state));
                                    }
                                    let height = devnet_get_account_data(&rpc_l, &lineage_pda(unit))
                                        .and_then(|d| LineageView::parse(&d))
                                        .map(|lv| lv.height)
                                        .unwrap_or(0);
                                    let holders_str: Vec<String> = voter_holders.iter().map(|pk| pk.to_string()).collect();
                                    Ok::<(String, String, String, usize, Vec<String>, u64), String>((
                                        step_sig,
                                        verify_sig,
                                        seal_sig,
                                        batch.proof_bytes.len(),
                                        holders_str,
                                        height,
                                    ))
                                })
                                .await
                                .map_err(|e| format!("join stark land: {e}"))
                                .and_then(|x| x);
                                match land_res {
                                    Ok((step_sig, verify_sig, seal_sig, proof_bytes, holders, height)) => {
                                        let ph_hex = hex_encode(&ph);
                                        let prev_hex = hex_encode(&prev_ratum);
                                        let root_hex = hex_encode(&root);
                                        let fs = rep.lock().unwrap().record_ratum(&ph_hex, &nid, &holders);
                                        let dcfg_sync = dcfg.clone();
                                        let lp_sync = latest_proof.clone();
                                        let pbr_sync = proofs_by_root.clone();
                                        let r2_slot = tokio::task::spawn_blocking(move || {
                                            dcfg_sync
                                                .r2_sync_dir
                                                .as_ref()
                                                .and_then(|dir| sync_votes_to_r2(&dcfg_sync.rpc, dir, lp_sync, pbr_sync).ok())
                                        })
                                        .await
                                        .ok()
                                        .flatten();
                                        {
                                            let mut m = met.lock().unwrap();
                                            m.checkpoints_submitted += 1;
                                            m.checkpoints_sealed += 1;
                                            m.lineage_height = height;
                                            m.last_checkpoint_root = Some(root_hex.clone());
                                            m.last_checkpoint_sig = Some(seal_sig.clone());
                                            m.last_checkpoint_proposal = Some(ph_hex.clone());
                                            m.last_ratum_proposal = Some(ph_hex.clone());
                                            m.rep_state_sha256 = Some(fs.state_sha256.clone());
                                            if let Some(s) = r2_slot {
                                                m.last_r2_sync_slot = Some(s);
                                            }
                                        }
                                        let cnt = c.load(Ordering::SeqCst);
                                        let plist: Vec<String> = ps.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                                        let m = met.lock().unwrap().clone();
                                        persist_state(&sp, &nid, &addrs, &st, cnt, &plist, &m);
                                        json!({
                                            "ok": true,
                                            "mode": "trustless-multi-peer-pubsig-pqstark2",
                                            "shared_private_keys": false,
                                            "state": "RATUM",
                                            "proposal_hash": ph_hex,
                                            "prev_ratum_hash": prev_hex,
                                            "book_merkle_root": root_hex,
                                            "proof_bytes": proof_bytes,
                                            "propose_sig": propose_sig,
                                            "stark_step_sig": step_sig,
                                            "stark_verify_sig": verify_sig,
                                            "seal_with_lineage_sig": seal_sig,
                                            "lineage_height": height,
                                            "voters": holders.len(),
                                            "peers": peer_reports,
                                            "rep_state_sha256": fs.state_sha256,
                                            "r2_synced_slot": r2_slot,
                                        })
                                    }
                                    Err(e) => json!({ "ok": false, "error": e, "peers": peer_reports }),
                                }
                            }
                        }
                    } else if first.starts_with("POST /seal-peer-bft") {
                        // Trustless multi-peer PQ BFT: every peer signs with its OWN private WOTS+-128 + ML-DSA-87
                        // key over ML-KEM-1024 QUIC (`ec/swarmclock-bft/v1`); ZERO shared private keys!
                        let (root, poh_count, book_entries, latest_proof, proofs_by_root) = {
                            let g = st.lock().unwrap();
                            let lp = if g.book.is_empty() {
                                None
                            } else {
                                format_book_proof_json(&g.book, g.book.len() - 1)
                            };
                            let pbr = build_proofs_by_root(&g.book, 64);
                            (g.book.root(), g.clock.head().count, g.book.len(), lp, pbr)
                        };
                        let peer_list: Vec<(String, EndpointAddr)> = ps.lock().unwrap().clone();
                        let payer_opt = dcfg.payer.clone();
                        let rpc = dcfg.rpc.clone();
                        let unit = dcfg.unit;
                        let last_r = met.lock().unwrap().last_ratum_proposal.clone();
                        let prop_res = tokio::task::spawn_blocking(move || {
                            let payer_path = payer_opt
                                .as_ref()
                                .ok_or_else(|| "--devnet-payer required for /seal-peer-bft".to_string())?;
                            let (pseed, ppk) = load_solana_payer_file(payer_path)?;
                            let (prev_ratum, cur_h) = resolve_prev_ratum(&rpc, unit, last_r.as_deref());
                            let now_s = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap()
                                .as_secs();
                            let payload = CheckpointPayload {
                                timestamp_s: now_s,
                                poh_count,
                                book_entries: book_entries as u64,
                                book_merkle_root: root,
                                prev_ratum_hash: prev_ratum,
                            }
                            .encode();
                            let manifest = sha256_bytes(&payload);
                            let ph = proposal_hash(CLASS_SIGNAL, unit, &manifest, &manifest, now_s);
                            let prop_ix = propose_raw_of(unit, ppk, ph, CLASS_SIGNAL, unit, manifest, &payload, &[unit]);
                            let prop_sig = sign_and_confirm_devnet(&rpc, &[prop_ix], ppk, &[(pseed, ppk)])?;
                            Ok::<([u8; 32], [u8; 32], u64, String, [u8; 32], Pubkey), String>((
                                ph, prev_ratum, cur_h, prop_sig, pseed, ppk,
                            ))
                        })
                        .await
                        .map_err(|e| format!("join propose: {e}"))
                        .and_then(|x| x);
                        match prop_res {
                            Err(e) => json!({ "ok": false, "error": e }),
                            Ok((ph, prev_ratum, _cur_h, propose_sig, pseed, ppk)) => {
                                let bft_req = BftVoteRequest {
                                    unit,
                                    proposal_hash: ph,
                                    book_merkle_root: root,
                                    poh_count,
                                    prev_ratum_hash: prev_ratum,
                                    choice: VOTE_PRO,
                                };
                                let mut verified_votes: Vec<(Pubkey, PqVoteSignature)> = Vec::new();
                                let mut peer_reports: Vec<serde_json::Value> = Vec::new();
                                // 1. Sign our own local independent WOTS+-128 vote first (auto-rotates pq_epoch if exhausted!)
                                let local_alloc = allocate_or_rotate_wots_leaf(
                                    &pq_st,
                                    &met,
                                    &pw_seed,
                                    &h_seed,
                                    &h_pk,
                                    &dcfg.rpc,
                                    unit,
                                    dcfg.payer.as_deref(),
                                );
                                if let Ok((li, active_tree)) = local_alloc {
                                    let wsig = active_tree.sign_vote(&ph, VOTE_PRO, li);
                                    if verify_pq_vote_host(&active_tree.root(), active_tree.height(), unit, &h_pk, &ph, VOTE_PRO, &wsig) {
                                        verified_votes.push((h_pk, wsig));
                                        peer_reports.push(json!({
                                            "peer": "self",
                                            "holder": h_pk.to_string(),
                                            "leaf_idx": li,
                                            "accepted": true,
                                            "pq_verified": true,
                                        }));
                                    }
                                }
                                // 2. Collect independent PQ WOTS+-128 + ML-DSA-87 votes from remote peers over ML-KEM-1024 QUIC!
                                for (pspec, paddr) in &peer_list {
                                    let (rtx, rrx) = tokio::sync::oneshot::channel();
                                    let _ = btx.send((paddr.clone(), bft_req.clone(), rtx));
                                    match tokio::time::timeout(Duration::from_secs(15), rrx).await {
                                        Ok(Ok(Ok((resp, agreed_pq)))) if resp.accepted => {
                                            let holder = Pubkey::new_from_array(resp.holder);
                                            let wots_arr: Result<[u8; 720], _> = resp.wots_sig.clone().try_into();
                                            let mldsa_ok = swarmclock_sign::verify(
                                                &resp.mldsa_pk,
                                                "swarmclock:bft-quic:v1",
                                                &ph,
                                                &resp.mldsa_sig,
                                            );
                                            if let Ok(wots_sig) = wots_arr {
                                                let psig = PqVoteSignature {
                                                    leaf_idx: resp.leaf_idx,
                                                    wots_sig,
                                                    auth_path: resp.auth_path.clone(),
                                                };
                                                let wots_ok = verify_pq_vote_host(
                                                    &resp.pq_root,
                                                    resp.pq_height,
                                                    unit,
                                                    &holder,
                                                    &ph,
                                                    VOTE_PRO,
                                                    &psig,
                                                );
                                                if agreed_pq && mldsa_ok && wots_ok {
                                                    verified_votes.push((holder, psig));
                                                    peer_reports.push(json!({
                                                        "peer": pspec,
                                                        "holder": holder.to_string(),
                                                        "leaf_idx": resp.leaf_idx,
                                                        "agreed_ml_kem_1024": agreed_pq,
                                                        "mldsa_verified": mldsa_ok,
                                                        "wots_verified": wots_ok,
                                                        "accepted": true,
                                                    }));
                                                } else {
                                                    peer_reports.push(json!({
                                                        "peer": pspec,
                                                        "accepted": false,
                                                        "reason": "signature_verification_failed",
                                                    }));
                                                }
                                            }
                                        }
                                        Ok(Ok(Ok((resp, _)))) => {
                                            peer_reports.push(json!({
                                                "peer": pspec,
                                                "accepted": false,
                                                "reason": resp.reason,
                                            }));
                                        }
                                        _ => {
                                            peer_reports.push(json!({
                                                "peer": pspec,
                                                "accepted": false,
                                                "reason": "peer_timeout_or_unreachable",
                                            }));
                                        }
                                    }
                                }
                                // 3. Land every independent peer's `IX_ATTEST_PQ (59)` tx on Solana Devnet (coordinator is crank only!)
                                //    plus optional floor-payer independent WOTS+-128 vote if payer != node holder,
                                //    then seal + advance `SwarmClockLineage` atomically via `seal_with_lineage`!
                                let rpc_l = dcfg.rpc.clone();
                                let land_res = tokio::task::spawn_blocking(move || {
                                    let mut all_to_land = verified_votes.clone();
                                    if !all_to_land.iter().any(|(pk, _)| *pk == ppk) {
                                        let floor_seed = sha256_bytes(&[b"swarmclockd:floor-pq-wots:v1".as_slice(), &pseed].concat());
                                        let floor_tree = PqKeyTree::from_seed(&floor_seed, unit, &ppk, 6);
                                        let existing = devnet_get_account_data(&rpc_l, &pq_key_pda(unit, &ppk))
                                            .and_then(|d| PqKeyView::parse(&d));
                                        let used = match existing {
                                            Some(kv) if kv.root == floor_tree.root() => kv.used_bitmap,
                                            _ => {
                                                let reg_ix = register_pq_key(ppk, unit, floor_tree.root(), 6);
                                                let _ = sign_and_confirm_devnet(&rpc_l, &[reg_ix], ppk, &[(pseed, ppk)])?;
                                                0
                                            }
                                        };
                                        if let Some(leaf) = (0u16..64).find(|&l| (used & (1u64 << l)) == 0) {
                                            all_to_land.push((ppk, floor_tree.sign_vote(&ph, VOTE_PRO, leaf)));
                                        }
                                    }
                                    let mut attest_sigs = Vec::new();
                                    let mut landed_holders = Vec::new();
                                    for (holder, psig) in &all_to_land {
                                        let att_ix = attest_pq(ppk, *holder, ph, unit, VOTE_PRO, psig);
                                        let sig = sign_and_confirm_devnet(
                                            &rpc_l,
                                            &[cu_limit_ix(450_000), att_ix],
                                            ppk,
                                            &[(pseed, ppk)],
                                        )?;
                                        attest_sigs.push(sig);
                                        landed_holders.push(holder.to_string());
                                    }
                                    let seal_sig = sign_and_confirm_devnet(
                                        &rpc_l,
                                        &[seal_with_lineage(ppk, ph, unit)],
                                        ppk,
                                        &[(pseed, ppk)],
                                    )?;
                                    let sess_bytes = devnet_get_account_data(&rpc_l, &session_pda(&ph, unit))
                                        .ok_or_else(|| "missing sealed session".to_string())?;
                                    let sess = SessionView::parse(&sess_bytes).ok_or("bad session")?;
                                    if sess.state != STATE_PASSED {
                                        return Err(format!("expected RATUM, got state {}", sess.state));
                                    }
                                    let height = devnet_get_account_data(&rpc_l, &lineage_pda(unit))
                                        .and_then(|d| LineageView::parse(&d))
                                        .map(|lv| lv.height)
                                        .unwrap_or(0);
                                    Ok::<(Vec<String>, Vec<String>, String, u64), String>((
                                        attest_sigs,
                                        landed_holders,
                                        seal_sig,
                                        height,
                                    ))
                                })
                                .await
                                .map_err(|e| format!("join land: {e}"))
                                .and_then(|x| x);
                                match land_res {
                                    Ok((attest_sigs, landed_holders, seal_sig, height)) => {
                                        let ph_hex = hex_encode(&ph);
                                        let prev_hex = hex_encode(&prev_ratum);
                                        let root_hex = hex_encode(&root);
                                        let fs = rep.lock().unwrap().record_ratum(&ph_hex, &nid, &landed_holders);
                                        let dcfg_sync = dcfg.clone();
                                        let lp_sync = latest_proof.clone();
                                        let pbr_sync = proofs_by_root.clone();
                                        let r2_slot = tokio::task::spawn_blocking(move || {
                                            dcfg_sync
                                                .r2_sync_dir
                                                .as_ref()
                                                .and_then(|dir| sync_votes_to_r2(&dcfg_sync.rpc, dir, lp_sync, pbr_sync).ok())
                                        })
                                        .await
                                        .ok()
                                        .flatten();
                                        if !dcfg.agora_urls.is_empty() {
                                            let dcfg_ag = dcfg.clone();
                                            let who = format!("SwarmClock {}", &nid[..6]);
                                            let msg = format!(
                                                "Trustless {}-peer PQ WOTS+-128 RATUM sealed · PoH #{poh_count} · root {}… ← {}… · L1 height #{height}",
                                                landed_holders.len(),
                                                &root_hex[..10],
                                                &prev_hex[..10],
                                            );
                                            let met_ag = met.clone();
                                            tokio::task::spawn_blocking(move || {
                                                let ar = announce_agora_discussio(&dcfg_ag, &msg, &who);
                                                let sent = ar.iter().filter(|r| r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)).count() as u64;
                                                if sent > 0 {
                                                    met_ag.lock().unwrap().agora_pulses_sent += sent;
                                                }
                                            });
                                        }
                                        {
                                            let mut m = met.lock().unwrap();
                                            m.checkpoints_submitted += 1;
                                            m.checkpoints_sealed += 1;
                                            m.lineage_height = height;
                                            m.last_checkpoint_root = Some(root_hex.clone());
                                            m.last_checkpoint_sig = Some(seal_sig.clone());
                                            m.last_checkpoint_proposal = Some(ph_hex.clone());
                                            m.last_ratum_proposal = Some(ph_hex.clone());
                                            m.rep_state_sha256 = Some(fs.state_sha256.clone());
                                            if let Some(s) = r2_slot {
                                                m.last_r2_sync_slot = Some(s);
                                            }
                                        }
                                        let cnt = c.load(Ordering::SeqCst);
                                        let plist: Vec<String> = ps.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                                        let m = met.lock().unwrap().clone();
                                        persist_state(&sp, &nid, &addrs, &st, cnt, &plist, &m);
                                        json!({
                                            "ok": true,
                                            "mode": "trustless-multi-peer-wots128",
                                            "shared_private_keys": false,
                                            "state": "RATUM",
                                            "proposal_hash": ph_hex,
                                            "prev_ratum_hash": prev_hex,
                                            "book_merkle_root": root_hex,
                                            "propose_sig": propose_sig,
                                            "attest_pq_sigs": attest_sigs,
                                            "seal_with_lineage_sig": seal_sig,
                                            "lineage_height": height,
                                            "peers": peer_reports,
                                            "rep_state_sha256": fs.state_sha256,
                                            "r2_synced_slot": r2_slot,
                                        })
                                    }
                                    Err(e) => json!({ "ok": false, "error": e, "peers": peer_reports }),
                                }
                            }
                        }
                    } else if first.starts_with("POST /verify-lineage") {
                        match serde_json::from_str::<LineageClaim>(body_raw) {
                            Ok(claim) => {
                                let rep = verify_claim_against_devnet(&dcfg.rpc, &claim, 32);
                                if rep.verified {
                                    let mut m = met.lock().unwrap();
                                    m.last_ratum_proposal = Some(rep.head_proposal.clone());
                                    let cnt = c.load(Ordering::SeqCst);
                                    let plist: Vec<String> = ps.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                                    let mc = m.clone();
                                    drop(m);
                                    persist_state(&sp, &nid, &addrs, &st, cnt, &plist, &mc);
                                } else {
                                    met.lock().unwrap().lineage_mismatches_rejected += 1;
                                }
                                json!({ "ok": true, "report": rep })
                            }
                            Err(e) => json!({ "ok": false, "error": format!("bad LineageClaim JSON: {e}") }),
                        }
                    } else if first.starts_with("POST /announce-discussio") {
                        let (root, poh_count, book_entries) = {
                            let g = st.lock().unwrap();
                            (g.book.root(), g.clock.head().count, g.book.len())
                        };
                        let custom = serde_json::from_str::<serde_json::Value>(body_raw)
                            .ok()
                            .and_then(|v| v.get("text").and_then(|s| s.as_str()).map(String::from))
                            .unwrap_or_else(|| body_raw.trim().to_string());
                        let text = if custom.is_empty() {
                            format!(
                                "P2P ML-KEM-1024 / ML-DSA-87 swarm sync · PoH #{poh_count} · {book_entries} entries · root {}…",
                                &hex_encode(&root)[..10]
                            )
                        } else {
                            custom
                        };
                        let who = format!("SwarmClock {}", &nid[..6]);
                        let results = announce_agora_discussio(&dcfg, &text, &who);
                        let sent = results
                            .iter()
                            .filter(|r| r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false))
                            .count() as u64;
                        if sent > 0 {
                            met.lock().unwrap().agora_pulses_sent += sent;
                            let cnt = c.load(Ordering::SeqCst);
                            let plist: Vec<String> = ps.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                            let m = met.lock().unwrap().clone();
                            persist_state(&sp, &nid, &addrs, &st, cnt, &plist, &m);
                        }
                        json!({ "ok": sent > 0, "sent": sent, "unit": dcfg.unit, "text": text, "results": results })
                    } else if first.starts_with("POST /seal-checkpoint") {
                        let (root, poh_count, book_entries) = {
                            let g = st.lock().unwrap();
                            (g.book.root(), g.clock.head().count, g.book.len())
                        };
                        let last_r = met.lock().unwrap().last_ratum_proposal.clone();
                        let dcfg_s = dcfg.clone();
                        let rep_s = rep.clone();
                        let nid_s = nid.clone();
                        let seal_res = tokio::task::spawn_blocking(move || {
                            seal_devnet_checkpoint_stark(
                                &dcfg_s,
                                root,
                                poh_count,
                                book_entries,
                                last_r.as_deref(),
                                &rep_s,
                                &nid_s,
                            )
                        })
                        .await
                        .map_err(|e| format!("join seal: {e}"))
                        .and_then(|x| x);
                        match seal_res {
                            Ok(res) => {
                                let dcfg_sync = dcfg.clone();
                                let ph_hex = hex_encode(&res.proposal_hash);
                                let prev_hex = hex_encode(&res.prev_ratum_hash);
                                let root_hex = hex_encode(&root);
                                let (lp_s, pbr_s) = {
                                    let g = st.lock().unwrap();
                                    (
                                        if g.book.is_empty() { None } else { format_book_proof_json(&g.book, g.book.len() - 1) },
                                        build_proofs_by_root(&g.book, 64),
                                    )
                                };
                                let r2_slot = tokio::task::spawn_blocking(move || {
                                    dcfg_sync
                                        .r2_sync_dir
                                        .as_ref()
                                        .and_then(|dir| sync_votes_to_r2(&dcfg_sync.rpc, dir, lp_s, pbr_s).ok())
                                })
                                .await
                                .ok()
                                .flatten();
                                if !dcfg.agora_urls.is_empty() {
                                    let dcfg_ag = dcfg.clone();
                                    let who = format!("SwarmClock {}", &nid[..6]);
                                    let msg = format!(
                                        "RATUM FRI-STARK checkpoint sealed · PoH #{poh_count} · {book_entries} entries · root {}… ← {}… · {} PQ voters",
                                        &root_hex[..10],
                                        &prev_hex[..10],
                                        res.voters
                                    );
                                    let met_ag = met.clone();
                                    tokio::task::spawn_blocking(move || {
                                        let ar = announce_agora_discussio(&dcfg_ag, &msg, &who);
                                        let sent = ar.iter().filter(|r| r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)).count() as u64;
                                        if sent > 0 {
                                            met_ag.lock().unwrap().agora_pulses_sent += sent;
                                        }
                                    });
                                }
                                {
                                    let mut m = met.lock().unwrap();
                                    m.checkpoints_submitted += 1;
                                    m.checkpoints_sealed += 1;
                                    m.lineage_height = res.lineage_height;
                                    m.last_checkpoint_root = Some(root_hex.clone());
                                    m.last_checkpoint_sig = Some(res.seal_sig.clone());
                                    m.last_checkpoint_proposal = Some(ph_hex.clone());
                                    m.last_ratum_proposal = Some(ph_hex.clone());
                                    m.rep_state_sha256 = Some(res.rep_state_sha256.clone());
                                    if let Some(s) = r2_slot {
                                        m.last_r2_sync_slot = Some(s);
                                    }
                                }
                                let cnt = c.load(Ordering::SeqCst);
                                let plist: Vec<String> = ps.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                                let m = met.lock().unwrap().clone();
                                persist_state(&sp, &nid, &addrs, &st, cnt, &plist, &m);
                                json!({
                                    "ok": true,
                                    "state": "RATUM",
                                    "proposal_hash": ph_hex,
                                    "prev_ratum_hash": prev_hex,
                                    "book_merkle_root": root_hex,
                                    "poh_count": poh_count,
                                    "book_entries": book_entries,
                                    "propose_sig": res.propose_sig,
                                    "stark_sig": res.stark_sig,
                                    "seal_sig": res.seal_sig,
                                    "anchor_sig": res.anchor_sig,
                                    "lineage_height": res.lineage_height,
                                    "voters": res.voters,
                                    "rep_state_sha256": res.rep_state_sha256,
                                    "r2_synced_slot": r2_slot
                                })
                            }
                            Err(e) => json!({ "ok": false, "error": e }),
                        }
                    } else if first.starts_with("POST /anchor-lineage") {
                        let req_v = serde_json::from_str::<serde_json::Value>(body_raw).unwrap_or_default();
                        let ph_str = req_v
                            .get("proposal_hash")
                            .and_then(|v| v.as_str())
                            .map(String::from)
                            .or_else(|| met.lock().unwrap().last_ratum_proposal.clone());
                        match (dcfg.payer.clone(), ph_str.and_then(|s| parse_hex_32(&s).ok())) {
                            (Some(payer_path), Some(ph)) => {
                                let rpc = dcfg.rpc.clone();
                                let unit = dcfg.unit;
                                let anchor_res = tokio::task::spawn_blocking(move || {
                                    let (pseed, ppk) = load_solana_payer_file(&payer_path)?;
                                    let sig = sign_and_confirm_devnet(&rpc, &[anchor_lineage(ppk, ph, unit)], ppk, &[(pseed, ppk)])?;
                                    let height = devnet_get_account_data(&rpc, &lineage_pda(unit))
                                        .and_then(|d| LineageView::parse(&d))
                                        .map(|lv| lv.height)
                                        .unwrap_or(0);
                                    Ok::<(String, u64), String>((sig, height))
                                })
                                .await
                                .map_err(|e| format!("join anchor: {e}"))
                                .and_then(|x| x);
                                match anchor_res {
                                    Ok((sig, height)) => {
                                        let mut m = met.lock().unwrap();
                                        m.lineage_height = height;
                                        m.last_ratum_proposal = Some(hex_encode(&ph));
                                        let mc = m.clone();
                                        drop(m);
                                        let plist: Vec<String> = ps.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                                        persist_state(&sp, &nid, &addrs, &st, c.load(Ordering::SeqCst), &plist, &mc);
                                        json!({ "ok": true, "anchor_sig": sig, "proposal_hash": hex_encode(&ph), "lineage_height": height })
                                    }
                                    Err(e) => json!({ "ok": false, "error": e }),
                                }
                            }
                            _ => json!({ "ok": false, "error": "missing --devnet-payer or proposal_hash" }),
                        }
                    } else if first.starts_with("GET /rep") {
                        let fs = rep.lock().unwrap().fold_now();
                        json!({ "ok": true, "rep": fs })
                    } else if first.starts_with("POST /sync-votes") {
                        let (latest_proof, proofs_by_root) = {
                            let g = st.lock().unwrap();
                            (
                                if g.book.is_empty() { None } else { format_book_proof_json(&g.book, g.book.len() - 1) },
                                build_proofs_by_root(&g.book, 64),
                            )
                        };
                        match dcfg.r2_sync_dir.as_ref() {
                            Some(dir) => match sync_votes_to_r2(&dcfg.rpc, dir, latest_proof, proofs_by_root) {
                                Ok(slot) => {
                                    met.lock().unwrap().last_r2_sync_slot = Some(slot);
                                    let cnt = c.load(Ordering::SeqCst);
                                    let plist: Vec<String> = ps.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                                    let m = met.lock().unwrap().clone();
                                    persist_state(&sp, &nid, &addrs, &st, cnt, &plist, &m);
                                    json!({ "ok": true, "r2_synced_slot": slot })
                                }
                                Err(e) => json!({ "ok": false, "error": e }),
                            },
                            None => json!({ "ok": false, "error": "--r2-sync-dir not configured" }),
                        }
                    } else {
                        let g = st.lock().unwrap();
                        let head = g.clock.head();
                        let plist: Vec<String> = ps.lock().unwrap().iter().map(|(s, _)| s.clone()).collect();
                        let m = met.lock().unwrap().clone();
                        let (pq_ep, pq_rh_now, pq_h_now) = {
                            let ps_g = pq_st.lock().unwrap();
                            (ps_g.0, hex_encode(&ps_g.1.root()), ps_g.1.height())
                        };
                        json!({
                            "ok": true,
                            "node_id": nid,
                            "holder_pubkey": h_pk.to_string(),
                            "pq_epoch": pq_ep,
                            "pq_rotations": m.pq_rotations,
                            "pq_root": pq_rh_now,
                            "pq_stark_root": sk_rh,
                            "pq_height": pq_h_now,
                            "pq_next_leaf": m.pq_next_leaf,
                            "iroh_addrs": addrs,
                            "drive": "OnCause",
                            "persistent_identity": true,
                            "devnet_unit": dcfg.unit,
                            "devnet_signer_enabled": dcfg.payer.is_some(),
                            "auto_seal_enabled": dcfg.auto_seal && dcfg.payer.is_some(),
                            "auto_peer_bft": dcfg.auto_peer_bft,
                            "watch_causes": dcfg.watch_causes.as_ref().map(|p| p.display().to_string()),
                            "r2_sync_enabled": dcfg.r2_sync_dir.is_some(),
                            "poh_count": head.count,
                            "poh_hash": hex_encode(&head.hash),
                            "book_entries": g.book.len(),
                            "book_merkle_root": hex_encode(&g.book.root()),
                            "causes": c.load(Ordering::SeqCst),
                            "watched_causes_ingested": m.watched_causes_ingested,
                            "peers": plist,
                            "gossip_sent": m.gossip_sent,
                            "gossip_admitted": m.gossip_admitted,
                            "wal_synced_entries": m.wal_synced_entries,
                            "equivocations_rejected": m.equivocations_rejected,
                            "lineage_mismatches_rejected": m.lineage_mismatches_rejected,
                            "peer_bft_votes_signed": m.peer_bft_votes_signed,
                            "checkpoints_submitted": m.checkpoints_submitted,
                            "checkpoints_sealed": m.checkpoints_sealed,
                            "lineage_height": m.lineage_height,
                            "last_checkpoint_sig": m.last_checkpoint_sig,
                            "last_ratum_proposal": m.last_ratum_proposal,
                            "last_r2_sync_slot": m.last_r2_sync_slot,
                            "agora_urls": dcfg.agora_urls,
                            "agora_pulses_sent": m.agora_pulses_sent,
                            "rep_state_sha256": m.rep_state_sha256,
                        })
                    };
                    let body_s = body_json.to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body_s.len(),
                        body_s
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        }
    }

    #[allow(unreachable_code)]
    {
        _handle.shutdown();
        let _ = node.shutdown().await;
    }
    Ok(())
}

fn run_install_launchd(args: &[String]) -> Result<(), String> {
    let home = std::env::var("HOME").map_err(|_| "HOME not set".to_string())?;
    let label = arg_val(args, "--label").unwrap_or_else(|| "com.harmony.swarmclockd".into());
    let bin = arg_val(args, "--bin")
        .unwrap_or_else(|| format!("{home}/.harmony/bin/swarmclockd"));
    let listen = arg_val(args, "--listen").unwrap_or_else(|| "127.0.0.1:8944".into());
    let iroh_bind = arg_val(args, "--iroh-bind").unwrap_or_else(|| "127.0.0.1:18944".into());
    let state_file = arg_val(args, "--state");
    let devnet_payer = arg_val(args, "--devnet-payer");
    let devnet_unit = arg_val(args, "--devnet-unit").unwrap_or_else(|| "20261130".into());
    let r2_sync_dir = arg_val(args, "--r2-sync-dir");
    let watch_causes = arg_val(args, "--watch-causes");
    let checkpoint_every = arg_val(args, "--checkpoint-every").unwrap_or_else(|| "16".into());
    let auto_seal = args.iter().any(|a| a == "--auto-seal");
    let auto_peer_bft = args.iter().any(|a| a == "--auto-peer-bft");
    let peers = arg_vals(args, "--peer");
    let agora_urls = arg_vals(args, "--agora-url");

    let plist_dir = PathBuf::from(&home).join("Library").join("LaunchAgents");
    let log_dir = PathBuf::from(&home).join(".harmony").join("logs"); // at-rest: covered by logs:*.log in stores.json
    std::fs::create_dir_all(&plist_dir).map_err(|e| format!("mkdir LaunchAgents: {e}"))?;
    std::fs::create_dir_all(&log_dir).map_err(|e| format!("mkdir logs: {e}"))?;
    let plist_path = plist_dir.join(format!("{label}.plist"));
    let stdout_log = log_dir.join(format!("{label}.log")); // at-rest: covered by logs:*.log in stores.json

    let mut prog_args = vec![
        bin.clone(),
        "serve".into(),
        "--listen".into(),
        listen.clone(),
        "--iroh-bind".into(),
        iroh_bind.clone(),
        "--devnet-unit".into(),
        devnet_unit.clone(),
        "--checkpoint-every".into(),
        checkpoint_every,
    ];
    if auto_seal {
        prog_args.push("--auto-seal".into());
    }
    if auto_peer_bft {
        prog_args.push("--auto-peer-bft".into());
    }
    if let Some(wc) = watch_causes {
        prog_args.push("--watch-causes".into());
        prog_args.push(wc);
    }
    if let Some(sf) = state_file {
        prog_args.push("--state".into());
        prog_args.push(sf);
    }
    if let Some(dp) = devnet_payer {
        prog_args.push("--devnet-payer".into());
        prog_args.push(dp);
    }
    if let Some(ref rd) = r2_sync_dir {
        prog_args.push("--r2-sync-dir".into());
        prog_args.push(rd.clone());
    }
    for p in &peers {
        prog_args.push("--peer".into());
        prog_args.push(p.clone());
    }
    for u in &agora_urls {
        prog_args.push("--agora-url".into());
        prog_args.push(u.clone());
    }
    let args_xml: String = prog_args
        .iter()
        .map(|a| format!("    <string>{a}</string>"))
        .collect::<Vec<_>>()
        .join("\n");

    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
{args_xml}
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>Nice</key>
  <integer>10</integer>
  <key>StandardOutPath</key>
  <string>{stdout}</string>
  <key>StandardErrorPath</key>
  <string>{stdout}</string>
</dict>
</plist>
"#,
        label = label,
        args_xml = args_xml,
        stdout = stdout_log.display(),
    );
    std::fs::write(&plist_path, plist).map_err(|e| format!("write plist: {e}"))?;
    println!(
        "{}",
        json!({
            "ok": true,
            "label": label,
            "plist": plist_path.display().to_string(),
            "bin": bin,
            "listen": listen,
            "iroh_bind": iroh_bind,
            "devnet_unit": devnet_unit,
            "peers": peers,
        })
    );
    Ok(())
}

async fn run_peer_rehearsal(args: &[String]) -> Result<(), String> {
    let n_nodes: usize = arg_val(args, "--nodes").and_then(|s| s.parse().ok()).unwrap_or(3).max(3);
    let mut nodes = Vec::with_capacity(n_nodes);
    let mut signers = Vec::with_capacity(n_nodes);
    let mut wots_trees = Vec::with_capacity(n_nodes);
    let mut validators = Vec::with_capacity(n_nodes);
    let mut holders = Vec::with_capacity(n_nodes);

    let unit = 20261128u64;
    for i in 0..n_nodes {
        let seed = [0x30u8.wrapping_add(i as u8); 32];
        let signer = Arc::new(Signer::from_seed(&seed).map_err(|e| format!("signer {i}: {e}"))?);
        let holder = Pubkey::new_from_array(sha256_bytes(&[b"swarmclockd-holder".as_slice(), &seed].concat()));
        let wots = WinternitzTree::from_seed(&sha256_bytes(&[b"swarmclockd-wots".as_slice(), &seed].concat()), 4)
            .map_err(|e| format!("wots {i}: {e:?}"))?;
        let cred = MemberCredential::issue_pq_only(unit, holder, &signer, Some(wots.root()))
            .map_err(|e| format!("cred {i}: {e:?}"))?;
        let node = SwarmNode::bind_with_key(
            PohClock::from_genesis(&format!("swarmclockd-peer-{i}")),
            SwarmMembrane::new(default_policy("branch"), 32),
            signer.clone(),
            SecretKey::from_bytes(&sha256_bytes(&[b"rehearsal-iroh".as_slice(), &seed].concat())),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .await
        .map_err(|e| format!("bind node {i}: {e}"))?;
        validators.push(Validator { credential: cred, weight: 1 });
        signers.push(signer);
        wots_trees.push(wots);
        holders.push(holder);
        nodes.push(node);
    }

    let proposal_hash = sha256_bytes(b"swarmclockd-live-peer-checkpoint-1");
    let checkpoint_root = sha256_bytes(b"swarmclockd-live-book-root-1");
    let committee = Committee::with_rule(unit, validators, QuorumRule::BranchTwoOfThree)
        .map_err(|e| format!("committee: {e}"))?;
    let mut round = BftRound::with_mode(
        committee.clone(),
        1,
        0,
        proposal_hash,
        SignatureMode::PostQuantumOnly,
    );

    let coord_addr = nodes[0].addr();
    let mut delivered = 0usize;
    let mut pq_agreed = 0usize;
    let mut votes = Vec::with_capacity(n_nodes);

    for i in 0..n_nodes {
        let vote = SignedBftVote::sign_pq_only(
            1,
            0,
            unit,
            proposal_hash,
            checkpoint_root,
            64,
            VOTE_PRO,
            holders[i],
            &signers[i],
            Some(&mut wots_trees[i]),
        )
        .map_err(|e| format!("sign pq vote {i}: {e}"))?;
        let vote_bytes = serde_json::to_vec(&vote).map_err(|e| e.to_string())?;
        let head = nodes[i].state().lock().unwrap().clock.head();
        let env = Envelope::seal(
            &signers[i],
            EnvelopeKind::Cause,
            1,
            head,
            Labels::new(Conf::C1Hive, Integ::T2Verified),
            &Compartments::of(["branch"]),
            false,
            vote_bytes,
        )
        .map_err(|e| format!("seal env {i}: {e}"))?;
        if i > 0 {
            let (admitted, agreed_pq) = nodes[i]
                .send_envelope(coord_addr.clone(), &env)
                .await
                .map_err(|e| format!("quic gossip {i}->0: {e}"))?;
            if admitted {
                delivered += 1;
            }
            if agreed_pq {
                pq_agreed += 1;
            }
        }
        votes.push(vote);
    }

    let mut received_over_quic = 0usize;
    for _ in 1..n_nodes {
        if let Some(adm) = nodes[0].recv().await {
            if adm.agreed_pq {
                received_over_quic += 1;
            }
        }
    }
    for v in votes {
        round.ingest_vote(v).map_err(|e| format!("ingest vote: {e}"))?;
    }
    let cert = round
        .finalize(checkpoint_root, VOTE_PRO)
        .map_err(|e| format!("finalize quorum: {e}"))?;
    cert.verify(&committee).map_err(|e| format!("verify cert: {e}"))?;
    let coord_root = nodes[0].state().lock().unwrap().book.root();

    for node in nodes {
        let _ = node.shutdown().await;
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "schema": "swarmclockd.peer.rehearsal/v1",
            "nodes": n_nodes,
            "quic_gossip_delivered": delivered,
            "quic_received_ml_kem_1024": received_over_quic,
            "ml_kem_1024_agreed": pq_agreed,
            "signature_mode": "PostQuantumOnly (ML-DSA-87 + Winternitz WOTS+)",
            "quorum_voters": cert.signer_pubkeys().len(),
            "proposal_hash": hex_encode(&proposal_hash),
            "coordinator_book_root": hex_encode(&coord_root),
            "sealed": true,
        }))
        .unwrap()
    );
    Ok(())
}

fn build_votes_snapshot_json(
    rpc: &str,
    latest_proof: Option<serde_json::Value>,
    proofs_by_root: serde_json::Map<String, serde_json::Value>,
) -> Result<(u64, usize, String), String> {
    const SWARMGOV_ID: &str = "AJdsmjxQjHnBxDEdRxwEk2UMRW7bgNmvEMUwMziRTyab";
    let slot = devnet_rpc(rpc, "getSlot", json!([]))?.as_u64().unwrap_or(0);
    let bh = devnet_rpc(rpc, "getLatestBlockhash", json!([]))
        .ok()
        .and_then(|v| v["value"]["blockhash"].as_str().map(String::from));
    let accs = devnet_rpc(rpc, "getProgramAccounts", json!([SWARMGOV_ID, { "encoding": "base64" }]))?;
    let mut props: std::collections::HashMap<String, (String, bool, Option<CheckpointPayload>)> =
        std::collections::HashMap::new();
    let mut regs: std::collections::HashMap<u64, (String, String)> = std::collections::HashMap::new();
    let mut lineages = serde_json::Map::new();
    let mut raw_sess: Vec<Vec<u8>> = Vec::new();
    let states = ["VOTING", "RATUM", "IRRITUM", "DEADLOCK", "EXPIRED"];
    let classes = ["CODEX", "SIGNAL", "TREASURY", "SEAT", "ACT"];
    let rd64 = |d: &[u8], o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
    let rd32 = |d: &[u8], o: usize| u32::from_le_bytes(d[o..o + 4].try_into().unwrap());
    for a in accs.as_array().into_iter().flatten() {
        let Some(b64) = a["account"]["data"][0].as_str() else { continue; };
        let Ok(d) = base64::engine::general_purpose::STANDARD.decode(b64) else { continue; };
        if d.len() < 2 || d[1] != 8 { continue; }
        if d[0] == 30 && d.len() == 83 {
            if let Some(lv) = LineageView::parse(&d) {
                lineages.insert(
                    lv.unit.to_string(),
                    json!({
                        "unit": lv.unit,
                        "height": lv.height,
                        "last_ratum_hash": hex_encode(&lv.last_ratum_hash),
                        "last_book_root": hex_encode(&lv.last_book_root),
                    }),
                );
            }
        } else if d[0] == 8 && d.len() >= 256 {
            let cls = (d[34] & 0x7f) as usize;
            let plen = ((d[254] as usize) | ((d[255] as usize) << 8)).min(768).min(d.len().saturating_sub(256));
            let pl = &d[256..256 + plen];
            let cp = if cls == 1 { CheckpointPayload::decode(pl) } else { None };
            let kind = if cp.is_some() || (cls == 1 && pl.get(1) == Some(&0x53)) {
                "SWARMCLOCK CHECKPOINT"
            } else if cls == 1 && pl.get(1) == Some(&0x52) {
                "RELEASE SEAL"
            } else {
                classes.get(cls).copied().unwrap_or("PROPOSAL")
            };
            props.insert(hex_encode(&d[2..34]), (kind.to_string(), d[123] != 0, cp));
        } else if d[0] == 5 && d.len() >= 468 {
            let u = rd64(&d, 2);
            let nlen = (d[274] as usize).min(64).min(d.len().saturating_sub(275));
            let nm = String::from_utf8_lossy(&d[275..275 + nlen]).trim().to_string();
            let mut ch = 0usize;
            for k in 0..12 {
                if 468 + k * 49 + 32 < d.len() && d[468 + k * 49 + 32] != 0 {
                    ch += 1;
                }
            }
            regs.insert(
                u,
                (
                    if nm.is_empty() { format!("Swarm #{u}") } else { nm },
                    if ch <= 3 { "PQ WOTS+".into() } else { "PQ STARK".into() },
                ),
            );
        } else if d[0] == 9 && d.len() >= 117 {
            raw_sess.push(d);
        }
    }
    let mut sessions: Vec<(bool, u64, serde_json::Value)> = raw_sess
        .into_iter()
        .map(|d| {
            let ph = hex_encode(&d[2..34]);
            let u = rd64(&d, 34);
            let dl = rd64(&d, 42);
            let st = d[79] as usize;
            let open = st == 0;
            let (kind, executed, cp) = props.get(&ph).cloned().unwrap_or_else(|| ("PROPOSAL".into(), false, None));
            let (swarm_name, sig_mode) = regs.get(&u).cloned().unwrap_or_else(|| (format!("Swarm #{u}"), "PQ WOTS+".into()));
            let mut row = json!({
                "proposal_hash": ph,
                "unit": u,
                "swarm_name": swarm_name,
                "kind": kind,
                "signature_mode": sig_mode,
                "state": states.get(st).copied().unwrap_or("UNKNOWN"),
                "open": open,
                "deadline_slot": dl,
                "slots_left": dl.saturating_sub(slot),
                "chairs_pro": d[74],
                "chairs_contra": d[75],
                "chairs_abstain": d[76],
                "floor_pro": rd64(&d, 50),
                "floor_contra": rd64(&d, 58),
                "floor_abstain": rd64(&d, 66),
                "votes_cast": rd32(&d, 105),
                "executed": executed,
            });
            if let Some(c) = cp {
                if let Some(obj) = row.as_object_mut() {
                    obj.insert("poh_count".into(), json!(c.poh_count));
                    obj.insert("book_entries".into(), json!(c.book_entries));
                    obj.insert("book_merkle_root".into(), json!(hex_encode(&c.book_merkle_root)));
                    if c.prev_ratum_hash != [0u8; 32] {
                        obj.insert("prev_ratum_hash".into(), json!(hex_encode(&c.prev_ratum_hash)));
                    }
                }
            }
            (open, dl, row)
        })
        .collect();
    sessions.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let total = sessions.len();
    let top: Vec<serde_json::Value> = sessions.into_iter().take(64).map(|x| x.2).collect();
    let now_s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let payload = serde_json::to_string_pretty(&json!({
        "ok": true,
        "rpc": rpc,
        "program": SWARMGOV_ID,
        "slot": slot,
        "blockhash": bh,
        "snapshot_at": now_s,
        "total": total,
        "lineages": lineages,
        "latest_proof": latest_proof,
        "proofs_by_root": proofs_by_root,
        "sessions": top,
    }))
    .unwrap();
    Ok((slot, total, payload))
}

fn sync_votes_to_r2(
    rpc: &str,
    sync_dir: &Path,
    latest_proof: Option<serde_json::Value>,
    proofs_by_root: serde_json::Map<String, serde_json::Value>,
) -> Result<u64, String> {
    let (slot, _total, payload) = build_votes_snapshot_json(rpc, latest_proof, proofs_by_root)?;
    let tmp = std::env::temp_dir().join("swarmclock-votes-r2.json");
    std::fs::write(&tmp, &payload).map_err(|e| format!("write tmp snapshot: {e}"))?;
    let npx = if Path::new("/opt/homebrew/bin/npx").exists() {
        "/opt/homebrew/bin/npx"
    } else {
        "npx"
    };
    let mut ok_buckets = 0usize;
    let mut last_err = String::new();
    for bucket in ["optimism-fit-vault", "swarmbook-devnet-vault"] {
        let target = format!("{bucket}/swarm-votes/devnet.json");
        let out = std::process::Command::new(npx)
            .current_dir(sync_dir)
            .env("PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
            .args([
                "--yes",
                "wrangler",
                "r2",
                "object",
                "put",
                &target,
                "--file",
                tmp.to_str().unwrap_or("/tmp/swarmclock-votes-r2.json"),
                "--content-type",
                "application/json",
                "--remote",
                "-c",
                "wrangler.optimism-fit.jsonc",
            ])
            .output()
            .map_err(|e| format!("wrangler r2 put {bucket}: {e}"))?;
        if out.status.success() {
            ok_buckets += 1;
        } else {
            last_err = format!(
                "wrangler r2 put {bucket} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    if ok_buckets == 0 {
        return Err(last_err);
    }
    Ok(slot)
}

fn run_snapshot_votes(args: &[String]) -> Result<(), String> {
    let rpc = arg_val(args, "--rpc").unwrap_or_else(|| "https://api.devnet.solana.com".into());
    let out_path = arg_val(args, "--out");
    let (slot, total, payload) = build_votes_snapshot_json(&rpc, None, serde_json::Map::new())?;
    if let Some(p) = out_path {
        std::fs::write(&p, &payload).map_err(|e| format!("write {p}: {e}"))?;
        println!("{}", json!({ "ok": true, "out": p, "slot": slot, "total": total }));
    } else {
        println!("{payload}");
    }
    Ok(())
}

fn run_verify_lineage(args: &[String]) -> Result<(), String> {
    let rpc = arg_val(args, "--rpc").unwrap_or_else(|| "https://api.devnet.solana.com".into());
    let claim_file = arg_val(args, "--claim-file")
        .ok_or_else(|| "usage: swarmclockd verify-lineage --claim-file <claim.json> [--rpc ...]".to_string())?;
    let raw = std::fs::read(&claim_file).map_err(|e| format!("read {claim_file}: {e}"))?;
    let claim: LineageClaim = serde_json::from_slice(&raw).map_err(|e| format!("parse LineageClaim: {e}"))?;
    let rep = verify_claim_against_devnet(&rpc, &claim, 32);
    println!("{}", serde_json::to_string_pretty(&rep).unwrap());
    if rep.verified {
        Ok(())
    } else {
        Err(rep.reason.unwrap_or_else(|| "lineage verification failed".into()))
    }
}

fn system_transfer_ix(from: Pubkey, to: Pubkey, lamports: u64) -> Instruction {
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: Pubkey::new_from_array([0u8; 32]),
        accounts: vec![
            solana_instruction::AccountMeta::new(from, true),
            solana_instruction::AccountMeta::new(to, false),
        ],
        data,
    }
}

fn run_found_peer_branch(args: &[String]) -> Result<(), String> {
    let rpc = arg_val(args, "--rpc").unwrap_or_else(|| "https://api.devnet.solana.com".into());
    let unit: u64 = arg_val(args, "--unit")
        .and_then(|s| s.parse().ok())
        .ok_or("usage: swarmclockd found-peer-branch --unit <u64> --payer <key.json> --chair <pk>...")?;
    let name = arg_val(args, "--name").unwrap_or_else(|| "SWARMCLOCK TRUSTLESS".into());
    let payer_path = arg_val(args, "--payer").ok_or("--payer <key.json> required")?;
    let chair_strs = arg_vals(args, "--chair");
    if chair_strs.is_empty() {
        return Err("at least one --chair <pubkey> required".into());
    }
    let chairs: Vec<Pubkey> = chair_strs
        .iter()
        .map(|s| Pubkey::from_str(s).map_err(|e| format!("bad chair {s}: {e}")))
        .collect::<Result<_, _>>()?;
    let (payer_seed, payer_pk) = load_solana_payer_file(Path::new(&payer_path))?;
    if devnet_get_account_data(&rpc, &registry_pda(unit)).is_some() {
        println!("{}", json!({ "ok": true, "unit": unit, "already_exists": true }));
        return Ok(());
    }
    let mint = derive_unit_signer(&format!("peer-branch-mint-{unit}").into_bytes(), &payer_seed)?;
    if devnet_get_account_data(&rpc, &mint.1).is_none() {
        let rent = devnet_rpc_retry(&rpc, "getMinimumBalanceForRentExemption", json!([82]))?
            .as_u64()
            .unwrap_or(1_461_600);
        let mut cdata = Vec::with_capacity(52);
        cdata.extend_from_slice(&0u32.to_le_bytes());
        cdata.extend_from_slice(&rent.to_le_bytes());
        cdata.extend_from_slice(&82u64.to_le_bytes());
        cdata.extend_from_slice(TOKEN_PROGRAM_ID.as_ref());
        let create_ix = Instruction {
            program_id: Pubkey::new_from_array([0u8; 32]),
            accounts: vec![
                solana_instruction::AccountMeta::new(payer_pk, true),
                solana_instruction::AccountMeta::new(mint.1, true),
            ],
            data: cdata,
        };
        let mut idata = Vec::with_capacity(35);
        idata.push(20u8);
        idata.push(6u8);
        idata.extend_from_slice(payer_pk.as_ref());
        idata.push(0u8);
        let init_ix = Instruction {
            program_id: TOKEN_PROGRAM_ID,
            accounts: vec![solana_instruction::AccountMeta::new(mint.1, false)],
            data: idata,
        };
        let _ = sign_and_confirm_devnet(&rpc, &[create_ix, init_ix], payer_pk, &[(payer_seed, payer_pk), mint])?;
    }
    if devnet_get_account_data(&rpc, &config_pda_of(unit)).is_none() {
        let _ = sign_and_confirm_devnet(&rpc, &[init_config_of(unit, payer_pk, mint.1)], payer_pk, &[(payer_seed, payer_pk)])?;
    }
    for &cpk in &chairs {
        let _ = sign_and_confirm_devnet(&rpc, &[system_transfer_ix(payer_pk, cpk, 10_000_000)], payer_pk, &[(payer_seed, payer_pk)])?;
    }
    let slot = devnet_rpc_retry(&rpc, "getSlot", json!([]))?.as_u64().unwrap_or(0);
    let spec = GenesisSpec {
        charter: sha256_bytes(&format!("swarmclock-trustless-branch-{unit}").into_bytes()),
        plan_cap: 1_000_000_000,
        plan_period: 1_000_000,
        window: 200_000,
        rung: 1,
        reserve: 1_000_000,
        deposit: 5_000_000,
        commit_end: slot + 45,
        reveal_end: slot + 75,
        founders: chairs.clone(),
        name: name.as_bytes().to_vec(),
        desc: b"Trustless multi-peer ML-KEM-1024 + WOTS+-128 SwarmClock society (zero shared keys)".to_vec(),
    };
    let open_sig = sign_and_confirm_devnet(&rpc, &[open_genesis_of(unit, payer_pk, &spec)], payer_pk, &[(payer_seed, payer_pk)])?;
    let salt = sha256_bytes(&format!("trustless-genesis-salt-{unit}").into_bytes());
    let commit = seat_commitment(2_000_000, 0, &salt, &payer_pk);
    let _ = sign_and_confirm_devnet(&rpc, &[commit_seat_bid(payer_pk, unit, 0, 0, commit)], payer_pk, &[(payer_seed, payer_pk)])?;
    while devnet_rpc_retry(&rpc, "getSlot", json!([]))?.as_u64().unwrap_or(0) <= spec.commit_end + 1 {
        std::thread::sleep(Duration::from_millis(3000));
    }
    let _ = sign_and_confirm_devnet(&rpc, &[reveal_seat_bid(payer_pk, unit, 0, 0, 2_000_000, salt)], payer_pk, &[(payer_seed, payer_pk)])?;
    while devnet_rpc_retry(&rpc, "getSlot", json!([]))?.as_u64().unwrap_or(0) <= spec.reveal_end + 1 {
        std::thread::sleep(Duration::from_millis(3000));
    }
    let _ = sign_and_confirm_devnet(&rpc, &[settle_seats(payer_pk, unit, 0)], payer_pk, &[(payer_seed, payer_pk)])?;
    let _ = sign_and_confirm_devnet(&rpc, &[claim_seat(payer_pk, unit, 0, 0, unit)], payer_pk, &[(payer_seed, payer_pk)])?;
    let ratify_sig = sign_and_confirm_devnet(&rpc, &[ratify_genesis_of(unit, payer_pk)], payer_pk, &[(payer_seed, payer_pk)])?;
    let reg = devnet_get_account_data(&rpc, &registry_pda(unit))
        .and_then(|d| RegistryView::parse(&d))
        .ok_or("registry missing after ratify")?;
    println!(
        "{}",
        json!({
            "ok": true,
            "unit": unit,
            "name": reg.name,
            "chairs": chairs.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            "open_sig": open_sig,
            "ratify_sig": ratify_sig,
        })
    );
    Ok(())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let res = match args.get(1).map(String::as_str) {
        Some("serve") => run_serve(&args[2..]).await,
        Some("peer-rehearsal") => run_peer_rehearsal(&args[2..]).await,
        Some("install-launchd") => run_install_launchd(&args[2..]),
        Some("snapshot-votes") => run_snapshot_votes(&args[2..]),
        Some("verify-lineage") => run_verify_lineage(&args[2..]),
        Some("found-peer-branch") => run_found_peer_branch(&args[2..]),
        _ => Err("usage: swarmclockd <serve|peer-rehearsal|install-launchd|snapshot-votes|verify-lineage|found-peer-branch> [options]".into()),
    };
    if let Err(e) = res {
        eprintln!("swarmclockd: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x_seat_proof_matches_siws_wire_format() {
        let issued = format!("{}-{:02}-{:02}T16:33:20.000Z", 2026, 11, 28);
        let expires = format!("{}-{:02}-{:02}T16:33:20.000Z", 2026, 12, 28);
        assert_eq!(iso8601_utc_ms(1_795_883_600_000), issued);
        let seed = [0x42u8; 32];
        let proof = build_x_seat_proof(&seed, "https://devnet.swarmbook.com", 1_795_883_600_000)
            .expect("build x-seat proof");
        let (msg_b64, sig_b58) = proof.split_once('.').expect("dot separator");
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(msg_b64)
            .expect("valid base64url");
        let text = String::from_utf8(decoded).expect("utf8");
        assert!(text.starts_with("devnet.swarmbook.com wants you to sign in with your Solana account:\n"));
        assert!(text.contains("\nURI: https://devnet.swarmbook.com\nVersion: 1\nChain ID: mainnet\n"));
        assert!(text.contains(&format!("Issued At: {issued}\nExpiration Time: {expires}")));
        assert!(sig_b58.len() >= 80 && sig_b58.len() <= 92);
    }

    #[test]
    fn cause_watcher_parses_lander_events_and_rep_fold_weights_quorum() {
        let day = format!("{}-{:02}-{:02}", 2026, 11, 28);
        let landed = parse_lander_cause_line(
            &format!("{day}T19:06:26.349Z LANDED lane/example-landed 0a1b2c3d4e5f on main as 5f4e3d2c1b"),
        );
        assert_eq!(
            landed,
            Some(("LANDED".into(), "lane/example-landed".into(), "0a1b2c3d4e5f".into()))
        );
        let green = parse_lander_cause_line(
            &format!("{day}T18:08:10.824Z GREEN lane/example-green 1b2c3d4e5f60: 164 of 166 green"),
        );
        assert_eq!(
            green,
            Some(("GREEN".into(), "lane/example-green".into(), "1b2c3d4e5f60".into()))
        );
        let refused = parse_lander_cause_line(
            &format!("{day}T20:10:00.000Z REFUSED lane/bad-pr abcdef123456: 1 new red"),
        );
        assert_eq!(
            refused,
            Some(("REFUSED".into(), "lane/bad-pr".into(), "abcdef123456".into()))
        );
        assert_eq!(parse_lander_cause_line(&format!("{day}T19:06:35Z spool/lander rev 2397")), None);

        let tmp_rep = std::env::temp_dir().join(format!("swarmclock-rep-test-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&tmp_rep);
        let mut rt = RepTracker::load_or_new(20261130, Some(tmp_rep.clone()), 5_000_000_000);
        let base_w = rt.validator_weight("chair-1");
        assert_eq!(base_w, 1);
        let st = rt.record_ratum("5f4e3d2c1b", "node-0", &["chair-1".into(), "chair-2".into()]);
        assert_eq!(st.state_sha256.len(), 64);
        let boosted_w = rt.validator_weight("chair-1");
        assert!(boosted_w > base_w, "RATUM review must boost SWQoS validator weight");
        assert!(rt.validator_weight("node-0") > base_w, "RATUM authoring must boost SWQoS validator weight");

        // Persistence across daemon restart must yield identical state_sha256
        let mut rt_reloaded = RepTracker::load_or_new(20261130, Some(tmp_rep.clone()), 5_000_000_000);
        assert_eq!(rt_reloaded.fold_now().state_sha256, st.state_sha256);

        // Recording a REVERTED slash penalizes rubber-stamping author/reviewer weight
        let st_slashed = rt_reloaded.record_slash("bad1234567", "node-0", true, &["chair-1".into()]);
        assert_ne!(st_slashed.state_sha256, st.state_sha256);
        assert!(rt_reloaded.validator_weight("chair-1") < boosted_w, "reverted slash must reduce SWQoS weight");
        let _ = std::fs::remove_file(&tmp_rep);

        // Verify book_contains_root (including historical prefix roots) and format_book_proof_json
        let mut clock = PohClock::from_genesis("test-book");
        let mut book = swarmclock::book::SwarmBook::new();
        book.append(b"cause-0".to_vec(), &mut clock).unwrap();
        let root_0 = book.root();
        book.append(b"cause-1".to_vec(), &mut clock).unwrap();
        let root_1 = book.root();
        assert!(book_contains_root(&book, &root_0), "must match historical prefix root");
        assert!(book_contains_root(&book, &root_1), "must match current root");
        assert!(!book_contains_root(&book, &[0xEE; 32]), "must reject unknown root");
        let pj = format_book_proof_json(&book, 1).expect("proof json");
        assert_eq!(pj["verified"].as_bool(), Some(true));
        assert_eq!(pj["root"].as_str(), Some(hex_encode(&root_1).as_str()));

        // Verify per-checkpoint historical prefix Merkle proofs (`proofs_by_root` & `format_book_proof_for_root`)
        let p0 = format_book_proof_for_root(&book, &root_0).expect("historical prefix root_0 proof");
        assert_eq!(p0["root"].as_str(), Some(hex_encode(&root_0).as_str()));
        assert_eq!(p0["verified"].as_bool(), Some(true));
        let pbr = build_proofs_by_root(&book, 16);
        assert!(pbr.contains_key(&hex_encode(&root_0)), "proofs_by_root must contain historical root_0");
        assert!(pbr.contains_key(&hex_encode(&root_1)), "proofs_by_root must contain latest root_1");

        // Verify WOTS+-128 epoch rotation derives distinct Merkle roots cleanly
        let holder = Pubkey::new_from_array([0x44; 32]);
        let t0 = derive_pq_wots_tree(&[0x55; 32], 0, 20261130, &holder);
        let t1 = derive_pq_wots_tree(&[0x55; 32], 1, 20261130, &holder);
        assert_ne!(t0.root(), t1.root(), "pq_epoch rotation must produce fresh WOTS+ Merkle root");
    }
}
