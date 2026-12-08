//! Trustless Swarm Lineage Verification Against Solana Swarmgov.
//!
//! There is no central message board: peers gossip signed ML-DSA-87 / WOTS+-128
//! causes and votes over ML-KEM-1024 QUIC into their local C-4 PoH `SwarmBook`.
//! Only the succinct chained checkpoint (`prev_ratum_hash -> book_merkle_root`)
//! backed by a Goldilocks FRI-STARK proof (`RATUM`) lands on Solana Swarmgov.
//!
//! Any peer, latecomer, or external swarm verifies whether a P2P claim is true
//! in `O(log N)` by checking `BookProof` against the `RATUM`-sealed checkpoint
//! lineage directly on Solana.

use crate::book::BookProof;
use crate::poh::{hex_decode_32, hex_encode};
use base64::Engine;
use swarmgov_client::pq::{lineage_pda, LineageView};
use swarmgov_client::{
    proposal_pda, session_pda, ProposalView, SessionView, CLASS_SIGNAL, STATE_PASSED,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;

pub const SIGNAL_SWARMCLOCK: u8 = 0x53;

/// Canonical `CLASS_SIGNAL (1) + 0x53` SwarmClock checkpoint payload committed on Solana Swarmgov.
///
/// Layout (90 bytes; backward-compatible with legacy 58-byte checkpoints without `prev_ratum_hash`):
/// - `[0]`      `CLASS_SIGNAL` (`1`)
/// - `[1]`      `SIGNAL_SWARMCLOCK` (`0x53`)
/// - `[2..10]`  `timestamp_s` (`u64` LE)
/// - `[10..18]` `poh_count` (`u64` LE)
/// - `[18..26]` `book_entries` (`u64` LE)
/// - `[26..58]` `book_merkle_root` (`[u8; 32]`)
/// - `[58..90]` `prev_ratum_hash` (`[u8; 32]`, `[0; 32]` for genesis checkpoint `cp_0`)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointPayload {
    pub timestamp_s: u64,
    pub poh_count: u64,
    pub book_entries: u64,
    pub book_merkle_root: [u8; 32],
    pub prev_ratum_hash: [u8; 32],
}

impl CheckpointPayload {
    pub const LEN_LEGACY: usize = 58;
    pub const LEN_CHAINED: usize = 90;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN_CHAINED);
        out.push(CLASS_SIGNAL);
        out.push(SIGNAL_SWARMCLOCK);
        out.extend_from_slice(&self.timestamp_s.to_le_bytes());
        out.extend_from_slice(&self.poh_count.to_le_bytes());
        out.extend_from_slice(&self.book_entries.to_le_bytes());
        out.extend_from_slice(&self.book_merkle_root);
        out.extend_from_slice(&self.prev_ratum_hash);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::LEN_LEGACY || raw[0] != CLASS_SIGNAL || raw[1] != SIGNAL_SWARMCLOCK {
            return None;
        }
        let timestamp_s = u64::from_le_bytes(raw[2..10].try_into().ok()?);
        let poh_count = u64::from_le_bytes(raw[10..18].try_into().ok()?);
        let book_entries = u64::from_le_bytes(raw[18..26].try_into().ok()?);
        let book_merkle_root: [u8; 32] = raw[26..58].try_into().ok()?;
        let prev_ratum_hash: [u8; 32] = if raw.len() >= Self::LEN_CHAINED {
            raw[58..90].try_into().ok()?
        } else {
            [0u8; 32]
        };
        Some(Self {
            timestamp_s,
            poh_count,
            book_entries,
            book_merkle_root,
            prev_ratum_hash,
        })
    }
}

/// A P2P claim handed by an untrusted peer/swarm to be verified against Solana's `RATUM` lineage.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LineageClaim {
    pub unit: u64,
    pub proposal_hash: [u8; 32],
    pub proof: BookProof,
}

/// One on-chain Swarmgov checkpoint link in a swarm's lineage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageLink {
    pub proposal_hash: [u8; 32],
    pub state: u8,
    pub book_merkle_root: [u8; 32],
    pub poh_count: u64,
    pub book_entries: u64,
    pub prev_ratum_hash: [u8; 32],
    pub chairs_pro: u8,
    pub floor_pro: u64,
    pub votes_cast: u32,
}

/// Cryptographic verification outcome for a P2P claim against Solana's `RATUM` lineage.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LineageReport {
    pub verified: bool,
    pub reason: Option<String>,
    pub depth: usize,
    pub head_proposal: String,
    pub head_book_root: String,
    pub chain: Vec<LineageLinkSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LineageLinkSummary {
    pub proposal_hash: String,
    pub state: String,
    pub book_merkle_root: String,
    pub prev_ratum_hash: String,
    pub poh_count: u64,
    pub book_entries: u64,
    pub chairs_pro: u8,
    pub floor_pro: u64,
    pub votes_cast: u32,
}

fn state_label(st: u8) -> &'static str {
    match st {
        0 => "VOTING",
        1 => "RATUM",
        2 => "REIECTUM",
        3 => "DEADLOCK",
        4 => "EXPIRED",
        _ => "UNKNOWN",
    }
}

/// Pure, transport-agnostic lineage verifier: walks `cp_k -> cp_{k-1} -> ... -> cp_0`,
/// requiring `STATE_PASSED` (`RATUM`) on every single hop, cycle-freedom, and a valid
/// `BookProof` against the head `RATUM` checkpoint's `book_merkle_root`.
pub fn verify_lineage_chain<F>(claim: &LineageClaim, fetch_link: F, max_depth: usize) -> LineageReport
where
    F: Fn([u8; 32], u64) -> Result<LineageLink, String>,
{
    let mut visited = HashSet::new();
    let mut chain = Vec::new();
    let mut cursor = claim.proposal_hash;
    let mut head_root = [0u8; 32];

    for hop in 0..max_depth.max(1) {
        if !visited.insert(cursor) {
            return LineageReport {
                verified: false,
                reason: Some(format!("cycle detected in lineage at {}", hex_encode(&cursor))),
                depth: chain.len(),
                head_proposal: hex_encode(&claim.proposal_hash),
                head_book_root: hex_encode(&head_root),
                chain,
            };
        }
        let link = match fetch_link(cursor, claim.unit) {
            Ok(l) => l,
            Err(e) => {
                return LineageReport {
                    verified: false,
                    reason: Some(format!("missing/invalid lineage link {} (hop {hop}): {e}", hex_encode(&cursor))),
                    depth: chain.len(),
                    head_proposal: hex_encode(&claim.proposal_hash),
                    head_book_root: hex_encode(&head_root),
                    chain,
                };
            }
        };
        if hop == 0 {
            head_root = link.book_merkle_root;
        }
        let summary = LineageLinkSummary {
            proposal_hash: hex_encode(&link.proposal_hash),
            state: state_label(link.state).to_string(),
            book_merkle_root: hex_encode(&link.book_merkle_root),
            prev_ratum_hash: hex_encode(&link.prev_ratum_hash),
            poh_count: link.poh_count,
            book_entries: link.book_entries,
            chairs_pro: link.chairs_pro,
            floor_pro: link.floor_pro,
            votes_cast: link.votes_cast,
        };
        chain.push(summary);

        if link.state != STATE_PASSED {
            return LineageReport {
                verified: false,
                reason: Some(format!(
                    "checkpoint {} is {}, not RATUM (hop {hop})",
                    hex_encode(&link.proposal_hash),
                    state_label(link.state)
                )),
                depth: chain.len(),
                head_proposal: hex_encode(&claim.proposal_hash),
                head_book_root: hex_encode(&head_root),
                chain,
            };
        }
        if link.prev_ratum_hash == [0u8; 32] {
            break;
        }
        cursor = link.prev_ratum_hash;
    }

    if !claim.proof.verify(&head_root) {
        return LineageReport {
            verified: false,
            reason: Some(format!(
                "BookProof failed verification against Solana RATUM root {}",
                hex_encode(&head_root)
            )),
            depth: chain.len(),
            head_proposal: hex_encode(&claim.proposal_hash),
            head_book_root: hex_encode(&head_root),
            chain,
        };
    }

    LineageReport {
        verified: true,
        reason: None,
        depth: chain.len(),
        head_proposal: hex_encode(&claim.proposal_hash),
        head_book_root: hex_encode(&head_root),
        chain,
    }
}

fn rpc_account_data(rpc: &str, pubkey_b58: &str) -> Result<Vec<u8>, String> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getAccountInfo",
        "params": [pubkey_b58, { "encoding": "base64", "commitment": "confirmed" }]
    })
    .to_string();
    let out = std::process::Command::new("curl")
        .args(["-sf", "--max-time", "15", "-H", "content-type: application/json", "-d", &body, rpc])
        .output()
        .map_err(|e| format!("rpc curl: {e}"))?;
    if !out.status.success() {
        return Err(format!("rpc curl status {}", out.status));
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|e| format!("rpc json: {e}"))?;
    let b64 = v["result"]["value"]["data"][0]
        .as_str()
        .ok_or_else(|| format!("account {pubkey_b58} not found on chain"))?;
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("decode account b64: {e}"))
}

/// Fetch one Swarmgov `Proposal` + `Session` pair directly from Solana RPC and decode its
/// SwarmClock `0x53` lineage payload.
pub fn fetch_devnet_lineage_link(
    rpc: &str,
    proposal_hash: [u8; 32],
    unit: u64,
) -> Result<LineageLink, String> {
    let prop_pk = proposal_pda(&proposal_hash);
    let sess_pk = session_pda(&proposal_hash, unit);
    let prop_bytes = rpc_account_data(rpc, &prop_pk.to_string())?;
    let sess_bytes = rpc_account_data(rpc, &sess_pk.to_string())?;
    let prop = ProposalView::parse(&prop_bytes).ok_or("failed to parse Swarmgov Proposal account")?;
    let sess = SessionView::parse(&sess_bytes).ok_or("failed to parse Swarmgov Session account")?;
    let cp = CheckpointPayload::decode(&prop.payload)
        .ok_or("Proposal payload is not a valid SwarmClock 0x53 checkpoint")?;
    Ok(LineageLink {
        proposal_hash,
        state: sess.state,
        book_merkle_root: cp.book_merkle_root,
        poh_count: cp.poh_count,
        book_entries: cp.book_entries,
        prev_ratum_hash: cp.prev_ratum_hash,
        chairs_pro: sess.pent_pro,
        floor_pro: sess.hex_pro,
        votes_cast: sess.votes,
    })
}

/// Fetch the canonical on-chain `SwarmClockLineage` PDA (`[b"lineage", unit_le]`) from Solana RPC.
pub fn fetch_devnet_lineage_pda(rpc: &str, unit: u64) -> Result<Option<LineageView>, String> {
    let pk = lineage_pda(unit);
    match rpc_account_data(rpc, &pk.to_string()) {
        Ok(bytes) => Ok(LineageView::parse(&bytes)),
        Err(e) if e.contains("not found on chain") => Ok(None),
        Err(e) => Err(e),
    }
}

/// Verify a P2P `LineageClaim` end-to-end against live Solana Swarmgov RPC AND cross-check the
/// canonical on-chain `SwarmClockLineage` PDA so forked off-chain RATUM branches are rejected.
pub fn verify_claim_against_devnet(
    rpc: &str,
    claim: &LineageClaim,
    max_depth: usize,
) -> LineageReport {
    let mut rep = verify_lineage_chain(claim, |ph, u| fetch_devnet_lineage_link(rpc, ph, u), max_depth);
    if !rep.verified {
        return rep;
    }
    if let Ok(Some(lv)) = fetch_devnet_lineage_pda(rpc, claim.unit) {
        // Walk from the canonical L1 SwarmClockLineage head down to confirm claim.proposal_hash is on-chain canonical.
        let mut cursor = lv.last_ratum_hash;
        let mut found = cursor == claim.proposal_hash;
        let mut seen = HashSet::new();
        for _ in 0..max_depth.max(1) {
            if found || cursor == [0u8; 32] || !seen.insert(cursor) {
                break;
            }
            let Ok(link) = fetch_devnet_lineage_link(rpc, cursor, claim.unit) else {
                break;
            };
            if link.proposal_hash == claim.proposal_hash {
                found = true;
                break;
            }
            cursor = link.prev_ratum_hash;
        }
        if !found {
            rep.verified = false;
            rep.reason = Some(format!(
                "fork rejected: proposal {} is not on canonical Solana SwarmClockLineage head {} (height {})",
                hex_encode(&claim.proposal_hash),
                hex_encode(&lv.last_ratum_hash),
                lv.height
            ));
        }
    }
    rep
}

pub fn parse_hex_32(s: &str) -> Result<[u8; 32], String> {
    hex_decode_32(s.trim()).map_err(|e| format!("bad 32-byte hex: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::book::SwarmBook;
    use crate::poh::PohClock;
    use std::collections::HashMap;

    #[test]
    fn chained_lineage_verifies_3_ratum_checkpoints_and_inclusion_proof() {
        let mut clock = PohClock::from_genesis("lineage-test");
        let mut book = SwarmBook::new();
        let mut chain_db: HashMap<[u8; 32], LineageLink> = HashMap::new();
        let mut prev = [0u8; 32];

        for i in 0..3u8 {
            book.append(format!("cause-{i}").into_bytes(), &mut clock).unwrap();
            let ph = [0x10 + i; 32];
            let cp = CheckpointPayload {
                timestamp_s: 1_700_000_000 + i as u64,
                poh_count: clock.head().count,
                book_entries: book.len() as u64,
                book_merkle_root: book.root(),
                prev_ratum_hash: prev,
            };
            let decoded = CheckpointPayload::decode(&cp.encode()).unwrap();
            assert_eq!(decoded, cp);
            chain_db.insert(
                ph,
                LineageLink {
                    proposal_hash: ph,
                    state: STATE_PASSED,
                    book_merkle_root: cp.book_merkle_root,
                    poh_count: cp.poh_count,
                    book_entries: cp.book_entries,
                    prev_ratum_hash: cp.prev_ratum_hash,
                    chairs_pro: 3,
                    floor_pro: 1,
                    votes_cast: 4,
                },
            );
            prev = ph;
        }

        let proof = book.prove(2).unwrap();
        let claim = LineageClaim { unit: 20261130, proposal_hash: prev, proof };
        let rep = verify_lineage_chain(&claim, |ph, _| chain_db.get(&ph).cloned().ok_or("missing".into()), 16);
        assert!(rep.verified, "expected verified lineage, got: {:?}", rep.reason);
        assert_eq!(rep.depth, 3);
    }

    #[test]
    fn rejects_lying_peer_tampered_message_and_unsealed_ancestor() {
        let mut clock = PohClock::from_genesis("lineage-liar");
        let mut book = SwarmBook::new();
        book.append(b"honest-cause-0".to_vec(), &mut clock).unwrap();
        let cp0 = [0xa0; 32];
        let cp1 = [0xa1; 32];
        let mut db = HashMap::new();
        db.insert(
            cp0,
            LineageLink {
                proposal_hash: cp0,
                state: STATE_PASSED,
                book_merkle_root: book.root(),
                poh_count: 1,
                book_entries: 1,
                prev_ratum_hash: [0u8; 32],
                chairs_pro: 3,
                floor_pro: 1,
                votes_cast: 4,
            },
        );
        book.append(b"honest-cause-1".to_vec(), &mut clock).unwrap();
        db.insert(
            cp1,
            LineageLink {
                proposal_hash: cp1,
                state: STATE_PASSED,
                book_merkle_root: book.root(),
                poh_count: 2,
                book_entries: 2,
                prev_ratum_hash: cp0,
                chairs_pro: 3,
                floor_pro: 1,
                votes_cast: 4,
            },
        );

        // 1. Lying peer swaps message line while keeping valid path
        let mut fake_proof = book.prove(1).unwrap();
        fake_proof.line = b"steal-treasury-fake".to_vec();
        let liar_claim = LineageClaim { unit: 20261130, proposal_hash: cp1, proof: fake_proof };
        let r1 = verify_lineage_chain(&liar_claim, |ph, _| db.get(&ph).cloned().ok_or("missing".into()), 16);
        assert!(!r1.verified);
        assert!(r1.reason.unwrap().contains("BookProof failed"));

        // 2. Unsealed ancestor (state = VOTING = 0) breaks lineage
        db.get_mut(&cp0).unwrap().state = 0;
        let honest_claim = LineageClaim { unit: 20261130, proposal_hash: cp1, proof: book.prove(1).unwrap() };
        let r2 = verify_lineage_chain(&honest_claim, |ph, _| db.get(&ph).cloned().ok_or("missing".into()), 16);
        assert!(!r2.verified);
        assert!(r2.reason.unwrap().contains("not RATUM"));
    }

    #[test]
    fn rejects_cycle_in_lineage() {
        let mut clock = PohClock::from_genesis("lineage-cycle");
        let mut book = SwarmBook::new();
        book.append(b"a".to_vec(), &mut clock).unwrap();
        let cp_a = [0xc1; 32];
        let cp_b = [0xc2; 32];
        let mut db = HashMap::new();
        db.insert(cp_a, LineageLink { proposal_hash: cp_a, state: STATE_PASSED, book_merkle_root: book.root(), poh_count: 1, book_entries: 1, prev_ratum_hash: cp_b, chairs_pro: 3, floor_pro: 1, votes_cast: 4 });
        db.insert(cp_b, LineageLink { proposal_hash: cp_b, state: STATE_PASSED, book_merkle_root: book.root(), poh_count: 1, book_entries: 1, prev_ratum_hash: cp_a, chairs_pro: 3, floor_pro: 1, votes_cast: 4 });
        let claim = LineageClaim { unit: 20261130, proposal_hash: cp_a, proof: book.prove(0).unwrap() };
        let r = verify_lineage_chain(&claim, |ph, _| db.get(&ph).cloned().ok_or("missing".into()), 16);
        assert!(!r.verified);
        assert!(r.reason.unwrap().contains("cycle"));
    }
}
