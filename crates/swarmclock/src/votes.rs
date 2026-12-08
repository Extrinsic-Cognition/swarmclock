//! Swarm Voting Sessions listener & ballot builder in pure Rust (for Harmony's Swarmtrace tab
//! and CLI/MCP agents).
//!
//! Decodes live Swarmgov `Proposal` (`DISC_PROPOSAL = 8`, `LAYOUT_VERSION = 8`) and `Session`
//! (`DISC_SESSION = 9`, `LAYOUT_VERSION = 8`) accounts directly into clean UI-ready session
//! summaries, identifying:
//!   - SwarmClock Merkle+PoH checkpoints (`CLASS_SIGNAL`, `SIGNAL_SWARMCLOCK = 0x53`),
//!   - Branch 2-of-3 vs many-voter chamber signature policy (`PostQuantumOnly` vs `SolanaBlsSettlement`),
//!   - Live chairs & floor PRO/CONTRA/ABSTAIN tallies, deadline slots, and remaining time.
//!
//! Also signs off-chain post-quantum **ML-DSA-87** (plus optional Winternitz SHA-256) ballots
//! so the Swarmtrace tab can cast verified swarm votes without exposing any private key to JS.

use crate::aggregator::SIGNAL_SWARMCLOCK;
use crate::bft::{SignatureMode, SignedBftVote};
use crate::poh::{hex_encode, Hash32};
use crate::winternitz::WinternitzTree;
use swarmclock_sign::Signer;
use swarmgov_client::{
    ProposalView, RegistryView, SessionView, CLASS_SIGNAL, STATE_DEADLOCK, STATE_EXPIRED,
    STATE_PASSED, STATE_REJECTED, STATE_VOTING, VOTE_ABSTENTIO, VOTE_CONTRA, VOTE_PRO,
};
use serde::{Deserialize, Serialize};
use solana_pubkey::Pubkey;
use std::collections::BTreeMap;

/// UI-ready summary of one live or recently sealed Swarm Voting Session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VotingSessionSummary {
    pub proposal_hash: String,
    pub unit: u64,
    pub swarm_name: String,
    pub kind: String,
    pub signature_mode: SignatureMode,
    pub state: String,
    pub open: bool,
    pub deadline_slot: u64,
    pub slots_left: u64,
    pub chairs_pro: u8,
    pub chairs_contra: u8,
    pub chairs_abstain: u8,
    pub floor_pro: u64,
    pub floor_contra: u64,
    pub floor_abstain: u64,
    pub votes_cast: u32,
    pub active_weight: u64,
    pub executed: bool,
}

pub fn session_state_label(state: u8) -> &'static str {
    match state {
        STATE_VOTING => "VOTING",
        STATE_PASSED => "RATUM",
        STATE_REJECTED => "IRRITUM",
        STATE_DEADLOCK => "DEADLOCK",
        STATE_EXPIRED => "EXPIRED",
        _ => "UNKNOWN",
    }
}

pub fn choice_from_label(label: &str) -> Option<u8> {
    match label.trim().to_ascii_uppercase().as_str() {
        "PRO" | "YES" | "FOR" => Some(VOTE_PRO),
        "CONTRA" | "NO" | "AGAINST" => Some(VOTE_CONTRA),
        "ABSTAIN" | "ABSTENTIO" => Some(VOTE_ABSTENTIO),
        _ => None,
    }
}

pub fn choice_label(choice: u8) -> &'static str {
    match choice {
        VOTE_PRO => "PRO",
        VOTE_CONTRA => "CONTRA",
        VOTE_ABSTENTIO => "ABSTAIN",
        _ => "SILENT",
    }
}

/// Decode raw Swarmgov `Proposal`, `Session`, and `Registry` account buffers into sorted
/// `VotingSessionSummary` rows (open voting sessions first, newest deadline first).
pub fn decode_voting_sessions(
    proposals_raw: &[Vec<u8>],
    sessions_raw: &[Vec<u8>],
    registries_raw: &[Vec<u8>],
    current_slot: u64,
) -> Vec<VotingSessionSummary> {
    let mut proposals: BTreeMap<Hash32, ProposalView> = BTreeMap::new();
    for raw in proposals_raw {
        if let Some(p) = ProposalView::parse(raw) {
            proposals.insert(p.hash, p);
        }
    }

    let mut reg_names: BTreeMap<u64, (String, usize)> = BTreeMap::new();
    for raw in registries_raw {
        if let Some(r) = RegistryView::parse(raw) {
            let name = r.name.trim().to_string();
            let chair_count = r.pentagons.iter().filter(|c| c.kind != 0).count();
            reg_names.insert(r.unit, (if name.is_empty() { format!("Swarm #{}", r.unit) } else { name }, chair_count));
        }
    }

    let mut out = Vec::new();
    for raw in sessions_raw {
        let Some(s) = SessionView::parse(raw) else {
            continue;
        };
        let prop = proposals.get(&s.hash);
        let (swarm_name, chair_count) = reg_names
            .get(&s.unit)
            .cloned()
            .unwrap_or_else(|| (format!("Swarm #{}", s.unit), 3));

        let kind = match prop {
            Some(p) if p.class == CLASS_SIGNAL && p.payload.get(1) == Some(&SIGNAL_SWARMCLOCK) => {
                "SWARMCLOCK CHECKPOINT".to_string()
            }
            Some(p) if p.class == CLASS_SIGNAL && p.payload.get(1) == Some(&0x52) => {
                "RELEASE SEAL".to_string()
            }
            Some(p) if p.class == CLASS_SIGNAL => "SIGNAL".to_string(),
            Some(_) => "ACT".to_string(),
            None => "SESSION".to_string(),
        };

        // Ruling Nov 27 22:07 UTC: 3-unit branches use PostQuantumOnly; large floor chambers may use BLS
        let signature_mode = if s.active_weight >= 4 || chair_count >= 4 {
            SignatureMode::SolanaBlsSettlement
        } else {
            SignatureMode::PostQuantumOnly
        };

        let open = s.state == STATE_VOTING && current_slot <= s.deadline;
        let slots_left = s.deadline.saturating_sub(current_slot);

        out.push(VotingSessionSummary {
            proposal_hash: hex_encode(&s.hash),
            unit: s.unit,
            swarm_name,
            kind,
            signature_mode,
            state: session_state_label(s.state).to_string(),
            open,
            deadline_slot: s.deadline,
            slots_left,
            chairs_pro: s.pent_pro,
            chairs_contra: s.pent_contra,
            chairs_abstain: s.pent_abst,
            floor_pro: s.hex_pro,
            floor_contra: s.hex_contra,
            floor_abstain: s.hex_abst,
            votes_cast: s.votes,
            active_weight: s.active_weight,
            executed: prop.is_some_and(|p| p.executed),
        });
    }

    out.sort_by(|a, b| {
        b.open
            .cmp(&a.open)
            .then_with(|| b.deadline_slot.cmp(&a.deadline_slot))
            .then_with(|| a.unit.cmp(&b.unit))
    });
    out
}

/// Cast a pure Post-Quantum (ML-DSA-87 + optional Winternitz SHA-256) ballot for a Swarmtrace
/// voting session. Returns the verified `SignedBftVote` ready to publish over `ec/swarmclock/v1`
/// or persist to the Nest (`swarmclock/votes/<proposal_hash>`).
pub fn cast_pq_session_vote(
    proposal_hash: Hash32,
    unit: u64,
    choice: u8,
    poh_count: u64,
    holder: Pubkey,
    pq_signer: &Signer,
    wots_tree: Option<&mut WinternitzTree>,
) -> Result<SignedBftVote, crate::bft::BftError> {
    SignedBftVote::sign_pq_only(
        1,
        0,
        unit,
        proposal_hash,
        proposal_hash,
        poh_count,
        choice,
        holder,
        pq_signer,
        wots_tree,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poh::sha256_bytes;
    use swarmgov_treasury::state::{
        Proposal, Session, DISC_PROPOSAL, DISC_SESSION, LAYOUT_VERSION, OFF_DISC, OFF_VERSION,
    };

    #[test]
    fn decodes_swarmclock_checkpoint_session_and_casts_pq_vote() {
        let hash = sha256_bytes(b"swarmtrace-voting-session-1");
        let mut prop = vec![0u8; Proposal::SIZE];
        prop[OFF_DISC] = DISC_PROPOSAL;
        prop[OFF_VERSION] = LAYOUT_VERSION;
        prop[Proposal::OFF_HASH..Proposal::OFF_HASH + 32].copy_from_slice(&hash);
        prop[Proposal::OFF_CLASS] = CLASS_SIGNAL;
        prop[Proposal::OFF_ORIGIN..Proposal::OFF_ORIGIN + 8].copy_from_slice(&1u64.to_le_bytes());
        prop[Proposal::OFF_COUNT] = 1;
        prop[Proposal::OFF_IMPACTED..Proposal::OFF_IMPACTED + 8].copy_from_slice(&1u64.to_le_bytes());
        prop[Proposal::OFF_PAYLOAD_LEN..Proposal::OFF_PAYLOAD_LEN + 2].copy_from_slice(&2u16.to_le_bytes());
        prop[Proposal::OFF_PAYLOAD] = CLASS_SIGNAL;
        prop[Proposal::OFF_PAYLOAD + 1] = SIGNAL_SWARMCLOCK;

        let mut sess = vec![0u8; Session::SIZE];
        sess[OFF_DISC] = DISC_SESSION;
        sess[OFF_VERSION] = LAYOUT_VERSION;
        sess[Session::OFF_HASH..Session::OFF_HASH + 32].copy_from_slice(&hash);
        sess[Session::OFF_UNIT..Session::OFF_UNIT + 8].copy_from_slice(&1u64.to_le_bytes());
        sess[Session::OFF_DEADLINE..Session::OFF_DEADLINE + 8].copy_from_slice(&500_000u64.to_le_bytes());
        sess[Session::OFF_PENT_PRO] = 2;
        sess[Session::OFF_PENT_CONTRA] = 0;
        sess[Session::OFF_STATE] = STATE_VOTING;
        sess[Session::OFF_VOTES..Session::OFF_VOTES + 4].copy_from_slice(&2u32.to_le_bytes());
        sess[Session::OFF_ACTIVE_WEIGHT..Session::OFF_ACTIVE_WEIGHT + 8].copy_from_slice(&3u64.to_le_bytes());

        let rows = decode_voting_sessions(&[prop], &[sess], &[], 499_500);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].kind, "SWARMCLOCK CHECKPOINT");
        assert_eq!(rows[0].signature_mode, SignatureMode::PostQuantumOnly);
        assert!(rows[0].open);
        assert_eq!(rows[0].slots_left, 500);
        assert_eq!(rows[0].chairs_pro, 2);

        let pq = Signer::from_seed(&[0x71; 32]).unwrap();
        let mut tree = WinternitzTree::from_seed(&[0x72; 32], 3).unwrap();
        let holder = Pubkey::new_from_array([0x73; 32]);
        let vote = cast_pq_session_vote(hash, 1, VOTE_PRO, 42, holder, &pq, Some(&mut tree)).unwrap();
        assert!(vote.bls_sig.is_empty());
        assert!(vote.wots_sig.is_some());
    }
}
