//! Host-side Post-Quantum Winternitz WOTS+-128 (`w = 64`, `n = 16`, 45 chains) + XMSS Merkle
//! signer and SwarmGov instruction builders (`register_pq_key` tag 58, `attest_pq` tag 59).
//!
//! Matches `swarmgov_treasury::pq` and `swarmgov_treasury::ix::pq` byte-for-byte with zero
//! elliptic curves. Each `PqKeyTree` (`height <= 6`, up to 64 one-time leaves) commits ONE
//! 32-byte root on-chain (`PqKey` PDA) and signs votes fitting inside ONE 1,232-byte Solana tx.

use crate::{
    header_ok, proposal_pda, registry_pda, session_pda, treasury_pda, u64_at, vote_envelope, PqKey,
    DISC_PQ_KEY, PROGRAM_ID,
};
use swarmgov_treasury::ix::pq::{
    DISC_LINEAGE, DISC_RELEASE_LINEAGE, LINEAGE_SIZE, RELEASE_LINEAGE_SIZE,
};
use swarmgov_treasury::pq::{
    digest_to_digits, PQ_CHAINS, PQ_CHAIN_DOMAIN, PQ_MAX_HEIGHT, PQ_MAX_STEP, PQ_NODE_DOMAIN,
    PQ_NODE_LEN, PQ_PK_DOMAIN, PQ_ROOT_DOMAIN, PQ_WOTS_SIG_LEN,
};
use swarmgov_treasury::{
    IX_ANCHOR_LINEAGE, IX_ANCHOR_RELEASE_LINEAGE, IX_ATTEST_PQ, IX_PQ_STARK_APPEND,
    IX_PQ_STARK_OPEN, IX_PQ_STARK_STEP, IX_PQ_STARK_VERIFY, IX_REGISTER_PQ_KEY,
};
use sha2::{Digest, Sha256};
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;

const SYSTEM_PROGRAM: Pubkey = Pubkey::new_from_array([0u8; 32]);

fn sha256_slices(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn chain_step_16(
    unit_le: &[u8; 8],
    holder: &[u8; 32],
    leaf_le: &[u8; 2],
    chain_idx: u8,
    step_idx: u8,
    prev: &[u8; PQ_NODE_LEN],
) -> [u8; PQ_NODE_LEN] {
    let idx = [chain_idx, step_idx];
    let h = sha256_slices(&[PQ_CHAIN_DOMAIN, unit_le, holder, leaf_le, &idx, prev]);
    let mut out = [0u8; PQ_NODE_LEN];
    out.copy_from_slice(&h[..PQ_NODE_LEN]);
    out
}

fn merkle_parent_16(left: &[u8; PQ_NODE_LEN], right: &[u8; PQ_NODE_LEN]) -> [u8; PQ_NODE_LEN] {
    let h = sha256_slices(&[PQ_NODE_DOMAIN, left, right]);
    let mut out = [0u8; PQ_NODE_LEN];
    out.copy_from_slice(&h[..PQ_NODE_LEN]);
    out
}

/// PDA of a holder's registered Winternitz WOTS+-128 Merkle root for `unit`.
pub fn pq_key_pda(unit: u64, holder: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"pqkey", &unit.to_le_bytes(), holder.as_ref()], &PROGRAM_ID).0
}

/// Read-only view of an on-chain `PqKey` account (`DISC_PQ_KEY = 28`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqKeyView {
    pub unit: u64,
    pub holder: Pubkey,
    pub root: [u8; 32],
    pub height: u8,
    pub used_bitmap: u64,
    pub bump: u8,
}

impl PqKeyView {
    pub fn parse(d: &[u8]) -> Option<Self> {
        if !header_ok(d, DISC_PQ_KEY, PqKey::SIZE) {
            return None;
        }
        Some(Self {
            unit: u64_at(d, PqKey::OFF_UNIT),
            holder: Pubkey::new_from_array(d[PqKey::OFF_HOLDER..PqKey::OFF_HOLDER + 32].try_into().ok()?),
            root: d[PqKey::OFF_ROOT..PqKey::OFF_ROOT + 32].try_into().ok()?,
            height: d[PqKey::OFF_HEIGHT],
            used_bitmap: u64_at(d, PqKey::OFF_USED),
            bump: d[PqKey::OFF_BUMP],
        })
    }

    pub fn is_leaf_used(&self, leaf_idx: u16) -> bool {
        if leaf_idx >= 64 {
            return true;
        }
        (self.used_bitmap & (1u64 << leaf_idx)) != 0
    }
}

/// One signed Winternitz WOTS+-128 vote ready for `attest_pq`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqVoteSignature {
    pub leaf_idx: u16,
    pub wots_sig: [u8; PQ_WOTS_SIG_LEN],
    pub auth_path: Vec<[u8; PQ_NODE_LEN]>,
}

/// Host-side Winternitz WOTS+-128 Merkle tree keypair (`1 <= height <= 6`, up to 64 one-time votes).
#[derive(Clone)]
pub struct PqKeyTree {
    unit: u64,
    holder: [u8; 32],
    height: u8,
    master_seed: [u8; 32],
    root: [u8; 32],
    levels: Vec<Vec<[u8; PQ_NODE_LEN]>>,
}

impl PqKeyTree {
    /// Deterministically construct a `2^height`-leaf Winternitz tree bound to `(unit, holder)`.
    pub fn from_seed(master_seed: &[u8; 32], unit: u64, holder: &Pubkey, height: u8) -> Self {
        assert!((1..=PQ_MAX_HEIGHT).contains(&height), "height must be 1..={PQ_MAX_HEIGHT}");
        let n = 1usize << height;
        let holder_bytes = holder.to_bytes();
        let unit_le = unit.to_le_bytes();
        let mut level0 = Vec::with_capacity(n);

        for leaf_idx in 0..n {
            let leaf_le = (leaf_idx as u16).to_le_bytes();
            let mut pk_buf = [0u8; PQ_WOTS_SIG_LEN];
            for c in 0..PQ_CHAINS {
                let mut cur = Self::secret_chain_0(master_seed, &unit_le, &holder_bytes, &leaf_le, c as u8);
                for step in 0..PQ_MAX_STEP {
                    cur = chain_step_16(&unit_le, &holder_bytes, &leaf_le, c as u8, step, &cur);
                }
                pk_buf[c * PQ_NODE_LEN..(c + 1) * PQ_NODE_LEN].copy_from_slice(&cur);
            }
            let leaf_full = sha256_slices(&[PQ_PK_DOMAIN, &unit_le, &holder_bytes, &leaf_le, &pk_buf]);
            let mut node = [0u8; PQ_NODE_LEN];
            node.copy_from_slice(&leaf_full[..PQ_NODE_LEN]);
            level0.push(node);
        }

        let mut levels = vec![level0];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.chunks_exact(2) {
                next.push(merkle_parent_16(&pair[0], &pair[1]));
            }
            levels.push(next);
        }

        let top_node = levels.last().unwrap()[0];
        let root = sha256_slices(&[PQ_ROOT_DOMAIN, &unit_le, &holder_bytes, &[height], &top_node]);
        Self { unit, holder: holder_bytes, height, master_seed: *master_seed, root, levels }
    }

    fn secret_chain_0(
        master_seed: &[u8; 32],
        unit_le: &[u8; 8],
        holder: &[u8; 32],
        leaf_le: &[u8; 2],
        chain_idx: u8,
    ) -> [u8; PQ_NODE_LEN] {
        let h = sha256_slices(&[b"swarmgov:wots64:sk:v1", master_seed, unit_le, holder, leaf_le, &[chain_idx]]);
        let mut out = [0u8; PQ_NODE_LEN];
        out.copy_from_slice(&h[..PQ_NODE_LEN]);
        out
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    pub fn height(&self) -> u8 {
        self.height
    }

    pub fn capacity(&self) -> usize {
        1usize << self.height
    }

    /// Sign SwarmGov's canonical vote envelope `(proposal_hash, unit, choice)` with one-time leaf `leaf_idx`.
    pub fn sign_vote(&self, proposal_hash: &[u8; 32], choice: u8, leaf_idx: u16) -> PqVoteSignature {
        assert!((leaf_idx as usize) < self.capacity(), "leaf_idx out of bounds");
        let env = vote_envelope(proposal_hash, self.unit, choice);
        let msg_hash = sha256_slices(&[&env]);
        let digits = digest_to_digits(&msg_hash);
        let unit_le = self.unit.to_le_bytes();
        let leaf_le = leaf_idx.to_le_bytes();

        let mut wots_sig = [0u8; PQ_WOTS_SIG_LEN];
        for c in 0..PQ_CHAINS {
            let mut cur = Self::secret_chain_0(&self.master_seed, &unit_le, &self.holder, &leaf_le, c as u8);
            for step in 0..digits[c] {
                cur = chain_step_16(&unit_le, &self.holder, &leaf_le, c as u8, step, &cur);
            }
            wots_sig[c * PQ_NODE_LEN..(c + 1) * PQ_NODE_LEN].copy_from_slice(&cur);
        }

        let mut auth_path = Vec::with_capacity(self.height as usize);
        let mut pos = leaf_idx as usize;
        for lvl in 0..self.height as usize {
            auth_path.push(self.levels[lvl][pos ^ 1]);
            pos >>= 1;
        }
        PqVoteSignature { leaf_idx, wots_sig, auth_path }
    }
}

/// Build `register_pq_key` instruction (tag 58).
pub fn register_pq_key(holder: Pubkey, unit: u64, root: [u8; 32], height: u8) -> Instruction {
    let mut data = Vec::with_capacity(1 + 8 + 32 + 1);
    data.push(IX_REGISTER_PQ_KEY);
    data.extend_from_slice(&unit.to_le_bytes());
    data.extend_from_slice(&root);
    data.push(height);
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(holder, true),
            AccountMeta::new_readonly(registry_pda(unit), false),
            AccountMeta::new(pq_key_pda(unit, &holder), false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        data,
    }
}

/// Build `attest_pq` instruction (tag 59): crank lands `holder`'s post-quantum vote on-chain.
pub fn attest_pq(
    crank: Pubkey,
    holder: Pubkey,
    proposal_hash: [u8; 32],
    unit: u64,
    choice: u8,
    sig: &PqVoteSignature,
) -> Instruction {
    let mut data = Vec::with_capacity(1 + 32 + 8 + 1 + 2 + PQ_WOTS_SIG_LEN + sig.auth_path.len() * PQ_NODE_LEN);
    data.push(IX_ATTEST_PQ);
    data.extend_from_slice(&proposal_hash);
    data.extend_from_slice(&unit.to_le_bytes());
    data.push(choice);
    data.extend_from_slice(&sig.leaf_idx.to_le_bytes());
    data.extend_from_slice(&sig.wots_sig);
    for node in &sig.auth_path {
        data.extend_from_slice(node);
    }
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(crank, true),
            AccountMeta::new(registry_pda(unit), false),
            AccountMeta::new(session_pda(&proposal_hash, unit), false),
            AccountMeta::new(treasury_pda(unit), false),
            AccountMeta::new(pq_key_pda(unit, &holder), false),
        ],
        data,
    }
}

/// Host-side reference verification matching `swarmgov_treasury::pq::verify_pq_vote` byte-for-byte.
pub fn verify_pq_vote_host(
    expected_root: &[u8; 32],
    height: u8,
    unit: u64,
    holder: &Pubkey,
    proposal_hash: &[u8; 32],
    choice: u8,
    sig: &PqVoteSignature,
) -> bool {
    if height == 0 || height > PQ_MAX_HEIGHT || (sig.leaf_idx as u32) >= (1u32 << height) {
        return false;
    }
    if sig.auth_path.len() != height as usize {
        return false;
    }
    let holder_bytes = holder.to_bytes();
    let unit_le = unit.to_le_bytes();
    let leaf_le = sig.leaf_idx.to_le_bytes();
    let env = vote_envelope(proposal_hash, unit, choice);
    let msg_hash = sha256_slices(&[&env]);
    let digits = digest_to_digits(&msg_hash);

    let mut pk_buf = [0u8; PQ_WOTS_SIG_LEN];
    for c in 0..PQ_CHAINS {
        let mut cur = [0u8; PQ_NODE_LEN];
        cur.copy_from_slice(&sig.wots_sig[c * PQ_NODE_LEN..(c + 1) * PQ_NODE_LEN]);
        for step in digits[c]..PQ_MAX_STEP {
            cur = chain_step_16(&unit_le, &holder_bytes, &leaf_le, c as u8, step, &cur);
        }
        pk_buf[c * PQ_NODE_LEN..(c + 1) * PQ_NODE_LEN].copy_from_slice(&cur);
    }
    let leaf_full = sha256_slices(&[PQ_PK_DOMAIN, &unit_le, &holder_bytes, &leaf_le, &pk_buf]);
    let mut node = [0u8; PQ_NODE_LEN];
    node.copy_from_slice(&leaf_full[..PQ_NODE_LEN]);
    let mut pos = sig.leaf_idx as usize;
    for sibling in &sig.auth_path {
        node = if pos & 1 == 0 {
            merkle_parent_16(&node, sibling)
        } else {
            merkle_parent_16(sibling, &node)
        };
        pos >>= 1;
    }
    let computed_root = sha256_slices(&[PQ_ROOT_DOMAIN, &unit_le, &holder_bytes, &[height], &node]);
    computed_root == *expected_root
}

// ---- Post-Quantum Goldilocks FRI-STARK Batch Instruction Builders (tags 60/61/62) ----

/// PDA of a temporary `PqStarkBuf` staging buffer (`[b"pqstark", crank, batch_id_le]`).
pub fn pq_stark_buf_pda(crank: &Pubkey, batch_id: u64) -> Pubkey {
    Pubkey::find_program_address(&[b"pqstark", crank.as_ref(), &batch_id.to_le_bytes()], &PROGRAM_ID).0
}

/// Build `IX_PQ_STARK_OPEN (60)`: allocates the staging PDA (100% rent refunded upon verify).
pub fn pq_stark_open(
    crank: Pubkey,
    batch_id: u64,
    unit: u64,
    proposal_hash: [u8; 32],
    choice: u8,
    proof_len: u32,
) -> Instruction {
    let mut data = Vec::with_capacity(1 + 8 + 8 + 32 + 1 + 4);
    data.push(IX_PQ_STARK_OPEN);
    data.extend_from_slice(&batch_id.to_le_bytes());
    data.extend_from_slice(&unit.to_le_bytes());
    data.extend_from_slice(&proposal_hash);
    data.push(choice);
    data.extend_from_slice(&proof_len.to_le_bytes());
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(crank, true),
            AccountMeta::new(pq_stark_buf_pda(&crank, batch_id), false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        data,
    }
}

/// Build `IX_PQ_STARK_APPEND (61)`: uploads one proof chunk (`<= 900 B`) at `offset`.
pub fn pq_stark_append(crank: Pubkey, batch_id: u64, offset: u32, chunk: &[u8]) -> Instruction {
    let mut data = Vec::with_capacity(1 + 4 + chunk.len());
    data.push(IX_PQ_STARK_APPEND);
    data.extend_from_slice(&offset.to_le_bytes());
    data.extend_from_slice(chunk);
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(crank, true),
            AccountMeta::new(pq_stark_buf_pda(&crank, batch_id), false),
        ],
        data,
    }
}

/// Build `IX_PQ_STARK_STEP (63)`: verifies queries `start_q..end_q` into `PqStarkBuf.verified_mask`.
pub fn pq_stark_step(
    crank: Pubkey,
    batch_id: u64,
    log_k: u8,
    total_weight: u64,
    committee_eval1: u64,
    committee_eval2: u64,
    start_q: u8,
    end_q: u8,
) -> Instruction {
    let mut data = Vec::with_capacity(1 + 1 + 8 + 8 + 8 + 2);
    data.push(IX_PQ_STARK_STEP);
    data.push(log_k);
    data.extend_from_slice(&total_weight.to_le_bytes());
    data.extend_from_slice(&committee_eval1.to_le_bytes());
    data.extend_from_slice(&committee_eval2.to_le_bytes());
    data.push(start_q);
    data.push(end_q);
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(crank, true),
            AccountMeta::new(pq_stark_buf_pda(&crank, batch_id), false),
        ],
        data,
    }
}

/// Build `IX_PQ_STARK_VERIFY (62)` for the final query slice `slice: Option<(start_q, end_q)>`.
pub fn pq_stark_verify_slice(
    crank: Pubkey,
    batch_id: u64,
    unit: u64,
    proposal_hash: [u8; 32],
    log_k: u8,
    total_weight: u64,
    committee_eval1: u64,
    committee_eval2: u64,
    voters: &[Pubkey],
    slice: Option<(u8, u8)>,
) -> Instruction {
    let mut data = Vec::with_capacity(1 + 1 + 8 + 8 + 8 + 2);
    data.push(IX_PQ_STARK_VERIFY);
    data.push(log_k);
    data.extend_from_slice(&total_weight.to_le_bytes());
    data.extend_from_slice(&committee_eval1.to_le_bytes());
    data.extend_from_slice(&committee_eval2.to_le_bytes());
    if let Some((s, e)) = slice {
        data.push(s);
        data.push(e);
    }
    let mut accounts = Vec::with_capacity(5 + voters.len());
    accounts.push(AccountMeta::new(crank, true));
    accounts.push(AccountMeta::new(pq_stark_buf_pda(&crank, batch_id), false));
    accounts.push(AccountMeta::new(registry_pda(unit), false));
    accounts.push(AccountMeta::new(session_pda(&proposal_hash, unit), false));
    accounts.push(AccountMeta::new(treasury_pda(unit), false));
    for v in voters {
        accounts.push(AccountMeta::new_readonly(pq_key_pda(unit, v), false));
    }
    Instruction { program_id: PROGRAM_ID, accounts, data }
}

/// Build `IX_PQ_STARK_VERIFY (62)` verifying all queries in one transaction.
pub fn pq_stark_verify(
    crank: Pubkey,
    batch_id: u64,
    unit: u64,
    proposal_hash: [u8; 32],
    log_k: u8,
    total_weight: u64,
    committee_eval1: u64,
    committee_eval2: u64,
    voters: &[Pubkey],
) -> Instruction {
    pq_stark_verify_slice(
        crank,
        batch_id,
        unit,
        proposal_hash,
        log_k,
        total_weight,
        committee_eval1,
        committee_eval2,
        voters,
        None,
    )
}

/// PDA of a unit's on-chain anchored SwarmClock `0x53` `RATUM` lineage head (`[b"lineage", &unit_le]`).
pub fn lineage_pda(unit: u64) -> Pubkey {
    Pubkey::find_program_address(&[b"lineage", &unit.to_le_bytes()], &PROGRAM_ID).0
}

/// Read-only view of an on-chain `SwarmClockLineage` PDA (`DISC_LINEAGE = 30`, 83 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageView {
    pub unit: u64,
    pub height: u64,
    pub last_ratum_hash: [u8; 32],
    pub last_book_root: [u8; 32],
    pub bump: u8,
}

impl LineageView {
    pub fn parse(d: &[u8]) -> Option<Self> {
        if !header_ok(d, DISC_LINEAGE, LINEAGE_SIZE) {
            return None;
        }
        Some(Self {
            unit: u64_at(d, 2),
            height: u64_at(d, 10),
            last_ratum_hash: d[18..50].try_into().ok()?,
            last_book_root: d[50..82].try_into().ok()?,
            bump: d[82],
        })
    }
}

/// Build `IX_SEAL (21)` with trailing `[lineage (w), system]` for chained 90-byte `0x53` SwarmClock
/// checkpoints so fork rejection (`SwarmGovError::LineageFork = Custom: 80`) and lineage advancement
/// execute atomically inside `seal` before `RATUM` can ever commit.
pub fn seal_with_lineage(crank: Pubkey, proposal_hash: [u8; 32], unit: u64) -> Instruction {
    let mut data = Vec::with_capacity(1 + 32 + 8);
    data.push(swarmgov_treasury::IX_SEAL);
    data.extend_from_slice(&proposal_hash);
    data.extend_from_slice(&unit.to_le_bytes());
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(crank, true),
            AccountMeta::new(registry_pda(unit), false),
            AccountMeta::new(session_pda(&proposal_hash, unit), false),
            AccountMeta::new_readonly(proposal_pda(&proposal_hash), false),
            AccountMeta::new(treasury_pda(unit), false),
            AccountMeta::new(lineage_pda(unit), false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        data,
    }
}

/// Build `IX_ANCHOR_LINEAGE (64)` anchoring a sealed `RATUM` `0x53` SwarmClock checkpoint on-chain.
pub fn anchor_lineage(payer: Pubkey, proposal_hash: [u8; 32], unit: u64) -> Instruction {
    let mut data = Vec::with_capacity(1 + 32 + 8);
    data.push(IX_ANCHOR_LINEAGE);
    data.extend_from_slice(&proposal_hash);
    data.extend_from_slice(&unit.to_le_bytes());
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(proposal_pda(&proposal_hash), false),
            AccountMeta::new_readonly(session_pda(&proposal_hash, unit), false),
            AccountMeta::new(lineage_pda(unit), false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        data,
    }
}

/// PDA of a unit's on-chain `ReleaseLineage` anti-rollback head (`[b"release_lineage", &unit_le]`).
pub fn release_lineage_pda(unit: u64) -> Pubkey {
    Pubkey::find_program_address(&[b"release_lineage", &unit.to_le_bytes()], &PROGRAM_ID).0
}

/// Read-only view of an on-chain `ReleaseLineage` PDA (`DISC_RELEASE_LINEAGE = 31`, 91 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseLineageView {
    pub unit: u64,
    pub height: u64,
    pub last_ratum_hash: [u8; 32],
    pub last_commit: [u8; 32],
    pub last_opened: u64,
    pub bump: u8,
}

impl ReleaseLineageView {
    pub fn parse(d: &[u8]) -> Option<Self> {
        if !header_ok(d, DISC_RELEASE_LINEAGE, RELEASE_LINEAGE_SIZE) {
            return None;
        }
        Some(Self {
            unit: u64_at(d, 2),
            height: u64_at(d, 10),
            last_ratum_hash: d[18..50].try_into().ok()?,
            last_commit: d[50..82].try_into().ok()?,
            last_opened: u64_at(d, 82),
            bump: d[90],
        })
    }
}

/// Build `IX_SEAL` with trailing `[release_lineage (w), system]` so `0x52` release commits
/// enforce anti-rollback `ReleaseLineage` atomically BEFORE `RATUM` commits on-chain.
pub fn seal_with_release_lineage(crank: Pubkey, proposal_hash: [u8; 32], unit: u64) -> Instruction {
    let mut ix = crate::seal(crank, proposal_hash, unit);
    ix.accounts.push(AccountMeta::new(release_lineage_pda(unit), false));
    ix.accounts.push(AccountMeta::new_readonly(SYSTEM_PROGRAM, false));
    ix
}

/// Build `IX_ANCHOR_RELEASE_LINEAGE (65)` anchoring a sealed `RATUM` `0x52` release commit on-chain.
pub fn anchor_release_lineage(
    payer: Pubkey,
    proposal_hash: [u8; 32],
    unit: u64,
    expected_prev_ratum: [u8; 32],
) -> Instruction {
    let mut data = Vec::with_capacity(1 + 32 + 8 + 32);
    data.push(IX_ANCHOR_RELEASE_LINEAGE);
    data.extend_from_slice(&proposal_hash);
    data.extend_from_slice(&unit.to_le_bytes());
    data.extend_from_slice(&expected_prev_ratum);
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(proposal_pda(&proposal_hash), false),
            AccountMeta::new_readonly(session_pda(&proposal_hash, unit), false),
            AccountMeta::new(release_lineage_pda(unit), false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{VOTE_CONTRA, VOTE_PRO};

    #[test]
    fn pq_tree_signs_verifies_and_fits_single_solana_tx_at_height_6() {
        let holder = Pubkey::new_from_array([0x33; 32]);
        let crank = Pubkey::new_from_array([0x99; 32]);
        let prop = sha256_slices(&[b"pq-branch-vote-1"]);
        let tree = PqKeyTree::from_seed(&[0x42; 32], 1, &holder, 6);
        assert_eq!(tree.capacity(), 64);

        let sig = tree.sign_vote(&prop, VOTE_PRO, 7);
        assert!(verify_pq_vote_host(&tree.root(), 6, 1, &holder, &prop, VOTE_PRO, &sig));
        assert!(!verify_pq_vote_host(&tree.root(), 6, 1, &holder, &prop, VOTE_CONTRA, &sig));

        let ix = attest_pq(crank, holder, prop, 1, VOTE_PRO, &sig);
        // 1 + 32 + 8 + 1 + 2 + 720 + 96 = 860 bytes ix data -> ~1,131 bytes wire tx <= 1,232 MTU
        assert_eq!(ix.data.len(), 860);
    }
}
