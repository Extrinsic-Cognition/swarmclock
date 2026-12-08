//! Off-chain Byzantine-Tolerant Consensus with dual Signature Policy:
//!   - **`SignatureMode::PostQuantumOnly`** (DEFAULT for 3-unit branches per Nov 27 22:07 UTC ruling:
//!     "Yes, post-quantum"): 100% curve-free — every vote is signed with **ML-DSA-87** (off-chain)
//!     and optionally **Winternitz SHA-256** (`winternitz.rs`, curve-free on-chain PQ verification on
//!     Solana today via `sol_sha256`). Zero BLS keys, zero elliptic curves.
//!   - **`SignatureMode::SolanaBlsSettlement`** (opt-in for many-voter floor chambers, `n >= 4`,
//!     where 100+ voters collapse into ONE 5,000-lamport `attest_bls` transaction): dual ML-DSA-87 +
//!     BLS G1 share over Swarmgov's `vote_point(proposal_hash, unit, choice)`.
//!
//! Quorum policies:
//!   - `QuorumRule::BranchTwoOfThree` (`ceil(2W/3)` = 2 of 3 for `<= 3` units; default for branches)
//!   - `QuorumRule::SupermajorityByzantine` (`floor(2W/3) + 1` = `2f + 1` for `n >= 4`)

use crate::envelope::MemberCredential;
use crate::poh::Hash32;
use crate::winternitz::{verify_tree_sig, WinternitzTree, WinternitzTreeSignature};
use blstrs::{G1Affine, G2Affine};
use swarmclock_sign::{verify as pq_verify, Signer};
use swarmgov_client::bls::{self, BlsKeypair};
use swarmgov_treasury::bls::{G1_LEN, G2_LEN};
use serde::{Deserialize, Serialize};
use solana_pubkey::Pubkey;
use std::collections::{BTreeMap, BTreeSet};

pub const BFT_VOTE_DOMAIN: &str = "swarmclock:bft:vote:v1";

/// On-chain / off-chain signature policy for a BFT round:
///   - `PostQuantumOnly`: 100% post-quantum (ML-DSA-87 + optional Winternitz SHA-256), zero curves.
///     Mandatory default for 3-unit branches (post-quantum signatures required).
///   - `SolanaBlsSettlement`: ML-DSA-87 off-chain + BLS aggregate for many-voter Solana chambers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureMode {
    PostQuantumOnly,
    SolanaBlsSettlement,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BftError {
    EmptyCommittee,
    ZeroWeight,
    DuplicateValidator,
    InvalidCredential(String),
    UnknownValidator,
    UnitMismatch { want: u64, got: u64 },
    EpochViewMismatch,
    ProposalMismatch,
    InvalidPqSignature,
    InvalidWotsSignature,
    InvalidBlsSignature,
    BlsForbiddenInPqMode,
    DuplicateVote,
    EquivocationDetected(Box<EquivocationProof>),
    QuorumNotReached { have: u64, need: u64 },
}

impl std::fmt::Display for BftError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for BftError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Validator {
    pub credential: MemberCredential,
    pub weight: u64,
}

impl Validator {
    pub fn holder(&self) -> Pubkey {
        self.credential.holder_pubkey()
    }

    pub fn bls_g2(&self) -> Option<G2Affine> {
        if self.credential.bls_pk.is_empty() {
            return None;
        }
        let bytes: [u8; G2_LEN] = self.credential.bls_pk.as_slice().try_into().ok()?;
        G2Affine::from_uncompressed(&bytes).into_option()
    }
}

/// Quorum policy for a SwarmClock committee:
///   - `BranchTwoOfThree`: `ceil(2W/3)` — 2 of 3 in a 3-unit branch (Sept 14 & Nov 23 law)
///   - `SupermajorityByzantine`: `floor(2W/3) + 1` — `2f + 1` for `n = 3f + 1` multi-owner committees
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuorumRule {
    BranchTwoOfThree,
    SupermajorityByzantine,
}

#[derive(Clone, Debug)]
pub struct Committee {
    pub unit: u64,
    pub rule: QuorumRule,
    validators: BTreeMap<[u8; 32], Validator>,
    total_weight: u64,
}

impl Committee {
    /// Create a committee using the house default: `BranchTwoOfThree` (2 of 3) for `<= 3` members,
    /// `SupermajorityByzantine` (`2f + 1`) for `>= 4` members.
    pub fn new(unit: u64, members: Vec<Validator>) -> Result<Self, BftError> {
        let rule = if members.len() <= 3 {
            QuorumRule::BranchTwoOfThree
        } else {
            QuorumRule::SupermajorityByzantine
        };
        Self::with_rule(unit, members, rule)
    }

    pub fn with_rule(unit: u64, members: Vec<Validator>, rule: QuorumRule) -> Result<Self, BftError> {
        if members.is_empty() {
            return Err(BftError::EmptyCommittee);
        }
        let mut validators = BTreeMap::new();
        let mut total_weight = 0u64;
        for v in members {
            if v.weight == 0 {
                return Err(BftError::ZeroWeight);
            }
            if v.credential.unit != unit {
                return Err(BftError::UnitMismatch { want: unit, got: v.credential.unit });
            }
            v.credential.verify().map_err(|e| BftError::InvalidCredential(e.to_string()))?;
            if validators.contains_key(&v.credential.holder) {
                return Err(BftError::DuplicateValidator);
            }
            total_weight = total_weight.saturating_add(v.weight);
            validators.insert(v.credential.holder, v);
        }
        Ok(Self { unit, rule, validators, total_weight })
    }

    /// Default signature mode for this committee:
    ///   - 3-unit branches (`BranchTwoOfThree`) default to `PostQuantumOnly` (Nov 27 22:07 UTC ruling).
    ///   - Larger committees with BLS credentials default to `SolanaBlsSettlement`; without BLS keys, `PostQuantumOnly`.
    pub fn default_signature_mode(&self) -> SignatureMode {
        if self.rule == QuorumRule::BranchTwoOfThree {
            return SignatureMode::PostQuantumOnly;
        }
        if self.validators.values().all(|v| v.credential.has_bls()) {
            SignatureMode::SolanaBlsSettlement
        } else {
            SignatureMode::PostQuantumOnly
        }
    }

    pub fn total_weight(&self) -> u64 {
        self.total_weight
    }

    pub fn quorum_weight(&self) -> u64 {
        match self.rule {
            QuorumRule::BranchTwoOfThree => (self.total_weight * 2).div_ceil(3),
            QuorumRule::SupermajorityByzantine => (self.total_weight * 2) / 3 + 1,
        }
    }

    pub fn get(&self, holder: &[u8; 32]) -> Option<&Validator> {
        self.validators.get(holder)
    }

    pub fn len(&self) -> usize {
        self.validators.len()
    }

    pub fn is_empty(&self) -> bool {
        self.validators.is_empty()
    }
}

/// One validator's BFT vote (ML-DSA-87 required; optional Winternitz SHA-256 on-chain PQ proof;
/// optional BLS G1 share only in `SolanaBlsSettlement` mode).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBftVote {
    pub epoch: u64,
    pub view: u64,
    pub unit: u64,
    pub proposal_hash: Hash32,
    pub checkpoint_root: Hash32,
    pub poh_count: u64,
    pub choice: u8,
    pub voter: [u8; 32],
    pub pq_sig: Vec<u8>,
    #[serde(default)]
    pub wots_sig: Option<WinternitzTreeSignature>,
    pub bls_sig: Vec<u8>,
}

impl SignedBftVote {
    pub fn pq_preimage(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 8 + 8 + 32 + 32 + 8 + 1 + 32);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.view.to_be_bytes());
        out.extend_from_slice(&self.unit.to_be_bytes());
        out.extend_from_slice(&self.proposal_hash);
        out.extend_from_slice(&self.checkpoint_root);
        out.extend_from_slice(&self.poh_count.to_be_bytes());
        out.push(self.choice);
        out.extend_from_slice(&self.voter);
        out
    }

    /// Canonical 32-byte digest for Winternitz SHA-256 on-chain PQ signing.
    pub fn wots_digest(&self) -> Hash32 {
        crate::winternitz::hash_message(BFT_VOTE_DOMAIN.as_bytes(), &self.pq_preimage())
    }

    /// Sign a pure Post-Quantum vote (ML-DSA-87 + optional Winternitz SHA-256 tree leaf;
    /// zero elliptic curves, empty `bls_sig`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_pq_only(
        epoch: u64,
        view: u64,
        unit: u64,
        proposal_hash: Hash32,
        checkpoint_root: Hash32,
        poh_count: u64,
        choice: u8,
        holder: Pubkey,
        pq_signer: &Signer,
        wots_tree: Option<&mut WinternitzTree>,
    ) -> Result<Self, BftError> {
        let mut vote = Self {
            epoch,
            view,
            unit,
            proposal_hash,
            checkpoint_root,
            poh_count,
            choice,
            voter: holder.to_bytes(),
            pq_sig: Vec::new(),
            wots_sig: None,
            bls_sig: Vec::new(),
        };
        let preimage = vote.pq_preimage();
        vote.pq_sig = pq_signer
            .sign(BFT_VOTE_DOMAIN, &preimage)
            .map_err(|_| BftError::InvalidPqSignature)?;
        if let Some(tree) = wots_tree {
            let digest = vote.wots_digest();
            vote.wots_sig = Some(tree.sign_next(&digest).map_err(|_| BftError::InvalidWotsSignature)?);
        }
        Ok(vote)
    }

    /// Sign a dual-mode vote with both ML-DSA-87 (off-chain PQ) and BLS (many-voter Solana settlement).
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        epoch: u64,
        view: u64,
        unit: u64,
        proposal_hash: Hash32,
        checkpoint_root: Hash32,
        poh_count: u64,
        choice: u8,
        holder: Pubkey,
        pq_signer: &Signer,
        bls_key: &BlsKeypair,
    ) -> Result<Self, BftError> {
        let mut vote = Self::sign_pq_only(
            epoch,
            view,
            unit,
            proposal_hash,
            checkpoint_root,
            poh_count,
            choice,
            holder,
            pq_signer,
            None,
        )?;
        let hp = bls::vote_point(&proposal_hash, unit, choice);
        vote.bls_sig = bls::point_bytes(&bls_key.sign(&hp.point)).to_vec();
        Ok(vote)
    }

    /// Verify this vote under `mode`. Returns `Some(G1Affine)` in `SolanaBlsSettlement` mode
    /// and `None` in `PostQuantumOnly` mode (rejecting any BLS bytes in PQ-only mode).
    pub fn verify_in_mode(&self, validator: &Validator, mode: SignatureMode) -> Result<Option<G1Affine>, BftError> {
        if validator.credential.holder != self.voter {
            return Err(BftError::UnknownValidator);
        }
        if !pq_verify(
            &validator.credential.pq_pk,
            BFT_VOTE_DOMAIN,
            &self.pq_preimage(),
            &self.pq_sig,
        ) {
            return Err(BftError::InvalidPqSignature);
        }
        if let Some(wots_root) = validator.credential.wots_root {
            if let Some(ref wsig) = self.wots_sig {
                verify_tree_sig(&wots_root, &self.wots_digest(), wsig)
                    .map_err(|_| BftError::InvalidWotsSignature)?;
            } else if mode == SignatureMode::PostQuantumOnly {
                return Err(BftError::InvalidWotsSignature);
            }
        }
        match mode {
            SignatureMode::PostQuantumOnly => {
                if !self.bls_sig.is_empty() {
                    return Err(BftError::BlsForbiddenInPqMode);
                }
                Ok(None)
            }
            SignatureMode::SolanaBlsSettlement => {
                let sig_bytes: [u8; G1_LEN] = self
                    .bls_sig
                    .as_slice()
                    .try_into()
                    .map_err(|_| BftError::InvalidBlsSignature)?;
                let sig = G1Affine::from_uncompressed(&sig_bytes)
                    .into_option()
                    .ok_or(BftError::InvalidBlsSignature)?;
                let pk = validator.bls_g2().ok_or(BftError::InvalidBlsSignature)?;
                let hp = bls::vote_point(&self.proposal_hash, self.unit, self.choice);
                if !bls::verify(&hp.point, &pk, &sig) {
                    return Err(BftError::InvalidBlsSignature);
                }
                Ok(Some(sig))
            }
        }
    }

    /// Back-compatible verification helper for BLS settlement mode.
    pub fn verify_against(&self, validator: &Validator) -> Result<G1Affine, BftError> {
        self.verify_in_mode(validator, SignatureMode::SolanaBlsSettlement)?
            .ok_or(BftError::InvalidBlsSignature)
    }
}

/// Cryptographic proof that one validator signed conflicting votes in the same round.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationProof {
    pub voter: [u8; 32],
    pub vote_a: SignedBftVote,
    pub vote_b: SignedBftVote,
}

impl EquivocationProof {
    pub fn verify(&self, committee: &Committee) -> bool {
        let mode = if self.vote_a.bls_sig.is_empty() && self.vote_b.bls_sig.is_empty() {
            SignatureMode::PostQuantumOnly
        } else {
            SignatureMode::SolanaBlsSettlement
        };
        self.verify_in_mode(committee, mode)
    }

    pub fn verify_in_mode(&self, committee: &Committee, mode: SignatureMode) -> bool {
        let Some(v) = committee.get(&self.voter) else {
            return false;
        };
        if self.vote_a.voter != self.voter || self.vote_b.voter != self.voter {
            return false;
        }
        if self.vote_a.epoch != self.vote_b.epoch
            || self.vote_a.view != self.vote_b.view
            || self.vote_a.unit != self.vote_b.unit
            || self.vote_a.proposal_hash != self.vote_b.proposal_hash
        {
            return false;
        }
        let conflicts = self.vote_a.choice != self.vote_b.choice
            || self.vote_a.checkpoint_root != self.vote_b.checkpoint_root;
        if !conflicts {
            return false;
        }
        self.vote_a.verify_in_mode(v, mode).is_ok() && self.vote_b.verify_in_mode(v, mode).is_ok()
    }
}

/// Finalized off-chain BFT certificate:
///   - In `PostQuantumOnly` mode: carries every signer's ML-DSA-87 vote (plus optional Winternitz
///     SHA-256 on-chain PQ proof) and EMPTY `aggregate_bls_sig`.
///   - In `SolanaBlsSettlement` mode: carries ONE aggregated BLS G1 signature ready for
///     `swarmgov_treasury::ix::bls::attest_bls`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumCertificate {
    pub signature_mode: SignatureMode,
    pub epoch: u64,
    pub view: u64,
    pub unit: u64,
    pub proposal_hash: Hash32,
    pub checkpoint_root: Hash32,
    pub choice: u8,
    pub weight: u64,
    pub quorum_weight: u64,
    pub signers: Vec<[u8; 32]>,
    #[serde(default)]
    pub pq_votes: Vec<SignedBftVote>,
    pub aggregate_bls_sig: Vec<u8>,
    pub vote_ctr: u32,
    pub vote_y: Vec<u8>,
}

impl QuorumCertificate {
    /// Verify the certificate according to its `signature_mode` and check that the combined
    /// unique signer weight meets the committee's quorum.
    pub fn verify(&self, committee: &Committee) -> Result<(), BftError> {
        if committee.unit != self.unit {
            return Err(BftError::UnitMismatch { want: committee.unit, got: self.unit });
        }
        match self.signature_mode {
            SignatureMode::PostQuantumOnly => {
                if !self.aggregate_bls_sig.is_empty() {
                    return Err(BftError::BlsForbiddenInPqMode);
                }
                if self.pq_votes.len() != self.signers.len() {
                    return Err(BftError::InvalidPqSignature);
                }
                let mut seen = BTreeSet::new();
                let mut weight = 0u64;
                for (holder, vote) in self.signers.iter().zip(self.pq_votes.iter()) {
                    if !seen.insert(*holder) {
                        return Err(BftError::DuplicateValidator);
                    }
                    if vote.voter != *holder
                        || vote.epoch != self.epoch
                        || vote.view != self.view
                        || vote.unit != self.unit
                        || vote.proposal_hash != self.proposal_hash
                        || vote.checkpoint_root != self.checkpoint_root
                        || vote.choice != self.choice
                    {
                        return Err(BftError::ProposalMismatch);
                    }
                    let v = committee.get(holder).ok_or(BftError::UnknownValidator)?;
                    vote.verify_in_mode(v, SignatureMode::PostQuantumOnly)?;
                    weight = weight.saturating_add(v.weight);
                }
                if weight < committee.quorum_weight() {
                    return Err(BftError::QuorumNotReached { have: weight, need: committee.quorum_weight() });
                }
                Ok(())
            }
            SignatureMode::SolanaBlsSettlement => {
                let sig_bytes: [u8; G1_LEN] = self
                    .aggregate_bls_sig
                    .as_slice()
                    .try_into()
                    .map_err(|_| BftError::InvalidBlsSignature)?;
                let agg_sig = G1Affine::from_uncompressed(&sig_bytes)
                    .into_option()
                    .ok_or(BftError::InvalidBlsSignature)?;

                let mut seen = BTreeSet::new();
                let mut pks = Vec::with_capacity(self.signers.len());
                let mut weight = 0u64;
                for holder in &self.signers {
                    if !seen.insert(*holder) {
                        return Err(BftError::DuplicateValidator);
                    }
                    let v = committee.get(holder).ok_or(BftError::UnknownValidator)?;
                    let pk = v.bls_g2().ok_or(BftError::InvalidBlsSignature)?;
                    pks.push(pk);
                    weight = weight.saturating_add(v.weight);
                }
                if weight < committee.quorum_weight() {
                    return Err(BftError::QuorumNotReached { have: weight, need: committee.quorum_weight() });
                }
                let agg_pk = bls::aggregate_keys(&pks);
                let hp = bls::vote_point(&self.proposal_hash, self.unit, self.choice);
                if !bls::verify(&hp.point, &agg_pk, &agg_sig) {
                    return Err(BftError::InvalidBlsSignature);
                }
                Ok(())
            }
        }
    }

    pub fn signer_pubkeys(&self) -> Vec<Pubkey> {
        self.signers.iter().map(|b| Pubkey::new_from_array(*b)).collect()
    }
}

/// Stateful BFT consensus round for one `(epoch, view, proposal_hash)`.
pub struct BftRound {
    committee: Committee,
    mode: SignatureMode,
    epoch: u64,
    view: u64,
    proposal_hash: Hash32,
    votes: BTreeMap<[u8; 32], (SignedBftVote, Option<G1Affine>)>,
    slashed: BTreeSet<[u8; 32]>,
    equivocations: Vec<EquivocationProof>,
}

impl BftRound {
    /// Start a round using `committee.default_signature_mode()` (`PostQuantumOnly` for 3-unit branches,
    /// `SolanaBlsSettlement` for larger BLS committees).
    pub fn new(committee: Committee, epoch: u64, view: u64, proposal_hash: Hash32) -> Self {
        let mode = committee.default_signature_mode();
        Self::with_mode(committee, epoch, view, proposal_hash, mode)
    }

    pub fn with_mode(
        committee: Committee,
        epoch: u64,
        view: u64,
        proposal_hash: Hash32,
        mode: SignatureMode,
    ) -> Self {
        Self {
            committee,
            mode,
            epoch,
            view,
            proposal_hash,
            votes: BTreeMap::new(),
            slashed: BTreeSet::new(),
            equivocations: Vec::new(),
        }
    }

    pub fn mode(&self) -> SignatureMode {
        self.mode
    }

    pub fn equivocations(&self) -> &[EquivocationProof] {
        &self.equivocations
    }

    pub fn slashed(&self) -> &BTreeSet<[u8; 32]> {
        &self.slashed
    }

    /// Ingest a validator vote. Verifies ML-DSA-87 (plus Winternitz PQ or BLS according to `self.mode`),
    /// detects Byzantine equivocation, removes equivocators, and records slashing evidence.
    pub fn ingest_vote(&mut self, vote: SignedBftVote) -> Result<(), BftError> {
        if vote.unit != self.committee.unit {
            return Err(BftError::UnitMismatch { want: self.committee.unit, got: vote.unit });
        }
        if vote.epoch != self.epoch || vote.view != self.view {
            return Err(BftError::EpochViewMismatch);
        }
        if vote.proposal_hash != self.proposal_hash {
            return Err(BftError::ProposalMismatch);
        }
        let validator = self.committee.get(&vote.voter).ok_or(BftError::UnknownValidator)?;
        let g1_sig = vote.verify_in_mode(validator, self.mode)?;

        if self.slashed.contains(&vote.voter) {
            return Err(BftError::DuplicateVote);
        }
        if let Some((prev, _)) = self.votes.get(&vote.voter) {
            if prev.choice == vote.choice && prev.checkpoint_root == vote.checkpoint_root {
                return Err(BftError::DuplicateVote);
            }
            let proof = EquivocationProof {
                voter: vote.voter,
                vote_a: prev.clone(),
                vote_b: vote,
            };
            self.votes.remove(&proof.voter);
            self.slashed.insert(proof.voter);
            self.equivocations.push(proof.clone());
            return Err(BftError::EquivocationDetected(Box::new(proof)));
        }

        self.votes.insert(vote.voter, (vote, g1_sig));
        Ok(())
    }

    /// Assemble a verified `QuorumCertificate` for `(checkpoint_root, choice)`.
    pub fn finalize(&self, checkpoint_root: Hash32, choice: u8) -> Result<QuorumCertificate, BftError> {
        let mut signers = Vec::new();
        let mut pq_votes = Vec::new();
        let mut bls_sigs = Vec::new();
        let mut weight = 0u64;

        for (holder, (vote, sig)) in &self.votes {
            if self.slashed.contains(holder) {
                continue;
            }
            if vote.checkpoint_root == checkpoint_root && vote.choice == choice {
                let v = self.committee.get(holder).unwrap();
                signers.push(*holder);
                pq_votes.push(vote.clone());
                if let Some(s) = sig {
                    bls_sigs.push(*s);
                }
                weight = weight.saturating_add(v.weight);
            }
        }

        let need = self.committee.quorum_weight();
        if weight < need {
            return Err(BftError::QuorumNotReached { have: weight, need });
        }

        let qc = match self.mode {
            SignatureMode::PostQuantumOnly => QuorumCertificate {
                signature_mode: SignatureMode::PostQuantumOnly,
                epoch: self.epoch,
                view: self.view,
                unit: self.committee.unit,
                proposal_hash: self.proposal_hash,
                checkpoint_root,
                choice,
                weight,
                quorum_weight: need,
                signers,
                pq_votes,
                aggregate_bls_sig: Vec::new(),
                vote_ctr: 0,
                vote_y: Vec::new(),
            },
            SignatureMode::SolanaBlsSettlement => {
                let agg_sig = bls::aggregate(&bls_sigs);
                let hp = bls::vote_point(&self.proposal_hash, self.committee.unit, choice);
                QuorumCertificate {
                    signature_mode: SignatureMode::SolanaBlsSettlement,
                    epoch: self.epoch,
                    view: self.view,
                    unit: self.committee.unit,
                    proposal_hash: self.proposal_hash,
                    checkpoint_root,
                    choice,
                    weight,
                    quorum_weight: need,
                    signers,
                    pq_votes: Vec::new(),
                    aggregate_bls_sig: bls::point_bytes(&agg_sig).to_vec(),
                    vote_ctr: hp.ctr,
                    vote_y: hp.y.to_vec(),
                }
            }
        };
        qc.verify(&self.committee)?;
        Ok(qc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poh::sha256_bytes;
    use swarmgov_client::{VOTE_CONTRA, VOTE_PRO};

    fn make_validator_bls(seed: u8, unit: u64, weight: u64) -> (Validator, Signer, BlsKeypair, Pubkey) {
        let pq = Signer::from_seed(&[seed; 32]).unwrap();
        let bls_kp = BlsKeypair::from_seed(&[seed.wrapping_add(100); 32]);
        let holder = Pubkey::new_from_array([seed.wrapping_add(50); 32]);
        let cred = MemberCredential::issue(unit, holder, &pq, &bls_kp).unwrap();
        (Validator { credential: cred, weight }, pq, bls_kp, holder)
    }

    fn make_validator_pq(seed: u8, unit: u64, weight: u64) -> (Validator, Signer, WinternitzTree, Pubkey) {
        let pq = Signer::from_seed(&[seed; 32]).unwrap();
        let tree = WinternitzTree::from_seed(&[seed.wrapping_add(77); 32], 4).unwrap();
        let holder = Pubkey::new_from_array([seed.wrapping_add(50); 32]);
        let cred = MemberCredential::issue_pq_only(unit, holder, &pq, Some(tree.root())).unwrap();
        (Validator { credential: cred, weight }, pq, tree, holder)
    }

    #[test]
    fn bft_tolerates_one_equivocating_byzantine_node_in_4_node_bls_committee() {
        let unit = 1;
        let nodes: Vec<_> = (1u8..=4).map(|i| make_validator_bls(i, unit, 1)).collect();
        let committee = Committee::new(unit, nodes.iter().map(|n| n.0.clone()).collect()).unwrap();
        assert_eq!(committee.quorum_weight(), 3);
        assert_eq!(committee.default_signature_mode(), SignatureMode::SolanaBlsSettlement);

        let proposal = sha256_bytes(b"swarmclock-proposal-1");
        let root = sha256_bytes(b"book-root-1");
        let mut round = BftRound::new(committee.clone(), 1, 0, proposal);

        let v4_pro = SignedBftVote::sign(1, 0, unit, proposal, root, 100, VOTE_PRO, nodes[3].3, &nodes[3].1, &nodes[3].2).unwrap();
        let v4_contra = SignedBftVote::sign(1, 0, unit, proposal, root, 101, VOTE_CONTRA, nodes[3].3, &nodes[3].1, &nodes[3].2).unwrap();
        round.ingest_vote(v4_pro).unwrap();
        let err = round.ingest_vote(v4_contra).unwrap_err();
        let BftError::EquivocationDetected(proof) = err else {
            panic!("expected equivocation proof, got {err:?}");
        };
        assert!(proof.verify(&committee));
        assert!(round.slashed().contains(&nodes[3].3.to_bytes()));

        for idx in 0..3 {
            let v = SignedBftVote::sign(
                1, 0, unit, proposal, root, 200 + idx as u64, VOTE_PRO, nodes[idx].3, &nodes[idx].1, &nodes[idx].2,
            ).unwrap();
            round.ingest_vote(v).unwrap();
        }

        let qc = round.finalize(root, VOTE_PRO).unwrap();
        assert_eq!(qc.signature_mode, SignatureMode::SolanaBlsSettlement);
        assert_eq!(qc.signers.len(), 3);
        assert_eq!(qc.weight, 3);
        qc.verify(&committee).unwrap();
    }

    #[test]
    fn three_unit_branch_defaults_to_pure_post_quantum_ml_dsa_plus_winternitz_zero_curves() {
        let unit = 1;
        let mut nodes: Vec<_> = (10u8..=12).map(|i| make_validator_pq(i, unit, 1)).collect();
        let committee = Committee::new(unit, nodes.iter().map(|n| n.0.clone()).collect()).unwrap();
        assert_eq!(committee.rule, QuorumRule::BranchTwoOfThree);
        assert_eq!(committee.quorum_weight(), 2);
        // Ruling Nov 27 22:07 UTC: 3-unit branches seal PostQuantumOnly by default (zero BLS/curves)
        assert_eq!(committee.default_signature_mode(), SignatureMode::PostQuantumOnly);

        let proposal = sha256_bytes(b"branch-release-pq-1");
        let root = sha256_bytes(b"branch-book-pq-1");
        let mut round = BftRound::new(committee.clone(), 1, 0, proposal);
        assert_eq!(round.mode(), SignatureMode::PostQuantumOnly);

        // Chair 3 equivocates in pure PQ mode -> caught & slashed
        let bad_a = {
            let (_, ref pq, ref mut tree, holder) = nodes[2];
            SignedBftVote::sign_pq_only(1, 0, unit, proposal, root, 10, VOTE_PRO, holder, pq, Some(tree)).unwrap()
        };
        let bad_b = {
            let (_, ref pq, ref mut tree, holder) = nodes[2];
            SignedBftVote::sign_pq_only(1, 0, unit, proposal, root, 11, VOTE_CONTRA, holder, pq, Some(tree)).unwrap()
        };
        round.ingest_vote(bad_a).unwrap();
        let err = round.ingest_vote(bad_b).unwrap_err();
        let BftError::EquivocationDetected(proof) = err else {
            panic!("expected PQ equivocation proof, got {err:?}");
        };
        assert!(proof.verify(&committee));

        // Chairs 1 & 2 sign with ML-DSA-87 + Winternitz SHA-256 (zero elliptic curves!)
        for idx in 0..2 {
            let (_, ref pq, ref mut tree, holder) = nodes[idx];
            let v = SignedBftVote::sign_pq_only(
                1, 0, unit, proposal, root, 20 + idx as u64, VOTE_PRO, holder, pq, Some(tree),
            ).unwrap();
            assert!(v.bls_sig.is_empty());
            assert!(v.wots_sig.is_some());
            round.ingest_vote(v).unwrap();
        }

        let qc = round.finalize(root, VOTE_PRO).unwrap();
        assert_eq!(qc.signature_mode, SignatureMode::PostQuantumOnly);
        assert!(qc.aggregate_bls_sig.is_empty(), "PQ-only branch QC carries zero BLS bytes");
        assert_eq!(qc.signers.len(), 2);
        assert_eq!(qc.pq_votes.len(), 2);
        qc.verify(&committee).unwrap();
    }
}
