//! Off-chain BLS Vote Aggregator + Solana v0 Address Lookup Table (ALT) Packer
//! + SwarmClock Checkpoint Proposal Builder (L6 -> L7 bridge to `swarmgov_treasury`).
//!
//! Collapses N member votes on one `(proposal_hash, unit, choice)` into:
//!   - ONE `attest_bls` instruction (tag 27)
//!   - ONE transaction signature fee (5,000 lamports total instead of `(N+1) * 5,000`)
//!   - Automatic Solana v0 message + ALT packing when signer count exceeds legacy 1,232-byte MTU
//!     (supports 100+ signers in ONE 5,000-lamport transaction within 200,000 CU!).

use crate::bft::QuorumCertificate;
use crate::book::BookCheckpoint;
use crate::poh::Hash32;
use blstrs::{G1Affine, G2Affine};
use swarmgov_client::bls::{self, HashPoint};
use swarmgov_treasury::bls::{G1_LEN, G2_LEN};
use serde::{Deserialize, Serialize};
use solana_address::Address;
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_message::legacy::Message as LegacyMessage;
use solana_message::v0::{Message as V0Message, MessageAddressTableLookup};
use solana_message::{AddressLookupTableAccount, VersionedMessage};
use solana_pubkey::Pubkey;
use std::collections::BTreeMap;

/// Solana IPv6 packet MTU limit (1,232 bytes per transaction on the wire).
pub const SOLANA_PACKET_BYTES: usize = 1_232;
/// 1-byte sig count + 64-byte fee payer signature = 65 bytes overhead for a 1-sig tx.
pub const SINGLE_SIG_OVERHEAD: usize = 65;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AggregatorError {
    BadPoint,
    SignatureInvalid,
    DuplicateSigner,
    ConflictingChoice { holder: Pubkey },
    NoShares,
    TxTooLarge { bytes: usize, max: usize },
    CompileFailed(String),
}

impl std::fmt::Display for AggregatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for AggregatorError {}

/// One member's BLS vote share collected off-chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlsVoteShare {
    pub proposal_hash: Hash32,
    pub unit: u64,
    pub choice: u8,
    pub holder: [u8; 32],
    pub bls_pk: Vec<u8>,
    pub bls_sig: Vec<u8>,
}

/// Verified, aggregated side ready to produce a `swarmgov_treasury::ix::bls::attest_bls` instruction.
#[derive(Clone, Debug)]
pub struct AggregatedSide {
    pub proposal_hash: Hash32,
    pub unit: u64,
    pub choice: u8,
    pub point: HashPoint,
    pub aggregate_sig: [u8; G1_LEN],
    pub signers: Vec<Pubkey>,
}

impl AggregatedSide {
    /// Build the exact `swarmgov_treasury` `attest_bls` instruction (tag 27).
    pub fn instruction(&self, crank: Pubkey) -> Instruction {
        bls::attest_bls(
            crank,
            self.proposal_hash,
            self.unit,
            self.choice,
            &self.point,
            &self.aggregate_sig,
            &self.signers,
        )
    }

    /// Build a `QuorumCertificate` directly into an `AggregatedSide`.
    pub fn from_qc(qc: &QuorumCertificate) -> Result<Self, AggregatorError> {
        let agg_sig: [u8; G1_LEN] = qc
            .aggregate_bls_sig
            .as_slice()
            .try_into()
            .map_err(|_| AggregatorError::BadPoint)?;
        let point = bls::vote_point(&qc.proposal_hash, qc.unit, qc.choice);
        Ok(Self {
            proposal_hash: qc.proposal_hash,
            unit: qc.unit,
            choice: qc.choice,
            point,
            aggregate_sig: agg_sig,
            signers: qc.signer_pubkeys(),
        })
    }

    /// All read-only BLS key PDAs referenced by this side (ideal for an ALT).
    pub fn bls_key_pdas(&self) -> Vec<Pubkey> {
        self.signers.iter().map(|s| bls::bls_key_pda(self.unit, s)).collect()
    }
}

/// Off-chain BLS vote aggregator.
#[derive(Default)]
pub struct BlsVoteAggregator {
    /// Keyed by `(proposal_hash, unit, choice)` -> map of `holder -> (G2 pk, G1 sig)`
    sides: BTreeMap<(Hash32, u64, u8), BTreeMap<[u8; 32], (G2Affine, G1Affine)>>,
    /// Tracks each `(proposal_hash, unit, holder)` -> first choice seen, to reject double-choice
    holder_choice: BTreeMap<(Hash32, u64, [u8; 32]), u8>,
}

impl BlsVoteAggregator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify and add one BLS vote share. Rejects malformed points, bad pairings,
    /// duplicate signers, and conflicting choices for the same proposal/unit.
    pub fn add_share(&mut self, share: &BlsVoteShare) -> Result<(), AggregatorError> {
        let pk_bytes: [u8; G2_LEN] = share.bls_pk.as_slice().try_into().map_err(|_| AggregatorError::BadPoint)?;
        let sig_bytes: [u8; G1_LEN] = share.bls_sig.as_slice().try_into().map_err(|_| AggregatorError::BadPoint)?;
        let pk = G2Affine::from_uncompressed(&pk_bytes).into_option().ok_or(AggregatorError::BadPoint)?;
        let sig = G1Affine::from_uncompressed(&sig_bytes).into_option().ok_or(AggregatorError::BadPoint)?;

        let hp = bls::vote_point(&share.proposal_hash, share.unit, share.choice);
        if !bls::verify(&hp.point, &pk, &sig) {
            return Err(AggregatorError::SignatureInvalid);
        }

        let hc_key = (share.proposal_hash, share.unit, share.holder);
        if let Some(&prev_choice) = self.holder_choice.get(&hc_key) {
            if prev_choice != share.choice {
                return Err(AggregatorError::ConflictingChoice {
                    holder: Pubkey::new_from_array(share.holder),
                });
            }
            return Err(AggregatorError::DuplicateSigner);
        }

        self.holder_choice.insert(hc_key, share.choice);
        self.sides
            .entry((share.proposal_hash, share.unit, share.choice))
            .or_default()
            .insert(share.holder, (pk, sig));
        Ok(())
    }

    /// Aggregate all valid shares for `(proposal_hash, unit, choice)` and verify the
    /// combined aggregate pairing before returning.
    pub fn finalize_side(&self, proposal_hash: Hash32, unit: u64, choice: u8) -> Result<AggregatedSide, AggregatorError> {
        let Some(map) = self.sides.get(&(proposal_hash, unit, choice)) else {
            return Err(AggregatorError::NoShares);
        };
        if map.is_empty() {
            return Err(AggregatorError::NoShares);
        }
        let mut signers = Vec::with_capacity(map.len());
        let mut pks = Vec::with_capacity(map.len());
        let mut sigs = Vec::with_capacity(map.len());
        for (holder, (pk, sig)) in map {
            signers.push(Pubkey::new_from_array(*holder));
            pks.push(*pk);
            sigs.push(*sig);
        }
        let point = bls::vote_point(&proposal_hash, unit, choice);
        let agg_pk = bls::aggregate_keys(&pks);
        let agg_sig = bls::aggregate(&sigs);
        if !bls::verify(&point.point, &agg_pk, &agg_sig) {
            return Err(AggregatorError::SignatureInvalid);
        }
        Ok(AggregatedSide {
            proposal_hash,
            unit,
            choice,
            point,
            aggregate_sig: bls::point_bytes(&agg_sig),
            signers,
        })
    }
}

/// Wire-ready Solana message (legacy for small batches, v0 + ALT for large societies).
#[derive(Clone, Debug)]
pub enum PackedAttestMessage {
    Legacy {
        message_bytes: Vec<u8>,
        estimated_tx_bytes: usize,
        signers_count: usize,
    },
    V0WithAlt {
        message_bytes: Vec<u8>,
        estimated_tx_bytes: usize,
        signers_count: usize,
        lookups: Vec<MessageAddressTableLookup>,
    },
}

impl PackedAttestMessage {
    pub fn message_bytes(&self) -> &[u8] {
        match self {
            PackedAttestMessage::Legacy { message_bytes, .. } => message_bytes,
            PackedAttestMessage::V0WithAlt { message_bytes, .. } => message_bytes,
        }
    }

    pub fn estimated_tx_bytes(&self) -> usize {
        match self {
            PackedAttestMessage::Legacy { estimated_tx_bytes, .. } => *estimated_tx_bytes,
            PackedAttestMessage::V0WithAlt { estimated_tx_bytes, .. } => *estimated_tx_bytes,
        }
    }
}

/// Compile an `AggregatedSide` into a single-signature Solana transaction message.
/// Uses a legacy message when it fits inside the 1,232-byte IPv6 MTU; automatically
/// upgrades to a Solana v0 message using the provided Address Lookup Tables when larger.
pub fn pack_attest_bls_message(
    side: &AggregatedSide,
    crank: Pubkey,
    blockhash: [u8; 32],
    lookup_tables: &[AddressLookupTableAccount],
) -> Result<PackedAttestMessage, AggregatorError> {
    let ix = side.instruction(crank);
    let bh = Hash::new_from_array(blockhash);

    // Try legacy first when no ALT is needed
    let legacy = LegacyMessage::new_with_blockhash(&[ix.clone()], Some(&crank), &bh);
    let legacy_bytes = legacy.serialize();
    let legacy_tx_len = SINGLE_SIG_OVERHEAD + legacy_bytes.len();
    if legacy_tx_len <= SOLANA_PACKET_BYTES {
        return Ok(PackedAttestMessage::Legacy {
            message_bytes: legacy_bytes,
            estimated_tx_bytes: legacy_tx_len,
            signers_count: side.signers.len(),
        });
    }

    // Fall back to Solana v0 VersionedMessage with Address Lookup Tables
    if lookup_tables.is_empty() {
        return Err(AggregatorError::TxTooLarge {
            bytes: legacy_tx_len,
            max: SOLANA_PACKET_BYTES,
        });
    }
    let payer_addr = Address::new_from_array(crank.to_bytes());
    let v0 = V0Message::try_compile(&payer_addr, &[ix], lookup_tables, bh)
        .map_err(|e| AggregatorError::CompileFailed(e.to_string()))?;
    let lookups = v0.address_table_lookups.clone();
    let vmsg = VersionedMessage::V0(v0);
    let v0_bytes = vmsg.serialize();
    let v0_tx_len = SINGLE_SIG_OVERHEAD + v0_bytes.len();
    if v0_tx_len > SOLANA_PACKET_BYTES {
        return Err(AggregatorError::TxTooLarge {
            bytes: v0_tx_len,
            max: SOLANA_PACKET_BYTES,
        });
    }
    Ok(PackedAttestMessage::V0WithAlt {
        message_bytes: v0_bytes,
        estimated_tx_bytes: v0_tx_len,
        signers_count: side.signers.len(),
        lookups,
    })
}

/// Build an Address Lookup Table account struct holding all BLS key PDAs for a unit's electorate.
pub fn bls_alt_account(table_key: Pubkey, unit: u64, holders: &[Pubkey]) -> AddressLookupTableAccount {
    AddressLookupTableAccount {
        key: Address::new_from_array(table_key.to_bytes()),
        addresses: holders
            .iter()
            .map(|h| Address::new_from_array(bls::bls_key_pda(unit, h).to_bytes()))
            .collect(),
    }
}

/// Signal kind byte for a SwarmClock Merkle+PoH checkpoint sealed via Swarmgov SIGNAL proposal
/// (beside `swarmgov/seal`'s `0x52` 'R' for release seals; zero new on-chain instructions).
pub const SIGNAL_SWARMCLOCK: u8 = 0x53;

/// Build a Swarmgov `propose_raw` instruction that seals a SwarmClock `BookCheckpoint` on Solana
/// (`manifest = checkpoint.manifest_hash()`, `payload = [CLASS_SIGNAL, 0x53, epoch, entries, root, poh_count, poh_hash]`).
pub fn swarmclock_checkpoint_proposal(
    proposer: Pubkey,
    unit: u64,
    checkpoint: &BookCheckpoint,
    class: u8,
    nonce: u64,
) -> (Hash32, Instruction) {
    let manifest = checkpoint.manifest_hash();
    let mut payload = Vec::with_capacity(2 + 8 + 8 + 32 + 8 + 32);
    payload.push(swarmgov_client::CLASS_SIGNAL);
    payload.push(SIGNAL_SWARMCLOCK);
    payload.extend_from_slice(&checkpoint.epoch.to_le_bytes());
    payload.extend_from_slice(&checkpoint.entries.to_le_bytes());
    payload.extend_from_slice(&checkpoint.root);
    payload.extend_from_slice(&checkpoint.poh_count.to_le_bytes());
    payload.extend_from_slice(&checkpoint.poh_hash);
    let payload_hash = crate::poh::sha256_bytes(&payload);
    let hash = swarmgov_client::proposal_hash(class, unit, &manifest, &payload_hash, nonce);
    let ix = swarmgov_client::propose_raw(proposer, hash, class, unit, manifest, &payload, &[unit]);
    (hash, ix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poh::sha256_bytes;
    use swarmgov_client::bls::BlsKeypair;
    use swarmgov_client::VOTE_PRO;

    #[test]
    fn aggregator_packs_15_signers_in_legacy_and_80_signers_in_one_v0_alt_tx() {
        let unit = 1;
        let crank = Pubkey::new_from_array([0xfe; 32]);
        let blockhash = [0xab; 32];
        let hash = sha256_bytes(b"society-vote");

        // 15 signers -> fits in ONE legacy tx (1 sig fee = 5,000 lamports)
        let mut agg15 = BlsVoteAggregator::new();
        for i in 1u8..=15 {
            let holder = Pubkey::new_from_array([i; 32]);
            let kp = BlsKeypair::from_seed(&[i.wrapping_add(30); 32]);
            let hp = bls::vote_point(&hash, unit, VOTE_PRO);
            agg15
                .add_share(&BlsVoteShare {
                    proposal_hash: hash,
                    unit,
                    choice: VOTE_PRO,
                    holder: holder.to_bytes(),
                    bls_pk: kp.pk_bytes().to_vec(),
                    bls_sig: bls::point_bytes(&kp.sign(&hp.point)).to_vec(),
                })
                .unwrap();
        }
        let side15 = agg15.finalize_side(hash, unit, VOTE_PRO).unwrap();
        let packed15 = pack_attest_bls_message(&side15, crank, blockhash, &[]).unwrap();
        assert!(matches!(packed15, PackedAttestMessage::Legacy { signers_count: 15, .. }));
        assert!(packed15.estimated_tx_bytes() <= SOLANA_PACKET_BYTES);

        // 80 signers -> exceeds legacy MTU, compiles into ONE v0 + ALT tx <= 1,232 bytes!
        let mut agg80 = BlsVoteAggregator::new();
        let mut holders80 = Vec::with_capacity(80);
        for i in 1u8..=80 {
            let mut h_bytes = [0u8; 32];
            h_bytes[0] = i;
            h_bytes[31] = 0x99;
            let holder = Pubkey::new_from_array(h_bytes);
            holders80.push(holder);
            let mut seed = [0u8; 32];
            seed[0] = i;
            seed[1] = 0x77;
            let kp = BlsKeypair::from_seed(&seed);
            let hp = bls::vote_point(&hash, unit, VOTE_PRO);
            agg80
                .add_share(&BlsVoteShare {
                    proposal_hash: hash,
                    unit,
                    choice: VOTE_PRO,
                    holder: holder.to_bytes(),
                    bls_pk: kp.pk_bytes().to_vec(),
                    bls_sig: bls::point_bytes(&kp.sign(&hp.point)).to_vec(),
                })
                .unwrap();
        }
        let side80 = agg80.finalize_side(hash, unit, VOTE_PRO).unwrap();
        // Without ALT -> refuses cleanly with TxTooLarge
        assert!(matches!(
            pack_attest_bls_message(&side80, crank, blockhash, &[]),
            Err(AggregatorError::TxTooLarge { .. })
        ));
        // With ALT -> packs all 80 voters into ONE 5,000-lamport v0 tx under 1,232 bytes!
        let alt = bls_alt_account(Pubkey::new_from_array([0xdd; 32]), unit, &holders80);
        let packed80 = pack_attest_bls_message(&side80, crank, blockhash, &[alt]).unwrap();
        match &packed80 {
            PackedAttestMessage::V0WithAlt { estimated_tx_bytes, signers_count, lookups, .. } => {
                assert_eq!(*signers_count, 80);
                assert!(*estimated_tx_bytes <= SOLANA_PACKET_BYTES);
                assert_eq!(lookups.len(), 1);
                assert_eq!(lookups[0].readonly_indexes.len(), 80);
            }
            other => panic!("expected V0WithAlt, got {other:?}"),
        }
    }
}
