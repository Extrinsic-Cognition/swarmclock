//! SwarmClock v2 post-quantum envelopes (ML-DSA-87 only), identity credentials,
//! and c2c-v1 §4.2 wire framing (`[u32 N BE][N bytes]` + 1-byte admission).
//!
//! Every envelope carries:
//!   - C-4 PoH stamp (`poh_count`, `poh_tick`, `poh_hash`)
//!   - Signed Membrane security labels (`conf`, `integ`, `compartments`) inside the preimage
//!   - Post-quantum ML-DSA-87 signature via `swarmclock-sign` (zero classical curves)
//!
//! `MemberCredential` cryptographically binds a member's ML-DSA-87 house key to their
//! Solana holder address and BLS G2 voting key (with BLS proof of possession).

use crate::poh::{sha256_bytes, sha256_parts, Checkpoint, Hash32};
use swarmclock_membrane::lattice::{Compartments, Conf, Integ, Labels};
use swarmclock_sign::{key_name, verify as pq_verify, Signer, PUBLIC_KEY_LEN, SIGNATURE_LEN};
#[cfg(feature = "swarmgov-bridge")]
use swarmgov_client::bls::{self, BlsKeypair};
#[cfg(feature = "swarmgov-bridge")]
use swarmgov_treasury::bls::{G1_LEN, G2_LEN};
use serde::{Deserialize, Serialize};
#[cfg(feature = "swarmgov-bridge")]
use solana_pubkey::Pubkey;

pub const SWARMCLOCK_ENVELOPE_VERSION: u16 = 2;
pub const SWARMCLOCK_ENVELOPE_DOMAIN: &str = "swarmclock:envelope:v2";
pub const SWARMCLOCK_CREDENTIAL_DOMAIN: &str = "swarmclock:credential:v2";
pub const MAX_FRAME: usize = 16 << 20; // c2c-v1 §4.2: 16 MiB
pub const ADMITTED: u8 = 0x01;
pub const REFUSED: u8 = 0x00;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeKind {
    Cause,
    Proposal,
    Vote,
    Checkpoint,
    EpochRekey,
    MembraneReceipt,
}

impl EnvelopeKind {
    pub fn tag(self) -> &'static str {
        match self {
            EnvelopeKind::Cause => "cause",
            EnvelopeKind::Proposal => "proposal",
            EnvelopeKind::Vote => "vote",
            EnvelopeKind::Checkpoint => "checkpoint",
            EnvelopeKind::EpochRekey => "epoch_rekey",
            EnvelopeKind::MembraneReceipt => "membrane_receipt",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvelopeError {
    BadVersion(u16),
    BadPublicKeyLen(usize),
    BadSignatureLen(usize),
    SenderNameMismatch,
    SignatureInvalid,
    BlsProofInvalid,
    FrameTooLarge(usize),
    FrameTruncated,
    SignFailed(String),
    Codec(String),
}

impl std::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for EnvelopeError {}

/// Post-quantum SwarmClock v2 envelope carrying C-4 PoH time + Membrane labels.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub version: u16,
    pub kind: EnvelopeKind,
    pub epoch: u64,
    pub poh_count: u64,
    pub poh_tick: u64,
    pub poh_hash: Hash32,
    pub sender_name: Hash32,
    pub sender_pk: Vec<u8>,
    pub conf: String,
    pub integ: String,
    pub compartments: Vec<String>,
    pub encrypted: bool,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Envelope {
    /// Canonical deterministic bytes covered by the ML-DSA-87 signature.
    pub fn signing_preimage(&self) -> Vec<u8> {
        let mut sorted_comps = self.compartments.clone();
        sorted_comps.sort();
        sorted_comps.dedup();
        let mut out = Vec::with_capacity(128 + self.payload.len());
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(self.kind.tag().as_bytes());
        out.push(0);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.poh_count.to_be_bytes());
        out.extend_from_slice(&self.poh_tick.to_be_bytes());
        out.extend_from_slice(&self.poh_hash);
        out.extend_from_slice(&self.sender_name);
        out.extend_from_slice(self.conf.as_bytes());
        out.push(0);
        out.extend_from_slice(self.integ.as_bytes());
        out.push(0);
        out.extend_from_slice(&(sorted_comps.len() as u32).to_be_bytes());
        for c in &sorted_comps {
            out.extend_from_slice(&(c.len() as u32).to_be_bytes());
            out.extend_from_slice(c.as_bytes());
        }
        out.push(u8::from(self.encrypted));
        let payload_hash = sha256_bytes(&self.payload);
        out.extend_from_slice(&payload_hash);
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out
    }

    /// Hash of the complete signed envelope (used as a Merkle book leaf or PoH mixin).
    pub fn digest(&self) -> Hash32 {
        sha256_parts(&[&self.signing_preimage(), &self.signature])
    }

    /// Parse signed Membrane labels fail-closed (`Labels::CLOSED` if invalid).
    pub fn membrane_labels(&self) -> (Labels, Compartments) {
        let labels = Labels::new(Conf::of_datum(&self.conf), Integ::of_datum(&self.integ));
        let comps = Compartments::of(self.compartments.iter().cloned());
        (labels, comps)
    }

    /// Seal a new post-quantum SwarmClock v2 envelope.
    pub fn seal(
        signer: &Signer,
        kind: EnvelopeKind,
        epoch: u64,
        poh: Checkpoint,
        labels: Labels,
        compartments: &Compartments,
        encrypted: bool,
        payload: Vec<u8>,
    ) -> Result<Self, EnvelopeError> {
        let mut comps: Vec<String> = compartments.names().into_iter().map(str::to_string).collect();
        comps.sort();
        let mut env = Self {
            version: SWARMCLOCK_ENVELOPE_VERSION,
            kind,
            epoch,
            poh_count: poh.count,
            poh_tick: poh.tick,
            poh_hash: poh.hash,
            sender_name: signer.key_name(),
            sender_pk: signer.public_key().to_vec(),
            conf: labels.c.name().to_string(),
            integ: labels.t.name().to_string(),
            compartments: comps,
            encrypted,
            payload,
            signature: Vec::new(),
        };
        let preimage = env.signing_preimage();
        env.signature = signer
            .sign(SWARMCLOCK_ENVELOPE_DOMAIN, &preimage)
            .map_err(|e| EnvelopeError::SignFailed(e.to_string()))?;
        Ok(env)
    }

    /// Strictly verify envelope version, sender key name, and ML-DSA-87 signature.
    pub fn verify(&self) -> Result<(), EnvelopeError> {
        if self.version != SWARMCLOCK_ENVELOPE_VERSION {
            return Err(EnvelopeError::BadVersion(self.version));
        }
        if self.sender_pk.len() != PUBLIC_KEY_LEN {
            return Err(EnvelopeError::BadPublicKeyLen(self.sender_pk.len()));
        }
        if self.signature.len() != SIGNATURE_LEN {
            return Err(EnvelopeError::BadSignatureLen(self.signature.len()));
        }
        if key_name(&self.sender_pk) != self.sender_name {
            return Err(EnvelopeError::SenderNameMismatch);
        }
        let preimage = self.signing_preimage();
        if !pq_verify(&self.sender_pk, SWARMCLOCK_ENVELOPE_DOMAIN, &preimage, &self.signature) {
            return Err(EnvelopeError::SignatureInvalid);
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, EnvelopeError> {
        serde_json::to_vec(self).map_err(|e| EnvelopeError::Codec(e.to_string()))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        serde_json::from_slice(bytes).map_err(|e| EnvelopeError::Codec(e.to_string()))
    }
}

/// Cryptographic binding between a member's ML-DSA-87 house key, Solana holder address,
/// optional Winternitz SHA-256 post-quantum root (for curve-free on-chain Solana verification),
/// and optional BLS G2 key (for Swarmgov `register_bls_key` / `attest_bls` 1-sig settlement).
#[cfg(feature = "swarmgov-bridge")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberCredential {
    pub unit: u64,
    pub holder: [u8; 32],
    pub pq_name: Hash32,
    pub pq_pk: Vec<u8>,
    #[serde(default)]
    pub wots_root: Option<Hash32>,
    pub bls_pk: Vec<u8>,
    pub bls_pop_sig: Vec<u8>,
    pub pq_binding_sig: Vec<u8>,
}

#[cfg(feature = "swarmgov-bridge")]
impl MemberCredential {
    /// Issue a dual ML-DSA-87 + Solana BLS credential (for `SolanaBlsSettlement`).
    pub fn issue(
        unit: u64,
        holder: Pubkey,
        pq_signer: &Signer,
        bls_key: &BlsKeypair,
    ) -> Result<Self, EnvelopeError> {
        let bls_pk = bls_key.pk_bytes();
        let pop = bls::pop_point(unit, &holder, &bls_pk);
        let pop_sig = bls::point_bytes(&bls_key.sign(&pop.point));

        let preimage = Self::binding_preimage(unit, &holder.to_bytes(), &pq_signer.key_name(), None, &bls_pk);
        let pq_binding_sig = pq_signer
            .sign(SWARMCLOCK_CREDENTIAL_DOMAIN, &preimage)
            .map_err(|e| EnvelopeError::SignFailed(e.to_string()))?;

        Ok(Self {
            unit,
            holder: holder.to_bytes(),
            pq_name: pq_signer.key_name(),
            pq_pk: pq_signer.public_key().to_vec(),
            wots_root: None,
            bls_pk: bls_pk.to_vec(),
            bls_pop_sig: pop_sig.to_vec(),
            pq_binding_sig,
        })
    }

    /// Issue a pure Post-Quantum credential (ML-DSA-87 + optional Winternitz SHA-256 root,
    /// zero elliptic curves, for `SignatureMode::PostQuantumOnly`).
    pub fn issue_pq_only(
        unit: u64,
        holder: Pubkey,
        pq_signer: &Signer,
        wots_root: Option<Hash32>,
    ) -> Result<Self, EnvelopeError> {
        let preimage = Self::binding_preimage(unit, &holder.to_bytes(), &pq_signer.key_name(), wots_root.as_ref(), &[]);
        let pq_binding_sig = pq_signer
            .sign(SWARMCLOCK_CREDENTIAL_DOMAIN, &preimage)
            .map_err(|e| EnvelopeError::SignFailed(e.to_string()))?;

        Ok(Self {
            unit,
            holder: holder.to_bytes(),
            pq_name: pq_signer.key_name(),
            pq_pk: pq_signer.public_key().to_vec(),
            wots_root,
            bls_pk: Vec::new(),
            bls_pop_sig: Vec::new(),
            pq_binding_sig,
        })
    }

    pub fn has_bls(&self) -> bool {
        !self.bls_pk.is_empty()
    }

    fn binding_preimage(
        unit: u64,
        holder: &[u8; 32],
        pq_name: &Hash32,
        wots_root: Option<&Hash32>,
        bls_pk: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 32 + 32 + 32 + bls_pk.len());
        out.extend_from_slice(&unit.to_le_bytes());
        out.extend_from_slice(holder);
        out.extend_from_slice(pq_name);
        if let Some(wr) = wots_root {
            out.extend_from_slice(wr);
        }
        out.extend_from_slice(bls_pk);
        out
    }

    pub fn holder_pubkey(&self) -> Pubkey {
        Pubkey::new_from_array(self.holder)
    }

    /// Verify the ML-DSA-87 binding signature, plus the BLS proof of possession when BLS is attached.
    pub fn verify(&self) -> Result<(), EnvelopeError> {
        if self.pq_pk.len() != PUBLIC_KEY_LEN {
            return Err(EnvelopeError::BadPublicKeyLen(self.pq_pk.len()));
        }
        if self.pq_binding_sig.len() != SIGNATURE_LEN {
            return Err(EnvelopeError::BadSignatureLen(self.pq_binding_sig.len()));
        }
        if key_name(&self.pq_pk) != self.pq_name {
            return Err(EnvelopeError::SenderNameMismatch);
        }

        let preimage = Self::binding_preimage(
            self.unit,
            &self.holder,
            &self.pq_name,
            self.wots_root.as_ref(),
            &self.bls_pk,
        );
        if !pq_verify(&self.pq_pk, SWARMCLOCK_CREDENTIAL_DOMAIN, &preimage, &self.pq_binding_sig) {
            return Err(EnvelopeError::SignatureInvalid);
        }

        if self.bls_pk.is_empty() && self.bls_pop_sig.is_empty() {
            return Ok(());
        }
        let bls_pk_arr: [u8; G2_LEN] = self
            .bls_pk
            .as_slice()
            .try_into()
            .map_err(|_| EnvelopeError::BlsProofInvalid)?;
        let pop_sig_arr: [u8; G1_LEN] = self
            .bls_pop_sig
            .as_slice()
            .try_into()
            .map_err(|_| EnvelopeError::BlsProofInvalid)?;

        let pk = blstrs::G2Affine::from_uncompressed(&bls_pk_arr)
            .into_option()
            .ok_or(EnvelopeError::BlsProofInvalid)?;
        let sig = blstrs::G1Affine::from_uncompressed(&pop_sig_arr)
            .into_option()
            .ok_or(EnvelopeError::BlsProofInvalid)?;
        let pop = bls::pop_point(self.unit, &self.holder_pubkey(), &bls_pk_arr);
        if !bls::verify(&pop.point, &pk, &sig) {
            return Err(EnvelopeError::BlsProofInvalid);
        }
        Ok(())
    }
}

/// c2c-v1 §4.2 wire framing: `[u32 N BE][N bytes]` (capped at 16 MiB).
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
    if payload.len() > MAX_FRAME {
        return Err(EnvelopeError::FrameTooLarge(payload.len()));
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn decode_frame(bytes: &[u8]) -> Result<&[u8], EnvelopeError> {
    if bytes.len() < 4 {
        return Err(EnvelopeError::FrameTruncated);
    }
    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if len > MAX_FRAME {
        return Err(EnvelopeError::FrameTooLarge(len));
    }
    if bytes.len() < 4 + len {
        return Err(EnvelopeError::FrameTruncated);
    }
    Ok(&bytes[4..4 + len])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poh::PohClock;

    #[test]
    fn pq_envelope_and_member_credential_roundtrip_and_tamper_rejection() {
        let pq = Signer::from_seed(&[0x11; 32]).unwrap();
        #[cfg(feature = "swarmgov-bridge")]
        {
            let bls_kp = BlsKeypair::from_seed(&[0x22; 32]);
            let holder = Pubkey::new_from_array([0x33; 32]);

            let cred = MemberCredential::issue(1, holder, &pq, &bls_kp).unwrap();
            cred.verify().unwrap();

            let mut bad_cred = cred.clone();
            bad_cred.unit = 2;
            assert!(bad_cred.verify().is_err());
        }

        let mut clock = PohClock::from_genesis("env-test");
        clock.advance_steps(42);
        let env = Envelope::seal(
            &pq,
            EnvelopeKind::Cause,
            7,
            clock.head(),
            Labels::new(Conf::C1Hive, Integ::T2Verified),
            &Compartments::of(["swarm-alpha"]),
            false,
            b"hello swarmclock".to_vec(),
        )
        .unwrap();
        env.verify().unwrap();

        let framed = encode_frame(&env.to_bytes().unwrap()).unwrap();
        let decoded = Envelope::from_bytes(decode_frame(&framed).unwrap()).unwrap();
        decoded.verify().unwrap();
        assert_eq!(decoded.poh_count, 42);

        // Tampering with PoH count or compartment breaks ML-DSA-87 signature
        let mut tampered = decoded.clone();
        tampered.poh_count += 1;
        assert_eq!(tampered.verify(), Err(EnvelopeError::SignatureInvalid));

        let mut tampered_comp = decoded.clone();
        tampered_comp.compartments.clear();
        assert_eq!(tampered_comp.verify(), Err(EnvelopeError::SignatureInvalid));
    }
}
