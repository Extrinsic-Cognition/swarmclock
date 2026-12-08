//! Forward-secret rotating epoch encryption keys for private SwarmClock groups.
//!
//! Uses `aws-lc-rs` HKDF-SHA256 + AES-256-GCM (already locked in the house tree).
//! On every epoch transition (or membership change), the epoch secret ratchets
//! forward over `(previous_secret || ml_kem_entropy)` salted with `(poh_hash || roster_hash)`,
//! wiping the old epoch secret in memory.

use crate::poh::{sha256_parts, Hash32};
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use aws_lc_rs::hkdf::{Salt, HKDF_SHA256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EpochKeyError {
    BadEpoch { want: u64, got: u64 },
    Crypto,
    CiphertextTooShort,
}

impl std::fmt::Display for EpochKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for EpochKeyError {}

/// Forward-secret group epoch key state.
pub struct EpochKeyRatchet {
    epoch: u64,
    roster_hash: Hash32,
    secret: [u8; 32],
    nonce_counter: u64,
}

impl Drop for EpochKeyRatchet {
    fn drop(&mut self) {
        self.secret.fill(0);
    }
}

impl EpochKeyRatchet {
    /// Initialize epoch 0 from an initial shared secret (e.g. derived from ML-KEM-1024 session)
    /// and the canonical sorted roster hash.
    pub fn init(initial_entropy: &[u8; 32], poh_hash: &Hash32, roster_hash: Hash32) -> Result<Self, EpochKeyError> {
        let secret = derive_epoch_secret(0, &[0u8; 32], initial_entropy, poh_hash, &roster_hash)?;
        Ok(Self {
            epoch: 0,
            roster_hash,
            secret,
            nonce_counter: 0,
        })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn roster_hash(&self) -> Hash32 {
        self.roster_hash
    }

    /// Ratchet forward to `epoch + 1` with fresh entropy (e.g. new ML-KEM-1024 key exchange
    /// on peer join/eviction) and the current PoH hash. Old key bytes are zeroized immediately.
    pub fn ratchet(
        &mut self,
        fresh_entropy: &[u8; 32],
        poh_hash: &Hash32,
        new_roster_hash: Hash32,
    ) -> Result<u64, EpochKeyError> {
        let next_epoch = self.epoch + 1;
        let next_secret = derive_epoch_secret(next_epoch, &self.secret, fresh_entropy, poh_hash, &new_roster_hash)?;
        self.secret.fill(0);
        self.secret = next_secret;
        self.epoch = next_epoch;
        self.roster_hash = new_roster_hash;
        self.nonce_counter = 0;
        Ok(self.epoch)
    }

    /// Encrypt payload for the current epoch with deterministic counter nonce (prepended: `[12B nonce][ciphertext+tag]`).
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, EpochKeyError> {
        let counter = self.nonce_counter;
        self.nonce_counter = self.nonce_counter.checked_add(1).ok_or(EpochKeyError::Crypto)?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes[..4].copy_from_slice(&(self.epoch as u32).to_be_bytes());
        nonce_bytes[4..12].copy_from_slice(&counter.to_be_bytes());

        let unbound = UnboundKey::new(&AES_256_GCM, &self.secret).map_err(|_| EpochKeyError::Crypto)?;
        let key = LessSafeKey::new(unbound);
        let mut buf = plaintext.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| EpochKeyError::Crypto)?;

        let mut out = Vec::with_capacity(NONCE_LEN + buf.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&buf);
        Ok(out)
    }

    /// Decrypt payload for a claimed epoch (refuses epoch mismatch or modified AAD/ciphertext).
    pub fn open(&self, claimed_epoch: u64, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, EpochKeyError> {
        if claimed_epoch != self.epoch {
            return Err(EpochKeyError::BadEpoch { want: self.epoch, got: claimed_epoch });
        }
        if ciphertext.len() < NONCE_LEN + 16 {
            return Err(EpochKeyError::CiphertextTooShort);
        }
        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&ciphertext[..NONCE_LEN]);

        let unbound = UnboundKey::new(&AES_256_GCM, &self.secret).map_err(|_| EpochKeyError::Crypto)?;
        let key = LessSafeKey::new(unbound);
        let mut buf = ciphertext[NONCE_LEN..].to_vec();
        let plain = key
            .open_in_place(Nonce::assume_unique_for_key(nonce_bytes), Aad::from(aad), &mut buf)
            .map_err(|_| EpochKeyError::Crypto)?;
        Ok(plain.to_vec())
    }
}

fn derive_epoch_secret(
    epoch: u64,
    prev_secret: &[u8; 32],
    fresh_entropy: &[u8; 32],
    poh_hash: &Hash32,
    roster_hash: &Hash32,
) -> Result<[u8; 32], EpochKeyError> {
    let salt_bytes = sha256_parts(&[b"swarmclock/epoch-salt/v2", poh_hash, roster_hash]);
    let salt = Salt::new(HKDF_SHA256, &salt_bytes);
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(prev_secret);
    ikm[32..].copy_from_slice(fresh_entropy);
    let prk = salt.extract(&ikm);
    ikm.fill(0);

    let epoch_be = epoch.to_be_bytes();
    let info: [&[u8]; 2] = [b"swarmclock/epoch-key/v2", &epoch_be];
    let okm = prk.expand(&info, HKDF_SHA256).map_err(|_| EpochKeyError::Crypto)?;
    let mut out = [0u8; 32];
    okm.fill(&mut out).map_err(|_| EpochKeyError::Crypto)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poh::sha256_bytes;

    #[test]
    fn epoch_ratchet_enforces_forward_secrecy_and_aad_binding() {
        let init = [0xaa; 32];
        let poh0 = sha256_bytes(b"poh0");
        let roster0 = sha256_bytes(b"alice,bob,carol");
        let mut a = EpochKeyRatchet::init(&init, &poh0, roster0).unwrap();
        let b = EpochKeyRatchet::init(&init, &poh0, roster0).unwrap();

        let aad = b"epoch=0|poh=10";
        let ct0 = a.seal(aad, b"swarm secret 0").unwrap();
        assert_eq!(b.open(0, aad, &ct0).unwrap(), b"swarm secret 0");
        assert_eq!(b.open(0, b"wrong-aad", &ct0), Err(EpochKeyError::Crypto));

        // Ratchet to epoch 1 (e.g. carol evicted, fresh ML-KEM entropy)
        let poh1 = sha256_bytes(b"poh1");
        let roster1 = sha256_bytes(b"alice,bob");
        let fresh = [0xbb; 32];
        let mut b_mut = b;
        a.ratchet(&fresh, &poh1, roster1).unwrap();
        b_mut.ratchet(&fresh, &poh1, roster1).unwrap();
        assert_eq!(a.epoch(), 1);

        let ct1 = a.seal(b"epoch=1", b"swarm secret 1").unwrap();
        assert_eq!(b_mut.open(1, b"epoch=1", &ct1).unwrap(), b"swarm secret 1");

        // Old epoch ciphertext cannot be opened under new ratcheted state (forward secrecy)
        assert_eq!(
            b_mut.open(0, aad, &ct0),
            Err(EpochKeyError::BadEpoch { want: 1, got: 0 })
        );
        // Evicted peer still at epoch 0 cannot open epoch 1
        let evicted = EpochKeyRatchet::init(&init, &poh0, roster0).unwrap();
        assert_eq!(
            evicted.open(1, b"epoch=1", &ct1),
            Err(EpochKeyError::BadEpoch { want: 0, got: 1 })
        );
    }
}
