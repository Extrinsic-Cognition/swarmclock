//! Winternitz One-Time Post-Quantum Signatures (WOTS+ over SHA-256) and
//! XMSS-style Merkle multi-use trees (`WinternitzTree`).
//!
//! Why Winternitz SHA-256 alongside ML-DSA-87 and Solana BLS?
//!   - Off-chain: the house signs with **ML-DSA-87** (`swarmclock-sign`, NIST FIPS 204).
//!   - On Solana today: Falcon-512 SIMD-0461 was closed unmerged (Jun 17 2026) and pure-BPF
//!     Falcon takes ~184k CU/sig. SHA-256 (`sol_sha256`) is a native Solana syscall (~85 CU/call),
//!     so hash-based Winternitz signatures verify **post-quantum natively on Solana today**
//!     with zero elliptic curves and zero new precompiles.
//!   - Parameters: Winternitz `w = 16` (4-bit nibbles):
//!     - `LEN1 = 64` message chains (256-bit SHA-256 digest -> 64 nibbles of 0..=15)
//!     - `LEN2 = 3` checksum chains (max checksum = 64 * 15 = 960 < 16^3 = 4096)
//!     - `TOTAL_CHAINS = 67`, signature = `67 * 32 = 2,144` bytes, public key = `32` bytes
//!     - Worst-case verify hashes: `67 * 15 + 1 = 1,006` SHA-256 calls.
//!   - `WinternitzTree` commits `2^height` one-time keys under ONE 32-byte Merkle root so a
//!     holder can cast multiple post-quantum Solana votes without ever reusing a one-time key.

use crate::poh::{sha256_bytes, sha256_parts, Hash32};
use serde::{Deserialize, Serialize};

pub const WOTS_DOMAIN: &[u8] = b"swarmclock:wots:v1";
pub const WOTS_W: usize = 16;
pub const WOTS_MAX_STEP: u8 = 15;
pub const WOTS_LEN1: usize = 64;
pub const WOTS_LEN2: usize = 3;
pub const WOTS_CHAINS: usize = WOTS_LEN1 + WOTS_LEN2;
pub const WOTS_SIG_BYTES: usize = WOTS_CHAINS * 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WinternitzError {
    BadHeight(u8),
    AlreadyUsed,
    TreeExhausted,
    BadSignatureLen(usize),
    InvalidSignature,
    InvalidAuthPath,
}

impl std::fmt::Display for WinternitzError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for WinternitzError {}

/// Domain-separated SHA-256 chain step: `H(WOTS_DOMAIN || key_id || chain_idx || step_idx || prev)`.
#[inline]
fn chain_step(key_id: &Hash32, chain_idx: u8, step_idx: u8, prev: &Hash32) -> Hash32 {
    sha256_parts(&[WOTS_DOMAIN, key_id, &[chain_idx, step_idx], prev])
}

/// Apply `steps` consecutive chain hashes starting at `start_step`.
fn chain_advance(key_id: &Hash32, chain_idx: u8, start_step: u8, steps: u8, mut cur: Hash32) -> Hash32 {
    for offset in 0..steps {
        cur = chain_step(key_id, chain_idx, start_step + offset, &cur);
    }
    cur
}

/// Split a 32-byte message digest into 64 message nibbles + 3 big-endian checksum nibbles.
pub fn digest_to_nibbles(msg_hash: &Hash32) -> [u8; WOTS_CHAINS] {
    let mut out = [0u8; WOTS_CHAINS];
    let mut checksum: u16 = 0;
    for i in 0..32 {
        let hi = (msg_hash[i] >> 4) & 0x0f;
        let lo = msg_hash[i] & 0x0f;
        out[2 * i] = hi;
        out[2 * i + 1] = lo;
        checksum += (WOTS_MAX_STEP - hi) as u16 + (WOTS_MAX_STEP - lo) as u16;
    }
    out[WOTS_LEN1] = ((checksum >> 8) & 0x0f) as u8;
    out[WOTS_LEN1 + 1] = ((checksum >> 4) & 0x0f) as u8;
    out[WOTS_LEN1 + 2] = (checksum & 0x0f) as u8;
    out
}

/// One-time Winternitz SHA-256 signature (`2,144` bytes + `key_id`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WotsSignature {
    pub key_id: Hash32,
    pub sig: Vec<u8>,
}

/// One-time Winternitz keypair. Signing consumes the key (`used = true`) to prevent reuse.
#[derive(Clone)]
pub struct WotsKeypair {
    key_id: Hash32,
    sk: [Hash32; WOTS_CHAINS],
    pk_root: Hash32,
    used: bool,
}

impl WotsKeypair {
    /// Deterministically derive a one-time Winternitz keypair from a 32-byte secret seed and `key_id`.
    pub fn from_seed(seed: &Hash32, key_id: Hash32) -> Self {
        let mut sk = [[0u8; 32]; WOTS_CHAINS];
        let mut pk_buf = Vec::with_capacity(WOTS_CHAINS * 32);
        for c in 0..WOTS_CHAINS {
            let secret_c = sha256_parts(&[b"swarmclock:wots:sk:v1", seed, &key_id, &[c as u8]]);
            sk[c] = secret_c;
            let top = chain_advance(&key_id, c as u8, 0, WOTS_MAX_STEP, secret_c);
            pk_buf.extend_from_slice(&top);
        }
        let pk_root = sha256_parts(&[b"swarmclock:wots:pk:v1", &key_id, &pk_buf]);
        Self { key_id, sk, pk_root, used: false }
    }

    pub fn key_id(&self) -> Hash32 {
        self.key_id
    }

    pub fn public_key(&self) -> Hash32 {
        self.pk_root
    }

    pub fn is_used(&self) -> bool {
        self.used
    }

    /// Sign a 32-byte message hash ONCE. Refuses a second call (`AlreadyUsed`).
    pub fn sign_once(&mut self, msg_hash: &Hash32) -> Result<WotsSignature, WinternitzError> {
        if self.used {
            return Err(WinternitzError::AlreadyUsed);
        }
        self.used = true;
        let nibbles = digest_to_nibbles(msg_hash);
        let mut sig = Vec::with_capacity(WOTS_SIG_BYTES);
        for (c, &nib) in nibbles.iter().enumerate() {
            let val = chain_advance(&self.key_id, c as u8, 0, nib, self.sk[c]);
            sig.extend_from_slice(&val);
        }
        Ok(WotsSignature { key_id: self.key_id, sig })
    }
}

/// Recover the 32-byte WOTS+ public key root from `(msg_hash, signature)` and report the exact
/// number of SHA-256 hashes executed (for Solana BPF CU budgeting).
pub fn recover_wots_pk(msg_hash: &Hash32, sig: &WotsSignature) -> Result<(Hash32, usize), WinternitzError> {
    if sig.sig.len() != WOTS_SIG_BYTES {
        return Err(WinternitzError::BadSignatureLen(sig.sig.len()));
    }
    let nibbles = digest_to_nibbles(msg_hash);
    let mut pk_buf = Vec::with_capacity(WOTS_SIG_BYTES);
    let mut hashes = 0usize;
    for (c, &nib) in nibbles.iter().enumerate() {
        let mut cur = [0u8; 32];
        cur.copy_from_slice(&sig.sig[c * 32..(c + 1) * 32]);
        let rem = WOTS_MAX_STEP - nib;
        cur = chain_advance(&sig.key_id, c as u8, nib, rem, cur);
        hashes += rem as usize;
        pk_buf.extend_from_slice(&cur);
    }
    let pk_root = sha256_parts(&[b"swarmclock:wots:pk:v1", &sig.key_id, &pk_buf]);
    hashes += 1;
    Ok((pk_root, hashes))
}

/// Verify a one-time Winternitz signature against an expected 32-byte public key root.
pub fn verify_wots(expected_pk: &Hash32, msg_hash: &Hash32, sig: &WotsSignature) -> Result<usize, WinternitzError> {
    let (got, hashes) = recover_wots_pk(msg_hash, sig)?;
    if got != *expected_pk {
        return Err(WinternitzError::InvalidSignature);
    }
    Ok(hashes)
}

#[inline]
fn merkle_parent(left: &Hash32, right: &Hash32) -> Hash32 {
    sha256_parts(&[b"swarmclock:xmss:node:v1", left, right])
}

/// Multi-use signature produced by a `WinternitzTree` (`leaf_index`, WOTS+ sig, Merkle auth path).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinternitzTreeSignature {
    pub leaf_index: u32,
    pub wots: WotsSignature,
    pub auth_path: Vec<Hash32>,
}

/// XMSS-style Merkle tree of `2^height` Winternitz one-time keys under ONE 32-byte public root.
/// Lets a Solana holder commit ONE 32-byte post-quantum root on-chain and cast `2^height`
/// distinct votes without ever reusing a one-time key.
pub struct WinternitzTree {
    height: u8,
    root: Hash32,
    leaves: Vec<WotsKeypair>,
    tree_levels: Vec<Vec<Hash32>>,
    next_index: usize,
}

impl WinternitzTree {
    /// Build a post-quantum Merkle tree of `2^height` one-time keys (`1 <= height <= 8`).
    pub fn from_seed(master_seed: &Hash32, height: u8) -> Result<Self, WinternitzError> {
        if !(1..=8).contains(&height) {
            return Err(WinternitzError::BadHeight(height));
        }
        let n = 1usize << height;
        let mut leaves = Vec::with_capacity(n);
        let mut level0 = Vec::with_capacity(n);
        for i in 0..n {
            let key_id = sha256_parts(&[b"swarmclock:xmss:leaf:v1", master_seed, &(i as u32).to_le_bytes()]);
            let leaf_seed = sha256_parts(&[b"swarmclock:xmss:seed:v1", master_seed, &(i as u32).to_le_bytes()]);
            let kp = WotsKeypair::from_seed(&leaf_seed, key_id);
            level0.push(kp.public_key());
            leaves.push(kp);
        }
        let mut levels = vec![level0];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.chunks_exact(2) {
                next.push(merkle_parent(&pair[0], &pair[1]));
            }
            levels.push(next);
        }
        let root = levels.last().unwrap()[0];
        Ok(Self { height, root, leaves, tree_levels: levels, next_index: 0 })
    }

    pub fn root(&self) -> Hash32 {
        self.root
    }

    pub fn height(&self) -> u8 {
        self.height
    }

    pub fn capacity(&self) -> usize {
        self.leaves.len()
    }

    pub fn remaining(&self) -> usize {
        self.leaves.len().saturating_sub(self.next_index)
    }

    /// Sign `msg_hash` using the next unused one-time leaf and return the full Merkle-proven signature.
    pub fn sign_next(&mut self, msg_hash: &Hash32) -> Result<WinternitzTreeSignature, WinternitzError> {
        if self.next_index >= self.leaves.len() {
            return Err(WinternitzError::TreeExhausted);
        }
        let idx = self.next_index;
        self.next_index += 1;
        let wots = self.leaves[idx].sign_once(msg_hash)?;
        let mut auth_path = Vec::with_capacity(self.height as usize);
        let mut pos = idx;
        for lvl in 0..self.height as usize {
            let sibling = pos ^ 1;
            auth_path.push(self.tree_levels[lvl][sibling]);
            pos >>= 1;
        }
        Ok(WinternitzTreeSignature {
            leaf_index: idx as u32,
            wots,
            auth_path,
        })
    }
}

/// Verify a `WinternitzTreeSignature` against a committed 32-byte Merkle root.
/// Returns the total SHA-256 hashes executed (WOTS recovery + Merkle path).
pub fn verify_tree_sig(
    expected_root: &Hash32,
    msg_hash: &Hash32,
    sig: &WinternitzTreeSignature,
) -> Result<usize, WinternitzError> {
    let (mut cur, mut hashes) = recover_wots_pk(msg_hash, &sig.wots)?;
    let mut pos = sig.leaf_index as usize;
    if pos >= (1usize << sig.auth_path.len()) {
        return Err(WinternitzError::InvalidAuthPath);
    }
    for sibling in &sig.auth_path {
        cur = if pos & 1 == 0 {
            merkle_parent(&cur, sibling)
        } else {
            merkle_parent(sibling, &cur)
        };
        hashes += 1;
        pos >>= 1;
    }
    if cur != *expected_root {
        return Err(WinternitzError::InvalidSignature);
    }
    Ok(hashes)
}

/// Sign arbitrary bytes by hashing with SHA-256 first.
pub fn hash_message(domain: &[u8], body: &[u8]) -> Hash32 {
    sha256_bytes(&[domain, b"|", body].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wots_one_time_sign_verify_tamper_and_reuse_guard() {
        let mut kp = WotsKeypair::from_seed(&[0x55; 32], sha256_bytes(b"leaf-0"));
        let msg = hash_message(b"swarmgov:vote:pq:v1", b"proposal-1|unit-1|PRO");
        let sig = kp.sign_once(&msg).unwrap();
        assert_eq!(sig.sig.len(), WOTS_SIG_BYTES);
        assert!(kp.is_used());
        // Reuse refused
        assert_eq!(kp.sign_once(&msg), Err(WinternitzError::AlreadyUsed));

        let hashes = verify_wots(&kp.public_key(), &msg, &sig).unwrap();
        assert!(hashes <= WOTS_CHAINS * (WOTS_MAX_STEP as usize) + 1);

        // Tamper 1 bit in message -> fails
        let mut bad_msg = msg;
        bad_msg[0] ^= 0x01;
        assert_eq!(verify_wots(&kp.public_key(), &bad_msg, &sig), Err(WinternitzError::InvalidSignature));

        // Tamper 1 bit in signature -> fails
        let mut bad_sig = sig.clone();
        bad_sig.sig[100] ^= 0x80;
        assert_eq!(verify_wots(&kp.public_key(), &msg, &bad_sig), Err(WinternitzError::InvalidSignature));
    }

    #[test]
    fn winternitz_merkle_tree_supports_16_pq_votes_under_one_32_byte_root() {
        let mut tree = WinternitzTree::from_seed(&[0xaa; 32], 4).unwrap();
        assert_eq!(tree.capacity(), 16);
        let root = tree.root();

        for i in 0..16u32 {
            let msg = hash_message(b"swarmclock:vote:pq", &i.to_le_bytes());
            let sig = tree.sign_next(&msg).unwrap();
            assert_eq!(sig.leaf_index, i);
            assert_eq!(sig.auth_path.len(), 4);
            let hashes = verify_tree_sig(&root, &msg, &sig).unwrap();
            assert!(hashes <= 1010);
        }
        assert_eq!(tree.remaining(), 0);
        assert_eq!(tree.sign_next(&[0u8; 32]), Err(WinternitzError::TreeExhausted));
    }
}
