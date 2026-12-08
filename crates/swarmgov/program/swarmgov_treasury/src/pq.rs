//! On-chain Post-Quantum Winternitz WOTS+-128 (`w = 64`, `n = 16`, 45 chains)
//! + XMSS-style Merkle authentication verifier over Solana's native `sol_sha256` syscall.
//!
//! Why WOTS+-128 (`w = 64`, `n = 16`) on Solana SBF?
//!   - **100% Post-Quantum (zero elliptic curves, zero lattices):** rests solely on SHA-256
//!     (`sol_sha256`, native Solana syscall, no unmerged SIMD precompile required).
//!   - **Fits ONE 1,232-byte Solana transaction:**
//!     43 × 6-bit message chunks (256-bit envelope SHA-256 digest) + 2 × 6-bit checksum chunks
//!     = 45 chains × 16 bytes = **720-byte signature** + `height * 16` B Merkle auth path
//!     (`96 B` at `height = 6` -> 64 one-time votes per rotatable 32-byte root; ~1,132 B total wire tx).
//!   - **Fits on SBF's 4 KB stack with zero heap allocations** and verifies within Solana's CU budget.
//!   - **Salted domain separation** (`unit || holder || leaf_idx || chain_idx || step_idx`) defeats
//!     multi-target Grover attacks (RFC 8391 / NIST SP 800-208 WOTS+ construction).

use crate::error::SwarmGovError;
use crate::util::sha256v;
use pinocchio::error::ProgramError;

pub const PQ_CHAIN_DOMAIN: &[u8] = b"swarmgov:wots64:chain:v1";
pub const PQ_PK_DOMAIN: &[u8] = b"swarmgov:wots64:pk:v1";
pub const PQ_NODE_DOMAIN: &[u8] = b"swarmgov:wots64:node:v1";
pub const PQ_ROOT_DOMAIN: &[u8] = b"swarmgov:wots64:root:v1";

pub const PQ_NODE_LEN: usize = 16;
pub const PQ_W: u8 = 64;
pub const PQ_MAX_STEP: u8 = 63;
pub const PQ_LEN1: usize = 43;
pub const PQ_LEN2: usize = 2;
pub const PQ_CHAINS: usize = PQ_LEN1 + PQ_LEN2;
pub const PQ_WOTS_SIG_LEN: usize = PQ_CHAINS * PQ_NODE_LEN; // 720 bytes
pub const PQ_MAX_HEIGHT: u8 = 6; // up to 2^6 = 64 one-time votes per rotatable root

/// Split a 32-byte SHA-256 digest into 43 × 6-bit digits (LSB-first across bytes) +
/// 2 × 6-bit big-endian checksum digits (`max checksum = 43 * 63 = 2709 < 64^2 = 4096`).
pub fn digest_to_digits(msg_hash: &[u8; 32]) -> [u8; PQ_CHAINS] {
    let mut out = [0u8; PQ_CHAINS];
    let mut checksum: u16 = 0;
    for i in 0..PQ_LEN1 {
        let bit_pos = i * 6;
        let byte_idx = bit_pos / 8;
        let bit_off = bit_pos % 8;
        let mut val = (msg_hash[byte_idx] >> bit_off) as u16;
        if bit_off > 2 && byte_idx + 1 < 32 {
            val |= (msg_hash[byte_idx + 1] as u16) << (8 - bit_off);
        }
        let d = (val & 0x3f) as u8;
        out[i] = d;
        checksum += (PQ_MAX_STEP - d) as u16;
    }
    out[PQ_LEN1] = ((checksum >> 6) & 0x3f) as u8;
    out[PQ_LEN1 + 1] = (checksum & 0x3f) as u8;
    out
}

#[inline(always)]
fn chain_step_16(
    unit_le: &[u8; 8],
    holder: &[u8; 32],
    leaf_le: &[u8; 2],
    chain_idx: u8,
    step_idx: u8,
    prev: &[u8; PQ_NODE_LEN],
) -> [u8; PQ_NODE_LEN] {
    let idx = [chain_idx, step_idx];
    let h = sha256v(&[PQ_CHAIN_DOMAIN, unit_le, holder, leaf_le, &idx, prev]);
    let mut out = [0u8; PQ_NODE_LEN];
    out.copy_from_slice(&h[..PQ_NODE_LEN]);
    out
}

#[inline(always)]
fn merkle_parent_16(left: &[u8; PQ_NODE_LEN], right: &[u8; PQ_NODE_LEN]) -> [u8; PQ_NODE_LEN] {
    let h = sha256v(&[PQ_NODE_DOMAIN, left, right]);
    let mut out = [0u8; PQ_NODE_LEN];
    out.copy_from_slice(&h[..PQ_NODE_LEN]);
    out
}

/// Verify a WOTS+-128 signature + Merkle authentication path against a registered 32-byte `root`.
/// Pure `#![no_std]`, zero heap allocations, uses `sol_sha256` directly on SBF.
pub fn verify_pq_vote(
    expected_root: &[u8; 32],
    height: u8,
    unit_id: u64,
    holder: &[u8; 32],
    leaf_idx: u16,
    msg_hash: &[u8; 32],
    wots_sig: &[u8],
    auth_path: &[u8],
) -> Result<(), ProgramError> {
    if height == 0 || height > PQ_MAX_HEIGHT {
        return Err(SwarmGovError::BadPqSignature.into());
    }
    if (leaf_idx as u32) >= (1u32 << height) {
        return Err(SwarmGovError::BadPqSignature.into());
    }
    if wots_sig.len() != PQ_WOTS_SIG_LEN || auth_path.len() != (height as usize) * PQ_NODE_LEN {
        return Err(SwarmGovError::BadPqSignature.into());
    }

    let unit_le = unit_id.to_le_bytes();
    let leaf_le = leaf_idx.to_le_bytes();
    let digits = digest_to_digits(msg_hash);

    // Recover all 45 chain endpoints on stack (720 bytes)
    let mut pk_buf = [0u8; PQ_WOTS_SIG_LEN];
    for c in 0..PQ_CHAINS {
        let mut cur = [0u8; PQ_NODE_LEN];
        cur.copy_from_slice(&wots_sig[c * PQ_NODE_LEN..(c + 1) * PQ_NODE_LEN]);
        let start = digits[c];
        let mut step = start;
        while step < PQ_MAX_STEP {
            cur = chain_step_16(&unit_le, holder, &leaf_le, c as u8, step, &cur);
            step += 1;
        }
        pk_buf[c * PQ_NODE_LEN..(c + 1) * PQ_NODE_LEN].copy_from_slice(&cur);
    }

    // Leaf public key digest (16 bytes)
    let leaf_full = sha256v(&[PQ_PK_DOMAIN, &unit_le, holder, &leaf_le, &pk_buf]);
    let mut node = [0u8; PQ_NODE_LEN];
    node.copy_from_slice(&leaf_full[..PQ_NODE_LEN]);

    // Walk Merkle authentication path (height steps)
    let mut pos = leaf_idx as usize;
    for lvl in 0..height as usize {
        let mut sibling = [0u8; PQ_NODE_LEN];
        sibling.copy_from_slice(&auth_path[lvl * PQ_NODE_LEN..(lvl + 1) * PQ_NODE_LEN]);
        node = if pos & 1 == 0 {
            merkle_parent_16(&node, &sibling)
        } else {
            merkle_parent_16(&sibling, &node)
        };
        pos >>= 1;
    }

    // Domain-bound 32-byte root commitment: H(PQ_ROOT_DOMAIN || unit || holder || height || top_node)
    let computed_root = sha256v(&[PQ_ROOT_DOMAIN, &unit_le, holder, &[height], &node]);
    if computed_root != *expected_root {
        return Err(SwarmGovError::BadPqSignature.into());
    }
    Ok(())
}
