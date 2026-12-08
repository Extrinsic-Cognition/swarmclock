//! On-chain Post-Quantum Goldilocks FRI-STARK Public-Signature Verifier (`#![no_std]`, zero heap).
//!
//! Verifies a succinct hash-based STARK proof (`"PQSTARK2"`) over the Goldilocks prime field
//! (`p = 2^64 - 2^32 + 1`) proving that `K` voters (`K = 2^log_k`, up to 8 voters per batch)
//! each produced an independent **public** post-quantum **Chained DM4-FORS** signature
//! (16 chained Merkle trees of height 7 = 112-bit message binding, ZERO shared private keys!)
//! over the 15-round 4-limb Davies-Meyer Goldilocks-Feistel7 one-way compression function
//! `DM4(a, b, c, d) = (F^15_a + a, F^15_b + b)`, bound to `(proposal_hash, unit, choice)` via
//! `sol_sha256` Fiat-Shamir, with exact weight sum `total_weight` and 2-round RAP commitment
//! `(committee_eval1, committee_eval2)`.
//!
//! Zero elliptic curves, zero pairings, zero trusted setup, zero shared private keys, zero heap.

use crate::error::SwarmGovError;
use pinocchio::error::ProgramError;

/// Goldilocks prime: `p = 2^64 - 2^32 + 1`.
pub const GOLDILOCKS_P: u64 = 0xFFFF_FFFF_0000_0001;
/// Coset shift `g = 7` (primitive generator of F_p*; guarantees `x^N != 1` everywhere on `g * H_lde`).
pub const COSET_G: u64 = 7;
/// Primitive `2^32`-th root of unity in Goldilocks: `7^((p-1)/2^32) mod p`.
pub const ROOT_2_32: u64 = 1_753_635_133_440_165_772;
/// Rows per Davies-Meyer `DM4` compression block (`r = 0..15`: 15 Feistel7 rounds + 1 output row).
pub const DM_BLOCK: usize = 16;
/// Number of chained FORS Merkle trees per voter (`16 * 7 = 112`-bit PQ message binding).
pub const FORS_TREES: usize = 16;
/// Height of each FORS Merkle tree (`2^7 = 128` leaves per tree; `1` leaf + `7` Merkle levels = `8` blocks).
pub const FORS_HEIGHT: usize = 7;
/// `DM4` blocks per FORS tree (`1` leaf + `FORS_HEIGHT` Merkle path steps = `8`).
pub const BLOCKS_PER_TREE: usize = 1 + FORS_HEIGHT;
/// `DM4` blocks per voter (`16 * 8 = 128`).
pub const BLOCKS_PER_VOTER: usize = FORS_TREES * BLOCKS_PER_TREE;
/// Trace rows per voter (`128 * 16 = 2048 = 2^11`).
pub const VOTER_ROWS: usize = BLOCKS_PER_VOTER * DM_BLOCK;
/// `log2(VOTER_ROWS) = 11`.
pub const LOG_VOTER_ROWS: usize = 11;
/// LDE blowup factor (`D = 8 * N`, FRI rate `rho = 1/2`, max constraint quotient degree `< 4N`).
pub const BLOWUP: usize = 8;
pub const LOG_BLOWUP: usize = 3;
/// Compact 128-bit Merkle node width (16 bytes of SHA-256, matching WOTS+-128 PQ security).
pub const NODE16: usize = 16;
/// Main trace columns: `(a, b, c, d, x0, x1, u0, v0, u1, v1, w, s_r, s_v)`.
pub const MAIN_COLS: usize = 13;
/// RAP auxiliary columns: `(acc_w, acc_pk1, acc_pk2, acc_msg)`.
pub const AUX_COLS: usize = 4;
/// Maximum `log_k` supported on-chain (`2^3 = 8` voters per STARK proof -> `N = 16384`, `D = 131072`, `log_d = 17`).
pub const MAX_LOG_K: u8 = 3;
/// Maximum LDE depth `log_d = MAX_LOG_K + 11 + 3 = 17`.
pub const MAX_LOG_D: usize = (MAX_LOG_K as usize) + LOG_VOTER_ROWS + LOG_BLOWUP;
/// Minimum Fiat-Shamir queries required on-chain (`>= 8` queries at rate `1/2`).
pub const MIN_QUERIES: usize = 8;
pub const MAX_QUERIES: usize = 16;
/// Magic header for serialized public-signature Davies-Meyer PQ-STARK proof bytes (`"PQSTARK2"`).
pub const PROOF_MAGIC: [u8; 8] = *b"PQSTARK2";

/// Canonical weight-0 padding voter's Chained DM4-FORS public key (derived from seed `[0u8; 32]`).
/// Verified by unit tests in `swarmclock::pq_stark`.
pub const PAD_PK0: u64 = 10_659_720_012_685_821_883;
pub const PAD_PK1: u64 = 17_654_182_020_634_905_334;

/// Goldilocks epsilon: `2^32 - 1` (`2^64 == EPSILON mod P`).
const EPSILON: u64 = 0xFFFF_FFFF;

#[inline(always)]
pub const fn g_add(a: u64, b: u64) -> u64 {
    let (mut s, carry) = a.overflowing_add(b);
    if carry {
        s = s.wrapping_add(EPSILON);
    }
    if s >= GOLDILOCKS_P { s - GOLDILOCKS_P } else { s }
}

#[inline(always)]
pub const fn g_sub(a: u64, b: u64) -> u64 {
    if a >= b { a - b } else { GOLDILOCKS_P - (b - a) }
}

/// Division-free Goldilocks modular multiplication (`p = 2^64 - 2^32 + 1`).
#[inline(always)]
pub const fn g_mul(a: u64, b: u64) -> u64 {
    let x = (a as u128) * (b as u128);
    let x_lo = x as u64;
    let x_hi = (x >> 64) as u64;
    let x_hi_hi = x_hi >> 32;
    let x_hi_lo = x_hi & EPSILON;
    let (mut t0, borrow) = x_lo.overflowing_sub(x_hi_hi);
    if borrow {
        t0 = t0.wrapping_sub(EPSILON);
    }
    let t1 = x_hi_lo * EPSILON;
    let (mut res, carry) = t0.overflowing_add(t1);
    if carry {
        res = res.wrapping_add(EPSILON);
    }
    if res >= GOLDILOCKS_P { res - GOLDILOCKS_P } else { res }
}

pub const fn g_pow(mut base: u64, mut exp: u64) -> u64 {
    let mut acc = 1u64;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = g_mul(acc, base);
        }
        base = g_mul(base, base);
        exp >>= 1;
    }
    acc
}

#[inline(always)]
pub const fn g_inv(a: u64) -> u64 {
    g_pow(a, GOLDILOCKS_P - 2)
}

#[inline(always)]
pub const fn root_of_unity(log_n: u32) -> u64 {
    g_pow(ROOT_2_32, 1u64 << (32 - log_n))
}

/// Deterministic transparent round constants for S-box 0 (`a` branch) in 15-round 4-limb Feistel7.
pub const RC0_VALUES: [u64; DM_BLOCK] = [
    0x9E37_79B9_7F4A_7C15 % GOLDILOCKS_P,
    0x3C6E_F372_FE94_F82A % GOLDILOCKS_P,
    0xDAA6_6D2C_7DDF_743F % GOLDILOCKS_P,
    0x78DD_E6E5_FD29_F054 % GOLDILOCKS_P,
    0x1715_609F_7C74_6C69 % GOLDILOCKS_P,
    0xB54C_DA58_FBBE_E87E % GOLDILOCKS_P,
    0x5384_5412_7B09_6493 % GOLDILOCKS_P,
    0xF1BB_CDCB_FA53_E0A8 % GOLDILOCKS_P,
    0x8FF3_4785_799E_5CBD % GOLDILOCKS_P,
    0x2E2A_C13E_F8E8_D8D2 % GOLDILOCKS_P,
    0xCC62_3AF8_7833_54E7 % GOLDILOCKS_P,
    0x6A99_B4B1_F77D_D0FC % GOLDILOCKS_P,
    0x08D1_2E6B_76C8_4D11 % GOLDILOCKS_P,
    0xA708_A824_F612_C926 % GOLDILOCKS_P,
    0x4540_21DE_755D_453B % GOLDILOCKS_P,
    0,
];

/// Deterministic transparent round constants for S-box 1 (`c` branch) in 15-round 4-limb Feistel7.
pub const RC1_VALUES: [u64; DM_BLOCK] = [
    0xBF58_476D_1CE4_E5B9 % GOLDILOCKS_P,
    0x94D0_49BB_1331_11EB % GOLDILOCKS_P,
    0x517C_C1B7_2722_0A95 % GOLDILOCKS_P,
    0xC4CE_B9FE_1A85_EC53 % GOLDILOCKS_P,
    0xFF51_AFD7_ED55_8CCD % GOLDILOCKS_P,
    0x2545_F491_4F6C_DD1D % GOLDILOCKS_P,
    0xD1B5_4A32_D192_ED03 % GOLDILOCKS_P,
    0x9FB2_1C65_1E98_DF25 % GOLDILOCKS_P,
    0xE703_7ED1_A0B4_28DB % GOLDILOCKS_P,
    0x8EBC_6AF0_9C88_C6E3 % GOLDILOCKS_P,
    0x5899_65CC_7537_4CC3 % GOLDILOCKS_P,
    0x3243_F6A8_885A_308D % GOLDILOCKS_P,
    0xB7E1_5162_8AED_2A6B % GOLDILOCKS_P,
    0x6A09_E667_F3BC_C908 % GOLDILOCKS_P,
    0xBB67_AE85_84CA_A73B % GOLDILOCKS_P,
    0,
];

/// Cryptographically one-way 4-to-2 Goldilocks Davies-Meyer compression function (`DM4`):
/// Runs 15 rounds of 4-limb Type-2 Generalized Feistel (`x -> x^7`) and adds Davies-Meyer
/// feed-forward `+(a0, b0)` so the compression is irreversible in both directions.
pub const fn dm4_hash(a0: u64, b0: u64, c0: u64, d0: u64) -> (u64, u64) {
    let x0 = a0 % GOLDILOCKS_P;
    let x1 = b0 % GOLDILOCKS_P;
    let mut a = x0;
    let mut b = x1;
    let mut c = c0 % GOLDILOCKS_P;
    let mut d = d0 % GOLDILOCKS_P;
    let mut r = 0usize;
    while r < DM_BLOCK - 1 {
        let s0 = g_add(a, RC0_VALUES[r]);
        let u0 = g_mul(s0, s0);
        let v0 = g_mul(u0, u0);
        let s0_7 = g_mul(g_mul(v0, u0), s0);

        let s1 = g_add(c, RC1_VALUES[r]);
        let u1 = g_mul(s1, s1);
        let v1 = g_mul(u1, u1);
        let s1_7 = g_mul(g_mul(v1, u1), s1);

        let next_a = g_add(b, s0_7);
        let next_b = c;
        let next_c = g_add(d, s1_7);
        let next_d = a;
        a = next_a;
        b = next_b;
        c = next_c;
        d = next_d;
        r += 1;
    }
    (g_add(a, x0), g_add(b, x1))
}

const fn compute_periodic_coeffs(vals: &[u64; DM_BLOCK]) -> [u64; DM_BLOCK] {
    let w16 = root_of_unity(4);
    let inv_w16 = g_inv(w16);
    let inv16 = g_inv(16);
    let mut coeffs = [0u64; DM_BLOCK];
    let mut j = 0usize;
    while j < DM_BLOCK {
        let step = g_pow(inv_w16, j as u64);
        let mut cur = 1u64;
        let mut acc = 0u64;
        let mut r = 0usize;
        while r < DM_BLOCK {
            acc = g_add(acc, g_mul(vals[r], cur));
            cur = g_mul(cur, step);
            r += 1;
        }
        coeffs[j] = g_mul(acc, inv16);
        j += 1;
    }
    coeffs
}

pub const RC0_COEFFS: [u64; DM_BLOCK] = compute_periodic_coeffs(&RC0_VALUES);
pub const RC1_COEFFS: [u64; DM_BLOCK] = compute_periodic_coeffs(&RC1_VALUES);

#[inline(always)]
pub fn eval_horner_16(coeffs: &[u64; DM_BLOCK], y: u64) -> u64 {
    let mut acc = coeffs[DM_BLOCK - 1];
    let mut j = DM_BLOCK - 1;
    while j > 0 {
        j -= 1;
        acc = g_add(g_mul(acc, y), coeffs[j]);
    }
    acc
}

/// Evaluate `(sel_r0, sel_round, sel_r15)` over `H_16` given pre-inverted `(y - 1)^{-1}` and `(y - w15)^{-1}`.
#[inline(always)]
fn eval_block_selectors_with_inv(
    y: u64,
    w15: u64,
    inv16: u64,
    inv_ym1: u64,
    inv_ymw15: u64,
) -> (u64, u64, u64) {
    let y16_m1 = g_sub(g_pow(y, 16), 1);
    let sel_r0 = g_mul(inv16, g_mul(y16_m1, inv_ym1));
    let sel_r15 = g_mul(g_mul(w15, inv16), g_mul(y16_m1, inv_ymw15));
    (sel_r0, g_sub(1, sel_r15), sel_r15)
}

/// Standalone selector evaluation (used by host prover).
pub fn eval_block_selectors(y: u64) -> (u64, u64, u64) {
    let w15 = g_pow(root_of_unity(4), 15);
    let inv16 = g_inv(16);
    let y16_m1 = g_sub(g_pow(y, 16), 1);
    let sel_r0 = if y == 1 { 1 } else { g_mul(inv16, g_mul(y16_m1, g_inv(g_sub(y, 1)))) };
    let sel_r15 = if y == w15 { 1 } else { g_mul(g_mul(w15, inv16), g_mul(y16_m1, g_inv(g_sub(y, w15)))) };
    (sel_r0, g_sub(1, sel_r15), sel_r15)
}

/// Montgomery batch inversion of 6 nonzero Goldilocks elements using ONE single `g_inv`!
#[inline(always)]
fn batch_inv_6(a: [u64; 6]) -> [u64; 6] {
    let p0 = a[0];
    let p1 = g_mul(p0, a[1]);
    let p2 = g_mul(p1, a[2]);
    let p3 = g_mul(p2, a[3]);
    let p4 = g_mul(p3, a[4]);
    let p5 = g_mul(p4, a[5]);
    let mut inv = g_inv(p5);
    let r5 = g_mul(inv, p4);
    inv = g_mul(inv, a[5]);
    let r4 = g_mul(inv, p3);
    inv = g_mul(inv, a[4]);
    let r3 = g_mul(inv, p2);
    inv = g_mul(inv, a[3]);
    let r2 = g_mul(inv, p1);
    inv = g_mul(inv, a[2]);
    let r1 = g_mul(inv, p0);
    inv = g_mul(inv, a[1]);
    let r0 = inv;
    [r0, r1, r2, r3, r4, r5]
}

/// Exact byte length of one query opening block for domain depth `log_d`.
pub const fn query_block_len(log_d: usize) -> usize {
    let scalar_bytes = (MAIN_COLS * 2 + AUX_COLS * 2 + 1 + log_d) * 8;
    let fri_path_nodes = (log_d * (log_d - 1)) / 2;
    let merkle_bytes = (4 * log_d + fri_path_nodes) * NODE16;
    scalar_bytes + merkle_bytes
}

#[inline(always)]
fn rd_u64(b: &[u8], off: usize) -> Result<u64, ProgramError> {
    let s: [u8; 8] = b.get(off..off + 8).ok_or(SwarmGovError::BadPqSignature)?.try_into().unwrap();
    Ok(u64::from_le_bytes(s))
}

#[inline(always)]
fn rd_node16(b: &[u8], off: usize) -> Result<[u8; NODE16], ProgramError> {
    let s: [u8; NODE16] = b.get(off..off + NODE16).ok_or(SwarmGovError::BadPqSignature)?.try_into().unwrap();
    Ok(s)
}

#[inline(always)]
fn hash_node16<H: Fn(&[&[u8]]) -> [u8; 32]>(sha: &H, left: &[u8; NODE16], right: &[u8; NODE16]) -> [u8; NODE16] {
    let full = sha(&[b"pqstark2:node:v2", left, right]);
    let mut out = [0u8; NODE16];
    out.copy_from_slice(&full[..NODE16]);
    out
}

pub fn hash_vals_leaf<H: Fn(&[&[u8]]) -> [u8; 32]>(sha: &H, tag: &[u8], vals: &[u64]) -> [u8; NODE16] {
    let mut buf = [0u8; MAIN_COLS * 8];
    let n = vals.len();
    for i in 0..n {
        buf[i * 8..(i + 1) * 8].copy_from_slice(&vals[i].to_le_bytes());
    }
    let full = sha(&[tag, &buf[..n * 8]]);
    let mut out = [0u8; NODE16];
    out.copy_from_slice(&full[..NODE16]);
    out
}

fn verify_merkle_path<H: Fn(&[&[u8]]) -> [u8; 32]>(
    sha: &H,
    expected_root: &[u8; NODE16],
    leaf: [u8; NODE16],
    mut idx: usize,
    depth: usize,
    siblings: &[u8],
) -> Result<(), ProgramError> {
    if siblings.len() != depth * NODE16 {
        return Err(SwarmGovError::BadPqSignature.into());
    }
    let mut cur = leaf;
    for lvl in 0..depth {
        let sib = rd_node16(siblings, lvl * NODE16)?;
        cur = if idx & 1 == 0 {
            hash_node16(sha, &cur, &sib)
        } else {
            hash_node16(sha, &sib, &cur)
        };
        idx >>= 1;
    }
    if cur != *expected_root {
        return Err(SwarmGovError::BadPqSignature.into());
    }
    Ok(())
}

/// Public inputs bound into the PQ-STARK Fiat-Shamir transcript and checked against on-chain state.
#[derive(Clone, Copy, Debug)]
pub struct PqStarkPublic {
    pub proposal_hash: [u8; 32],
    pub unit_id: u64,
    pub choice: u8,
    pub log_k: u8,
    pub total_weight: u64,
    pub committee_eval1: u64,
    pub committee_eval2: u64,
}

/// Deterministically derive the 16 7-bit FORS leaf indices (`112` bits) for `(proposal_hash, unit_id, choice)`.
pub fn fors_message_indices<H: Fn(&[&[u8]]) -> [u8; 32]>(
    sha: &H,
    proposal_hash: &[u8; 32],
    unit_id: u64,
    choice: u8,
) -> [u8; FORS_TREES] {
    let unit_le = unit_id.to_le_bytes();
    let h = sha(&[b"swarmgov:pqstark:fors:v2", proposal_hash, &unit_le, &[choice]]);
    let mut idx = [0u8; FORS_TREES];
    let mut i = 0usize;
    while i < FORS_TREES {
        idx[i] = h[i] & 0x7F;
        i += 1;
    }
    idx
}

/// Compute the expected RAP message-mode polynomial evaluation across all `128 * k` blocks.
pub fn expected_msg_eval(indices: &[u8; FORS_TREES], k: usize, alpha3: u64) -> u64 {
    let mut one = 0u64;
    let mut tree = 0usize;
    while tree < FORS_TREES {
        let idx = indices[tree];
        let mut lvl = 0usize;
        while lvl < FORS_HEIGHT {
            let mode = ((idx >> lvl) & 1) as u64;
            one = g_add(g_mul(one, alpha3), mode);
            lvl += 1;
        }
        let end_mode = if tree + 1 < FORS_TREES { 1u64 } else { 2u64 };
        one = g_add(g_mul(one, alpha3), end_mode);
        tree += 1;
    }
    let step = g_pow(alpha3, BLOCKS_PER_VOTER as u64);
    let mut total = 0u64;
    let mut slot = 0usize;
    while slot < k {
        total = g_add(g_mul(total, step), one);
        slot += 1;
    }
    total
}

/// Derive the 2-round RAP challenges `(alpha1, alpha2, alpha3)` from public statement + Round-1 `trace_root`.
pub fn derive_rap_challenges_v2<H: Fn(&[&[u8]]) -> [u8; 32]>(
    sha: &H,
    proposal_hash: &[u8; 32],
    unit_id: u64,
    choice: u8,
    log_k: u8,
    total_weight: u64,
    trace_root: &[u8; NODE16],
) -> (u64, u64, u64) {
    let unit_le = unit_id.to_le_bytes();
    let w_le = total_weight.to_le_bytes();
    let h = sha(&[
        b"swarmgov:pqstark:rap:v2",
        proposal_hash,
        &unit_le,
        &[choice, log_k],
        &w_le,
        trace_root,
    ]);
    let a1 = u64::from_le_bytes(h[0..8].try_into().unwrap()) % GOLDILOCKS_P;
    let a2 = u64::from_le_bytes(h[8..16].try_into().unwrap()) % GOLDILOCKS_P;
    let a3 = u64::from_le_bytes(h[16..24].try_into().unwrap()) % GOLDILOCKS_P;
    (
        if a1 == 0 { 1 } else { a1 },
        if a2 == 0 { 2 } else { a2 },
        if a3 == 0 { 3 } else { a3 },
    )
}

/// Compute `(committee_eval1, committee_eval2)` from the `K = 2^log_k` voters' PQ public keys
/// using the post-commitment challenges `(alpha1, alpha2)`.
pub fn committee_evals(pks: &[(u64, u64)], alpha1: u64, alpha2: u64) -> (u64, u64) {
    let mut e1 = 0u64;
    let mut e2 = 0u64;
    for &(pk0, pk1) in pks {
        e1 = g_add(g_mul(e1, alpha1), pk0 % GOLDILOCKS_P);
        e2 = g_add(g_mul(e2, alpha2), pk1 % GOLDILOCKS_P);
    }
    (e1, e2)
}

/// Verify all queries of a serialized `"PQSTARK2"` proof zero-copy from `proof: &[u8]`.
pub fn verify_pq_stark_with_hash<H: Fn(&[&[u8]]) -> [u8; 32]>(
    sha: &H,
    pub_in: &PqStarkPublic,
    proof: &[u8],
) -> Result<(u64, u64), ProgramError> {
    if proof.len() < 10 {
        return Err(SwarmGovError::BadPqSignature.into());
    }
    let num_queries = proof[9] as usize;
    verify_pq_stark_range_with_hash(sha, pub_in, proof, 0, num_queries)
}

/// Verify queries `start_q..end_q` of a serialized `"PQSTARK2"` Chained DM4-FORS FRI-STARK proof
/// zero-copy from `proof` using ONE batched `g_inv` per query.
pub fn verify_pq_stark_range_with_hash<H: Fn(&[&[u8]]) -> [u8; 32]>(
    sha: &H,
    pub_in: &PqStarkPublic,
    proof: &[u8],
    start_q: usize,
    end_q: usize,
) -> Result<(u64, u64), ProgramError> {
    if proof.len() < 58 || proof[0..8] != PROOF_MAGIC {
        return Err(SwarmGovError::BadPqSignature.into());
    }
    let log_k = proof[8];
    let num_queries = proof[9] as usize;
    if log_k != pub_in.log_k || log_k > MAX_LOG_K || num_queries < MIN_QUERIES || num_queries > MAX_QUERIES {
        return Err(SwarmGovError::BadPqSignature.into());
    }
    if start_q >= end_q || end_q > num_queries {
        return Err(SwarmGovError::BadPqSignature.into());
    }
    let log_n = (log_k as usize) + LOG_VOTER_ROWS;
    let log_d = log_n + LOG_BLOWUP;
    let k = 1usize << (log_k as usize);
    let num_blocks = k * BLOCKS_PER_VOTER;
    let n = 1usize << log_n;
    let d = 1usize << log_d;

    let trace_root = rd_node16(proof, 10)?;
    let aux_root = rd_node16(proof, 26)?;
    let quot_root = rd_node16(proof, 42)?;

    let fri_layers = log_d;
    let fri_roots_off = 58usize;
    let fri_roots_count = fri_layers - 1;
    let final_const_off = fri_roots_off + fri_roots_count * NODE16;
    let stride = query_block_len(log_d);
    if proof.len() != final_const_off + 8 + num_queries * stride {
        return Err(SwarmGovError::BadPqSignature.into());
    }
    let final_const = rd_u64(proof, final_const_off)?;
    if final_const >= GOLDILOCKS_P {
        return Err(SwarmGovError::BadPqSignature.into());
    }

    // 1. Recompute Fiat-Shamir transcript + public FORS message indices
    let indices = fors_message_indices(sha, &pub_in.proposal_hash, pub_in.unit_id, pub_in.choice);
    let (alpha1, alpha2, alpha3) = derive_rap_challenges_v2(
        sha,
        &pub_in.proposal_hash,
        pub_in.unit_id,
        pub_in.choice,
        log_k,
        pub_in.total_weight,
        &trace_root,
    );
    let msg_eval = expected_msg_eval(&indices, k, alpha3);

    let e1_le = pub_in.committee_eval1.to_le_bytes();
    let e2_le = pub_in.committee_eval2.to_le_bytes();
    let me_le = msg_eval.to_le_bytes();
    let gamma_hash = sha(&[
        b"swarmgov:pqstark:gamma:v2",
        &pub_in.proposal_hash,
        &trace_root,
        &aux_root,
        &e1_le,
        &e2_le,
        &me_le,
    ]);
    let gamma = {
        let g = u64::from_le_bytes(gamma_hash[0..8].try_into().unwrap()) % GOLDILOCKS_P;
        if g == 0 { 3 } else { g }
    };

    let mut betas = [0u64; MAX_LOG_D];
    let mut fri_state = sha(&[b"swarmgov:pqstark:fri0:v2", &gamma_hash, &quot_root]);
    for l in 0..fri_layers {
        let b = u64::from_le_bytes(fri_state[0..8].try_into().unwrap()) % GOLDILOCKS_P;
        betas[l] = if b == 0 { 5 } else { b };
        if l + 1 < fri_layers {
            let next_root = rd_node16(proof, fri_roots_off + l * NODE16)?;
            fri_state = sha(&[b"swarmgov:pqstark:frin:v2", &fri_state, &next_root]);
        }
    }
    let query_seed = sha(&[b"swarmgov:pqstark:q:v2", &fri_state, &final_const.to_le_bytes()]);

    let w_n = root_of_unity(log_n as u32);
    let w_last = g_pow(w_n, (n - 1) as u64);
    let w_d = root_of_unity(log_d as u32);
    let w15 = g_pow(root_of_unity(4), 15);
    let inv2 = g_inv(2);
    let inv16 = g_inv(16);

    // 2. Verify Fiat-Shamir queries `start_q..end_q` zero-copy with 1 batched `g_inv` per query
    let mut off = final_const_off + 8 + start_q * stride;
    for q in start_q..end_q {
        let qh = sha(&[b"swarmgov:pqstark:qi:v2", &query_seed, &(q as u32).to_le_bytes()]);
        let idx = (u64::from_le_bytes(qh[0..8].try_into().unwrap()) as usize) & (d - 1);
        let nxt_idx = (idx + BLOWUP) & (d - 1);

        let mut mc = [0u64; MAIN_COLS];
        for i in 0..MAIN_COLS {
            mc[i] = rd_u64(proof, off)?;
            if mc[i] >= GOLDILOCKS_P { return Err(SwarmGovError::BadPqSignature.into()); }
            off += 8;
        }
        let mc_path = proof.get(off..off + log_d * NODE16).ok_or(SwarmGovError::BadPqSignature)?;
        off += log_d * NODE16;
        verify_merkle_path(sha, &trace_root, hash_vals_leaf(sha, b"pqstark2:m:v2", &mc), idx, log_d, mc_path)?;

        let mut mn = [0u64; MAIN_COLS];
        for i in 0..MAIN_COLS {
            mn[i] = rd_u64(proof, off)?;
            if mn[i] >= GOLDILOCKS_P { return Err(SwarmGovError::BadPqSignature.into()); }
            off += 8;
        }
        let mn_path = proof.get(off..off + log_d * NODE16).ok_or(SwarmGovError::BadPqSignature)?;
        off += log_d * NODE16;
        verify_merkle_path(sha, &trace_root, hash_vals_leaf(sha, b"pqstark2:m:v2", &mn), nxt_idx, log_d, mn_path)?;

        let mut ac = [0u64; AUX_COLS];
        for i in 0..AUX_COLS {
            ac[i] = rd_u64(proof, off)?;
            if ac[i] >= GOLDILOCKS_P { return Err(SwarmGovError::BadPqSignature.into()); }
            off += 8;
        }
        let ac_path = proof.get(off..off + log_d * NODE16).ok_or(SwarmGovError::BadPqSignature)?;
        off += log_d * NODE16;
        verify_merkle_path(sha, &aux_root, hash_vals_leaf(sha, b"pqstark2:a:v2", &ac), idx, log_d, ac_path)?;

        let mut an = [0u64; AUX_COLS];
        for i in 0..AUX_COLS {
            an[i] = rd_u64(proof, off)?;
            if an[i] >= GOLDILOCKS_P { return Err(SwarmGovError::BadPqSignature.into()); }
            off += 8;
        }
        let an_path = proof.get(off..off + log_d * NODE16).ok_or(SwarmGovError::BadPqSignature)?;
        off += log_d * NODE16;
        verify_merkle_path(sha, &aux_root, hash_vals_leaf(sha, b"pqstark2:a:v2", &an), nxt_idx, log_d, an_path)?;

        let q_val = rd_u64(proof, off)?;
        if q_val >= GOLDILOCKS_P { return Err(SwarmGovError::BadPqSignature.into()); }
        off += 8;

        // 3. Check EXACT Chained DM4-FORS AIR composition identity at x = COSET_G * w_d^idx
        let x = g_mul(COSET_G, g_pow(w_d, idx as u64));
        let y = g_pow(x, num_blocks as u64);
        let z_h = g_sub(g_pow(x, n as u64), 1);
        let x_m1 = g_sub(x, 1);
        let x_mlast = g_sub(x, w_last);
        let y_m1 = g_sub(y, 1);
        let y_mw15 = g_sub(y, w15);
        let [inv_zh, inv_xm1, inv_xmlast, inv_x, inv_ym1, inv_ymw15] =
            batch_inv_6([z_h, x_m1, x_mlast, x, y_m1, y_mw15]);
        let (sel_r0, sel_round, sel_r15) =
            eval_block_selectors_with_inv(y, w15, inv16, inv_ym1, inv_ymw15);
        let rc0 = eval_horner_16(&RC0_COEFFS, y);
        let rc1 = eval_horner_16(&RC1_COEFFS, y);

        let (a, b, c, d_col, x0, x1, u0, v0, u1, v1, w, sr, sv) = (
            mc[0], mc[1], mc[2], mc[3], mc[4], mc[5], mc[6], mc[7], mc[8], mc[9], mc[10], mc[11], mc[12],
        );
        let s0 = g_add(a, rc0);
        let s1 = g_add(c, rc1);
        let s0_7 = g_mul(g_mul(v0, u0), s0);
        let s1_7 = g_mul(g_mul(v1, u1), s1);
        let out0 = g_add(a, x0);
        let out1 = g_add(b, x1);
        let s_left = g_sub(g_sub(1, sr), sv);
        let mode_val = g_add(sr, g_add(sv, sv));
        let sel_vbound = g_mul(sel_r15, sv);
        let sel_not_vbound = g_sub(1, sel_vbound);

        // S-box & Feistel7 round constraints
        let c0 = g_sub(u0, g_mul(s0, s0));
        let c1 = g_sub(v0, g_mul(u0, u0));
        let c2 = g_sub(u1, g_mul(s1, s1));
        let c3 = g_sub(v1, g_mul(u1, u1));
        let c4 = g_mul(sel_round, g_sub(mn[0], g_add(b, s0_7)));
        let c5 = g_mul(sel_round, g_sub(mn[1], c));
        let c6 = g_mul(sel_round, g_sub(mn[2], g_add(d_col, s1_7)));
        let c7 = g_mul(sel_round, g_sub(mn[3], a));
        // Davies-Meyer feed-forward capture & constancy across rounds
        let c8 = g_mul(sel_r0, g_sub(x0, a));
        let c9 = g_mul(sel_r0, g_sub(x1, b));
        let c10 = g_mul(sel_round, g_sub(mn[4], x0));
        let c11 = g_mul(sel_round, g_sub(mn[5], x1));
        // Mode flag booleanity & mutual exclusion (`(sr, sv) in {(0,0),(1,0),(0,1)}`)
        let c12 = g_mul(sr, g_sub(sr, 1));
        let c13 = g_mul(sv, g_sub(sv, 1));
        let c14 = g_mul(sr, sv);
        // Merkle-path & tree-to-tree & voter-reset chaining at `r == 15`
        let c15 = g_mul(g_mul(sel_r15, s_left), g_sub(mn[0], out0));
        let c16 = g_mul(g_mul(sel_r15, s_left), g_sub(mn[1], out1));
        let c17 = g_mul(g_mul(sel_r15, sr), g_sub(mn[2], out0));
        let c18 = g_mul(g_mul(sel_r15, sr), g_sub(mn[3], out1));
        let c19 = g_mul(g_mul(sel_vbound, x_mlast), mn[2]);
        let c20 = g_mul(g_mul(sel_vbound, x_mlast), mn[3]);
        // Voter weight constancy across voter's 2048 rows
        let c21 = g_mul(sel_not_vbound, g_sub(mn[10], w));
        // RAP accumulator transitions
        let c22 = g_mul(g_mul(sel_not_vbound, x_mlast), g_sub(an[0], ac[0]));
        let c23 = g_mul(g_mul(sel_not_vbound, x_mlast), g_sub(an[1], ac[1]));
        let c24 = g_mul(g_mul(sel_not_vbound, x_mlast), g_sub(an[2], ac[2]));
        let c25 = g_mul(g_mul(sel_vbound, x_mlast), g_sub(an[0], g_add(ac[0], w)));
        let c26 = g_mul(g_mul(sel_vbound, x_mlast), g_sub(an[1], g_add(g_mul(ac[1], alpha1), out0)));
        let c27 = g_mul(g_mul(sel_vbound, x_mlast), g_sub(an[2], g_add(g_mul(ac[2], alpha2), out1)));
        let c28 = g_mul(g_mul(sel_round, x_mlast), g_sub(an[3], ac[3]));
        let c29 = g_mul(g_mul(sel_r15, x_mlast), g_sub(an[3], g_add(g_mul(ac[3], alpha3), mode_val)));

        // Boundary at `x == 1` (row 0): initial `prev_root = (0, 0)` and RAP accumulators = 0
        let b0 = c;
        let b1 = d_col;
        let b2 = ac[0];
        let b3 = ac[1];
        let b4 = ac[2];
        let b5 = ac[3];
        // Final boundary at `x == w_last` (row N-1)
        let f0 = g_sub(g_add(ac[0], w), pub_in.total_weight % GOLDILOCKS_P);
        let f1 = g_sub(g_add(g_mul(ac[1], alpha1), out0), pub_in.committee_eval1 % GOLDILOCKS_P);
        let f2 = g_sub(g_add(g_mul(ac[2], alpha2), out1), pub_in.committee_eval2 % GOLDILOCKS_P);
        let f3 = g_sub(g_add(g_mul(ac[3], alpha3), mode_val), msg_eval);

        let trans = [
            c0, c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13, c14,
            c15, c16, c17, c18, c19, c20, c21, c22, c23, c24, c25, c26, c27, c28, c29,
        ];
        let mut gp = 1u64;
        let mut num_zh = 0u64;
        for &ct in &trans {
            num_zh = g_add(num_zh, g_mul(gp, ct));
            gp = g_mul(gp, gamma);
        }
        let mut num_b = 0u64;
        for &cb in &[b0, b1, b2, b3, b4, b5] {
            num_b = g_add(num_b, g_mul(gp, cb));
            gp = g_mul(gp, gamma);
        }
        let mut num_f = 0u64;
        for &cf in &[f0, f1, f2, f3] {
            num_f = g_add(num_f, g_mul(gp, cf));
            gp = g_mul(gp, gamma);
        }

        let expected_q = g_add(
            g_add(g_mul(num_zh, inv_zh), g_mul(num_b, inv_xm1)),
            g_mul(num_f, inv_xmlast),
        );
        if q_val != expected_q {
            return Err(SwarmGovError::BadPqSignature.into());
        }

        // 4. Verify FRI folding chain down to degree-0 `final_const`
        let mut cur_val = q_val;
        let mut cur_idx = idx;
        let mut cur_inv_x = inv_x;
        let mut cur_d = d;
        for l in 0..fri_layers {
            let half = cur_d >> 1;
            let pair_idx = cur_idx & (half - 1);
            let pair_depth = log_d - l - 1;
            let sib_val = rd_u64(proof, off)?;
            if sib_val >= GOLDILOCKS_P { return Err(SwarmGovError::BadPqSignature.into()); }
            off += 8;
            let pair_path = proof.get(off..off + pair_depth * NODE16).ok_or(SwarmGovError::BadPqSignature)?;
            off += pair_depth * NODE16;

            let (f_pos, f_neg, inv_x_pos) = if cur_idx < half {
                (cur_val, sib_val, cur_inv_x)
            } else {
                (sib_val, cur_val, g_sub(0, cur_inv_x))
            };
            let layer_root = if l == 0 {
                quot_root
            } else {
                rd_node16(proof, fri_roots_off + (l - 1) * NODE16)?
            };
            verify_merkle_path(
                sha,
                &layer_root,
                hash_vals_leaf(sha, b"pqstark2:p:v2", &[f_pos, f_neg]),
                pair_idx,
                pair_depth,
                pair_path,
            )?;

            let even = g_mul(g_add(f_pos, f_neg), inv2);
            let odd = g_mul(g_mul(g_sub(f_pos, f_neg), inv2), inv_x_pos);
            cur_val = g_add(even, g_mul(betas[l], odd));
            cur_idx = pair_idx;
            cur_inv_x = g_mul(inv_x_pos, inv_x_pos);
            cur_d = half;
        }
        if cur_val != final_const {
            return Err(SwarmGovError::BadPqSignature.into());
        }
    }

    Ok((alpha1, alpha2))
}

/// On-chain Solana entrypoint using native `sol_sha256` syscall (verifies `start_q..end_q`).
pub fn verify_pq_stark_range_onchain(
    pub_in: &PqStarkPublic,
    proof: &[u8],
    start_q: usize,
    end_q: usize,
) -> Result<(u64, u64), ProgramError> {
    verify_pq_stark_range_with_hash(&crate::util::sha256v, pub_in, proof, start_q, end_q)
}

/// On-chain Solana entrypoint verifying all queries in one transaction.
pub fn verify_pq_stark_onchain(
    pub_in: &PqStarkPublic,
    proof: &[u8],
) -> Result<(u64, u64), ProgramError> {
    verify_pq_stark_with_hash(&crate::util::sha256v, pub_in, proof)
}
