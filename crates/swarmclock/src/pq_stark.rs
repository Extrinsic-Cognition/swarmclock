//! Post-Quantum Public-Signature Goldilocks FRI-STARK Multi-Voter Prover (`swarmclock::pq_stark`).
//!
//! Zero shared private keys:
//!   1. Each voter holds its own private **Chained DM4-FORS** keypair (`PqStarkKeypair`, 16 chained
//!      height-7 Merkle trees over the 15-round 4-limb Davies-Meyer Goldilocks-Feistel7 compression
//!      `DM4`, `112`-bit post-quantum message binding) and registers ONLY its 128-bit public key
//!      `(pk0, pk1)` on-chain (`PqKey.root`).
//!   2. To vote on `(proposal_hash, unit_id, choice)`, each voter signs locally into a **public**
//!      `PqStarkPubSig` (revealing ONLY the 16 message-selected leaves + 7-deep Merkle paths; the
//!      other 2,032 secrets never leave the voter).
//!   3. Any untrusted aggregator collects `{PqStarkPubSig}` over ML-KEM-1024 QUIC and compresses
//!      all voters into ONE `"PQSTARK2"` Goldilocks FRI-STARK proof verified zero-copy on Solana
//!      SBF v3 via `sol_sha256` (`IX_PQ_STARK_OPEN/APPEND/STEP/VERIFY`).

use swarmgov_treasury::pq_stark::{
    committee_evals, derive_rap_challenges_v2, dm4_hash, eval_block_selectors, eval_horner_16,
    expected_msg_eval, fors_message_indices, g_add, g_inv, g_mul, g_pow, g_sub, hash_vals_leaf,
    root_of_unity, verify_pq_stark_with_hash, PqStarkPublic, AUX_COLS, BLOCKS_PER_TREE,
    BLOCKS_PER_VOTER, BLOWUP, COSET_G, DM_BLOCK, FORS_HEIGHT, FORS_TREES, GOLDILOCKS_P,
    LOG_BLOWUP, LOG_VOTER_ROWS, MAIN_COLS, MAX_LOG_K, MAX_QUERIES, MIN_QUERIES, NODE16, PAD_PK0,
    PAD_PK1, PROOF_MAGIC, RC0_COEFFS, RC0_VALUES, RC1_COEFFS, RC1_VALUES, VOTER_ROWS,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const FORS_LEAVES: usize = 1usize << FORS_HEIGHT; // 128

fn host_sha256v(slices: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for s in slices {
        h.update(s);
    }
    h.finalize().into()
}

/// In-place Radix-2 Cooley-Tukey NTT over Goldilocks `F_p`. `a.len()` MUST be a power of 2.
pub fn ntt_in_place(a: &mut [u64], inverse: bool) {
    let n = a.len();
    debug_assert!(n.is_power_of_two());
    let log_n = n.trailing_zeros();
    for i in 0..n {
        let j = i.reverse_bits() >> (usize::BITS - log_n);
        if i < j {
            a.swap(i, j);
        }
    }
    let mut len = 2usize;
    let mut step_log = 1u32;
    while len <= n {
        let mut w_len = root_of_unity(step_log);
        if inverse {
            w_len = g_inv(w_len);
        }
        let half = len >> 1;
        for chunk in a.chunks_exact_mut(len) {
            let mut w = 1u64;
            for j in 0..half {
                let u = chunk[j];
                let v = g_mul(chunk[j + half], w);
                chunk[j] = g_add(u, v);
                chunk[j + half] = g_sub(u, v);
                w = g_mul(w, w_len);
            }
        }
        len <<= 1;
        step_log += 1;
    }
    if inverse {
        let inv_n = g_inv(n as u64);
        for x in a.iter_mut() {
            *x = g_mul(*x, inv_n);
        }
    }
}

/// Low-degree extension of a column evaluated on `H` (size `N`) onto coset `COSET_G * H_lde` (size `N * BLOWUP`).
fn lde_column(col: &[u64]) -> Vec<u64> {
    let n = col.len();
    let d = n * BLOWUP;
    let mut coeffs = col.to_vec();
    ntt_in_place(&mut coeffs, true);
    let mut gp = 1u64;
    for c in coeffs.iter_mut() {
        *c = g_mul(*c, gp);
        gp = g_mul(gp, COSET_G);
    }
    coeffs.resize(d, 0);
    ntt_in_place(&mut coeffs, false);
    coeffs
}

/// Compact 128-bit binary Merkle tree over `leaves` (`leaves.len()` power of 2).
struct MerkleTree16 {
    levels: Vec<Vec<[u8; NODE16]>>,
}

impl MerkleTree16 {
    fn build(leaves: Vec<[u8; NODE16]>) -> Self {
        assert!(leaves.len().is_power_of_two());
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let cur = levels.last().unwrap();
            let mut next = Vec::with_capacity(cur.len() / 2);
            for pair in cur.chunks_exact(2) {
                let h = host_sha256v(&[b"pqstark2:node:v2", &pair[0], &pair[1]]);
                let mut node = [0u8; NODE16];
                node.copy_from_slice(&h[..NODE16]);
                next.push(node);
            }
            levels.push(next);
        }
        Self { levels }
    }

    fn root(&self) -> [u8; NODE16] {
        self.levels.last().unwrap()[0]
    }

    fn path(&self, mut idx: usize) -> Vec<[u8; NODE16]> {
        let depth = self.levels.len() - 1;
        let mut out = Vec::with_capacity(depth);
        for lvl in 0..depth {
            out.push(self.levels[lvl][idx ^ 1]);
            idx >>= 1;
        }
        out
    }
}

/// One tree opening inside a public **Chained DM4-FORS** signature (zero private key material for
/// any other message!).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForsTreeOpening {
    pub leaf_sk: (u64, u64),
    pub auth_path: [(u64, u64); FORS_HEIGHT],
}

/// Public, message-bound **Chained DM4-FORS** signature sent by a remote peer to an untrusted
/// STARK aggregator over ML-KEM-1024 QUIC. Private keys NEVER leave the signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqStarkPubSig {
    pub pk: (u64, u64),
    pub weight: u64,
    pub trees: [ForsTreeOpening; FORS_TREES],
}

impl PqStarkPubSig {
    /// Verify this public signature directly against `(proposal_hash, unit_id, choice)` in O(128) DM4 ops
    /// before aggregating into a STARK proof.
    pub fn verify(&self, proposal_hash: &[u8; 32], unit_id: u64, choice: u8) -> bool {
        let indices = fors_message_indices(&host_sha256v, proposal_hash, unit_id, choice);
        let mut prev_root = (0u64, 0u64);
        for tree in 0..FORS_TREES {
            let op = &self.trees[tree];
            let mut cur = dm4_hash(op.leaf_sk.0, op.leaf_sk.1, prev_root.0, prev_root.1);
            let idx = indices[tree];
            for lvl in 0..FORS_HEIGHT {
                let sib = op.auth_path[lvl];
                cur = if (idx >> lvl) & 1 == 0 {
                    dm4_hash(cur.0, cur.1, sib.0, sib.1)
                } else {
                    dm4_hash(sib.0, sib.1, cur.0, cur.1)
                };
            }
            prev_root = cur;
        }
        prev_root == (self.pk.0 % GOLDILOCKS_P, self.pk.1 % GOLDILOCKS_P)
    }

    /// Encode this voter's public key as a 32-byte `PqKey.root` (`pk0 || pk1 || domain_tag`).
    pub fn pq_root_bytes(&self) -> [u8; 32] {
        pq_root_from_pk(self.pk)
    }
}

/// Encode `(pk0, pk1)` into the 32-byte `PqKey.root` format expected on-chain by `pq_stark_verify`.
pub fn pq_root_from_pk(pk: (u64, u64)) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&(pk.0 % GOLDILOCKS_P).to_le_bytes());
    out[8..16].copy_from_slice(&(pk.1 % GOLDILOCKS_P).to_le_bytes());
    let tag = host_sha256v(&[b"swarmgov:pqstark:pkroot:v2", &out[0..16]]);
    out[16..32].copy_from_slice(&tag[..16]);
    out
}

/// Private **Chained DM4-FORS** signing keypair kept strictly on the voter's own node.
#[derive(Clone, Debug)]
pub struct PqStarkKeypair {
    leaf_secrets: Vec<Vec<(u64, u64)>>,
    tree_levels: Vec<Vec<Vec<(u64, u64)>>>,
    pk: (u64, u64),
    pub weight: u64,
}

impl PqStarkKeypair {
    /// Deterministically derive a Chained DM4-FORS keypair from a 32-byte private seed (~1 ms).
    pub fn from_seed(seed: &[u8; 32], weight: u64) -> Self {
        let mut leaf_secrets = Vec::with_capacity(FORS_TREES);
        let mut tree_levels = Vec::with_capacity(FORS_TREES);
        let mut prev_root = (0u64, 0u64);

        for tree in 0..FORS_TREES {
            let mut secrets = Vec::with_capacity(FORS_LEAVES);
            let mut lvl0 = Vec::with_capacity(FORS_LEAVES);
            for leaf in 0..FORS_LEAVES {
                let h = host_sha256v(&[
                    b"swarmgov:pqstark:fors-sk:v2",
                    seed,
                    &(tree as u16).to_le_bytes(),
                    &(leaf as u16).to_le_bytes(),
                ]);
                let sk0 = u64::from_le_bytes(h[0..8].try_into().unwrap()) % GOLDILOCKS_P;
                let sk1 = u64::from_le_bytes(h[8..16].try_into().unwrap()) % GOLDILOCKS_P;
                secrets.push((sk0, sk1));
                lvl0.push(dm4_hash(sk0, sk1, prev_root.0, prev_root.1));
            }
            let mut levels = vec![lvl0];
            while levels.last().unwrap().len() > 1 {
                let cur = levels.last().unwrap();
                let mut next = Vec::with_capacity(cur.len() / 2);
                for pair in cur.chunks_exact(2) {
                    next.push(dm4_hash(pair[0].0, pair[0].1, pair[1].0, pair[1].1));
                }
                levels.push(next);
            }
            prev_root = levels.last().unwrap()[0];
            leaf_secrets.push(secrets);
            tree_levels.push(levels);
        }

        Self {
            leaf_secrets,
            tree_levels,
            pk: prev_root,
            weight,
        }
    }

    /// Canonical weight-0 padding voter (seed `[0u8; 32]`) used when `voters.len()` is not a power of 2.
    pub fn pad_dummy() -> Self {
        Self::from_seed(&[0u8; 32], 0)
    }

    /// Return the voter's 128-bit Chained DM4-FORS public key `(pk0, pk1)`.
    pub fn public_key(&self) -> (u64, u64) {
        self.pk
    }

    /// Encode the voter's PQ public key as a 32-byte `PqKey.root`.
    pub fn pq_root_bytes(&self) -> [u8; 32] {
        pq_root_from_pk(self.pk)
    }

    /// Produce a **public** message-bound `PqStarkPubSig` for `(proposal_hash, unit_id, choice)`.
    /// Safe to transmit over the network to an untrusted STARK aggregator.
    pub fn sign_vote(&self, proposal_hash: &[u8; 32], unit_id: u64, choice: u8) -> PqStarkPubSig {
        let indices = fors_message_indices(&host_sha256v, proposal_hash, unit_id, choice);
        let mut trees = [ForsTreeOpening {
            leaf_sk: (0, 0),
            auth_path: [(0, 0); FORS_HEIGHT],
        }; FORS_TREES];
        for tree in 0..FORS_TREES {
            let idx = indices[tree] as usize;
            let leaf_sk = self.leaf_secrets[tree][idx];
            let mut auth_path = [(0u64, 0u64); FORS_HEIGHT];
            let mut cur_idx = idx;
            for lvl in 0..FORS_HEIGHT {
                auth_path[lvl] = self.tree_levels[tree][lvl][cur_idx ^ 1];
                cur_idx >>= 1;
            }
            trees[tree] = ForsTreeOpening { leaf_sk, auth_path };
        }
        PqStarkPubSig {
            pk: self.pk,
            weight: self.weight,
            trees,
        }
    }
}

/// Backward-compatible alias for single-node tests / callers that hold local signing keypairs.
pub type PqStarkVoter = PqStarkKeypair;

/// Complete serialized `"PQSTARK2"` FRI-STARK proof + public inputs ready for on-chain Solana verification.
#[derive(Clone, Debug)]
pub struct PqStarkBatchProof {
    pub public: PqStarkPublic,
    pub proof_bytes: Vec<u8>,
    pub num_voters_active: usize,
    pub num_voters_padded: usize,
    pub num_queries: usize,
}

/// Helper: fill 16 rows of a `DM4` block inside `main_cols` starting at `base_row`, returning `(out0, out1)`.
#[allow(clippy::too_many_arguments)]
fn fill_dm4_block(
    main_cols: &mut [Vec<u64>],
    base_row: usize,
    a0: u64,
    b0: u64,
    c0: u64,
    d0: u64,
    w: u64,
    sr: u64,
    sv: u64,
) -> (u64, u64) {
    let x0 = a0 % GOLDILOCKS_P;
    let x1 = b0 % GOLDILOCKS_P;
    let mut a = x0;
    let mut b = x1;
    let mut c = c0 % GOLDILOCKS_P;
    let mut d = d0 % GOLDILOCKS_P;

    for r in 0..DM_BLOCK {
        let row = base_row + r;
        let s0 = g_add(a, RC0_VALUES[r]);
        let u0 = g_mul(s0, s0);
        let v0 = g_mul(u0, u0);
        let s1 = g_add(c, RC1_VALUES[r]);
        let u1 = g_mul(s1, s1);
        let v1 = g_mul(u1, u1);

        main_cols[0][row] = a;
        main_cols[1][row] = b;
        main_cols[2][row] = c;
        main_cols[3][row] = d;
        main_cols[4][row] = x0;
        main_cols[5][row] = x1;
        main_cols[6][row] = u0;
        main_cols[7][row] = v0;
        main_cols[8][row] = u1;
        main_cols[9][row] = v1;
        main_cols[10][row] = w;
        main_cols[11][row] = sr;
        main_cols[12][row] = sv;

        if r + 1 < DM_BLOCK {
            let next_a = g_add(b, g_mul(g_mul(v0, u0), s0));
            let next_b = c;
            let next_c = g_add(d, g_mul(g_mul(v1, u1), s1));
            let next_d = a;
            a = next_a;
            b = next_b;
            c = next_c;
            d = next_d;
        }
    }
    (g_add(a, x0), g_add(b, x1))
}

/// **Zero-Shared-Secret Aggregator Prover:**
/// Compresses `1..=8` **PUBLIC** `PqStarkPubSig` signatures (zero private keys!) into ONE
/// `"PQSTARK2"` Goldilocks FRI-STARK proof verified on-chain by `swarmgov_treasury::pq_stark`.
pub fn prove_pq_pub_batch(
    proposal_hash: [u8; 32],
    unit_id: u64,
    choice: u8,
    pub_sigs: &[PqStarkPubSig],
    num_queries: usize,
) -> Result<PqStarkBatchProof, String> {
    if pub_sigs.is_empty() {
        return Err("need at least 1 public signature".into());
    }
    for (i, sig) in pub_sigs.iter().enumerate() {
        if !sig.verify(&proposal_hash, unit_id, choice) {
            return Err(format!("public signature {i} failed Chained DM4-FORS verification"));
        }
    }

    let q_count = num_queries.clamp(MIN_QUERIES, MAX_QUERIES);
    let k = pub_sigs.len().next_power_of_two();
    let log_k = k.trailing_zeros() as u8;
    if log_k > MAX_LOG_K {
        return Err(format!("batch of {} voters exceeds MAX_LOG_K={}", pub_sigs.len(), MAX_LOG_K));
    }

    let indices = fors_message_indices(&host_sha256v, &proposal_hash, unit_id, choice);
    let pad_sig_opt = if pub_sigs.len() < k {
        let dummy = PqStarkKeypair::pad_dummy();
        debug_assert_eq!(dummy.public_key(), (PAD_PK0, PAD_PK1));
        Some(dummy.sign_vote(&proposal_hash, unit_id, choice))
    } else {
        None
    };

    let n = k * VOTER_ROWS;
    let log_n = (log_k as usize) + LOG_VOTER_ROWS;
    let d = n * BLOWUP;
    let log_d = log_n + LOG_BLOWUP;
    let num_blocks = k * BLOCKS_PER_VOTER;

    // 1. Build main trace columns (13 cols x N rows) purely from PUBLIC signatures!
    let mut main_cols = vec![vec![0u64; n]; MAIN_COLS];
    let mut pks = Vec::with_capacity(k);
    let mut total_weight = 0u64;

    for slot in 0..k {
        let sig = if slot < pub_sigs.len() {
            &pub_sigs[slot]
        } else {
            pad_sig_opt.as_ref().unwrap()
        };
        total_weight = total_weight.checked_add(sig.weight).ok_or("weight overflow")?;
        let w = sig.weight % GOLDILOCKS_P;
        let voter_base = slot * VOTER_ROWS;
        let mut prev_root = (0u64, 0u64);

        for tree in 0..FORS_TREES {
            let op = &sig.trees[tree];
            let idx = indices[tree];
            let tree_base = voter_base + tree * BLOCKS_PER_TREE * DM_BLOCK;

            // Block 0 of tree: leaf hash DM4(leaf_sk.0, leaf_sk.1, prev_root.0, prev_root.1)
            let dir0 = (idx & 1) as u64;
            let mut cur = fill_dm4_block(
                &mut main_cols,
                tree_base,
                op.leaf_sk.0,
                op.leaf_sk.1,
                prev_root.0,
                prev_root.1,
                w,
                dir0,
                0,
            );

            // Blocks 1..7 of tree: Merkle path levels 0..6
            for lvl in 0..FORS_HEIGHT {
                let sib = op.auth_path[lvl];
                let bit = (idx >> lvl) & 1;
                let (a0, b0, c0, d0) = if bit == 0 {
                    (cur.0, cur.1, sib.0, sib.1)
                } else {
                    (sib.0, sib.1, cur.0, cur.1)
                };
                let (sr, sv) = if lvl + 1 < FORS_HEIGHT {
                    (((idx >> (lvl + 1)) & 1) as u64, 0u64)
                } else if tree + 1 < FORS_TREES {
                    (1u64, 0u64) // tree-to-tree handoff into next tree's leaf (c', d')
                } else {
                    (0u64, 1u64) // voter boundary: absorb pk into RAP
                };
                cur = fill_dm4_block(
                    &mut main_cols,
                    tree_base + (lvl + 1) * DM_BLOCK,
                    a0,
                    b0,
                    c0,
                    d0,
                    w,
                    sr,
                    sv,
                );
            }
            prev_root = cur;
        }
        debug_assert_eq!(prev_root, (sig.pk.0 % GOLDILOCKS_P, sig.pk.1 % GOLDILOCKS_P));
        pks.push(prev_root);
    }

    // LDE main columns onto coset COSET_G * H_lde and commit `trace_root`
    let main_lde: Vec<Vec<u64>> = main_cols.iter().map(|c| lde_column(c)).collect();
    let mut main_leaves = Vec::with_capacity(d);
    for i in 0..d {
        let mut row = [0u64; MAIN_COLS];
        for c in 0..MAIN_COLS {
            row[c] = main_lde[c][i];
        }
        main_leaves.push(hash_vals_leaf(&host_sha256v, b"pqstark2:m:v2", &row));
    }
    let trace_tree = MerkleTree16::build(main_leaves);
    let trace_root = trace_tree.root();

    // 2. Round-2 RAP challenges `(alpha1, alpha2, alpha3)` from Fiat-Shamir
    let (alpha1, alpha2, alpha3) = derive_rap_challenges_v2(
        &host_sha256v,
        &proposal_hash,
        unit_id,
        choice,
        log_k,
        total_weight,
        &trace_root,
    );
    let (committee_eval1, committee_eval2) = committee_evals(&pks, alpha1, alpha2);
    let msg_eval = expected_msg_eval(&indices, k, alpha3);

    // Build aux columns: `(acc_w, acc_pk1, acc_pk2, acc_msg)`
    let mut aux_cols = vec![vec![0u64; n]; AUX_COLS];
    let (mut aw, mut ap1, mut ap2, mut amsg) = (0u64, 0u64, 0u64, 0u64);
    for blk in 0..num_blocks {
        let base = blk * DM_BLOCK;
        for r in 0..DM_BLOCK {
            let row = base + r;
            aux_cols[0][row] = aw;
            aux_cols[1][row] = ap1;
            aux_cols[2][row] = ap2;
            aux_cols[3][row] = amsg;
            if r == DM_BLOCK - 1 {
                let sr = main_cols[11][row];
                let sv = main_cols[12][row];
                let mode_val = g_add(sr, g_add(sv, sv));
                amsg = g_add(g_mul(amsg, alpha3), mode_val);
                if sv == 1 {
                    let out0 = g_add(main_cols[0][row], main_cols[4][row]);
                    let out1 = g_add(main_cols[1][row], main_cols[5][row]);
                    aw = g_add(aw, main_cols[10][row]);
                    ap1 = g_add(g_mul(ap1, alpha1), out0);
                    ap2 = g_add(g_mul(ap2, alpha2), out1);
                }
            }
        }
    }
    debug_assert_eq!(aw, total_weight % GOLDILOCKS_P);
    debug_assert_eq!(ap1, committee_eval1);
    debug_assert_eq!(ap2, committee_eval2);
    debug_assert_eq!(amsg, msg_eval);

    let aux_lde: Vec<Vec<u64>> = aux_cols.iter().map(|c| lde_column(c)).collect();
    let mut aux_leaves = Vec::with_capacity(d);
    for i in 0..d {
        let row = [aux_lde[0][i], aux_lde[1][i], aux_lde[2][i], aux_lde[3][i]];
        aux_leaves.push(hash_vals_leaf(&host_sha256v, b"pqstark2:a:v2", &row));
    }
    let aux_tree = MerkleTree16::build(aux_leaves);
    let aux_root = aux_tree.root();

    // 3. Constraint-combining challenge `gamma`
    let e1_le = committee_eval1.to_le_bytes();
    let e2_le = committee_eval2.to_le_bytes();
    let me_le = msg_eval.to_le_bytes();
    let gamma_hash = host_sha256v(&[
        b"swarmgov:pqstark:gamma:v2",
        &proposal_hash,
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

    // Evaluate composition quotient Q(x) across coset COSET_G * H_lde
    let w_n = root_of_unity(log_n as u32);
    let w_last = g_pow(w_n, (n - 1) as u64);
    let w_d = root_of_unity(log_d as u32);

    let mut q_evals = Vec::with_capacity(d);
    let mut x = COSET_G;
    for i in 0..d {
        let nxt = (i + BLOWUP) & (d - 1);
        let y = g_pow(x, num_blocks as u64);
        let (sel_r0, sel_round, sel_r15) = eval_block_selectors(y);
        let rc0 = eval_horner_16(&RC0_COEFFS, y);
        let rc1 = eval_horner_16(&RC1_COEFFS, y);
        let z_h = g_sub(g_pow(x, n as u64), 1);
        let x_m1 = g_sub(x, 1);
        let x_mlast = g_sub(x, w_last);

        let (a, b, c, d_col, x0, x1, u0, v0, u1, v1, w, sr, sv) = (
            main_lde[0][i], main_lde[1][i], main_lde[2][i], main_lde[3][i],
            main_lde[4][i], main_lde[5][i], main_lde[6][i], main_lde[7][i],
            main_lde[8][i], main_lde[9][i], main_lde[10][i], main_lde[11][i], main_lde[12][i],
        );
        let (mna, mnb, mnc, mnd, mnx0, mnx1, mnw) = (
            main_lde[0][nxt], main_lde[1][nxt], main_lde[2][nxt], main_lde[3][nxt],
            main_lde[4][nxt], main_lde[5][nxt], main_lde[10][nxt],
        );
        let (ac0, ac1, ac2, ac3) = (aux_lde[0][i], aux_lde[1][i], aux_lde[2][i], aux_lde[3][i]);
        let (an0, an1, an2, an3) = (aux_lde[0][nxt], aux_lde[1][nxt], aux_lde[2][nxt], aux_lde[3][nxt]);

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

        let c0 = g_sub(u0, g_mul(s0, s0));
        let c1 = g_sub(v0, g_mul(u0, u0));
        let c2 = g_sub(u1, g_mul(s1, s1));
        let c3 = g_sub(v1, g_mul(u1, u1));
        let c4 = g_mul(sel_round, g_sub(mna, g_add(b, s0_7)));
        let c5 = g_mul(sel_round, g_sub(mnb, c));
        let c6 = g_mul(sel_round, g_sub(mnc, g_add(d_col, s1_7)));
        let c7 = g_mul(sel_round, g_sub(mnd, a));
        let c8 = g_mul(sel_r0, g_sub(x0, a));
        let c9 = g_mul(sel_r0, g_sub(x1, b));
        let c10 = g_mul(sel_round, g_sub(mnx0, x0));
        let c11 = g_mul(sel_round, g_sub(mnx1, x1));
        let c12 = g_mul(sr, g_sub(sr, 1));
        let c13 = g_mul(sv, g_sub(sv, 1));
        let c14 = g_mul(sr, sv);
        let c15 = g_mul(g_mul(sel_r15, s_left), g_sub(mna, out0));
        let c16 = g_mul(g_mul(sel_r15, s_left), g_sub(mnb, out1));
        let c17 = g_mul(g_mul(sel_r15, sr), g_sub(mnc, out0));
        let c18 = g_mul(g_mul(sel_r15, sr), g_sub(mnd, out1));
        let c19 = g_mul(g_mul(sel_vbound, x_mlast), mnc);
        let c20 = g_mul(g_mul(sel_vbound, x_mlast), mnd);
        let c21 = g_mul(sel_not_vbound, g_sub(mnw, w));
        let c22 = g_mul(g_mul(sel_not_vbound, x_mlast), g_sub(an0, ac0));
        let c23 = g_mul(g_mul(sel_not_vbound, x_mlast), g_sub(an1, ac1));
        let c24 = g_mul(g_mul(sel_not_vbound, x_mlast), g_sub(an2, ac2));
        let c25 = g_mul(g_mul(sel_vbound, x_mlast), g_sub(an0, g_add(ac0, w)));
        let c26 = g_mul(g_mul(sel_vbound, x_mlast), g_sub(an1, g_add(g_mul(ac1, alpha1), out0)));
        let c27 = g_mul(g_mul(sel_vbound, x_mlast), g_sub(an2, g_add(g_mul(ac2, alpha2), out1)));
        let c28 = g_mul(g_mul(sel_round, x_mlast), g_sub(an3, ac3));
        let c29 = g_mul(g_mul(sel_r15, x_mlast), g_sub(an3, g_add(g_mul(ac3, alpha3), mode_val)));

        let b0 = c;
        let b1 = d_col;
        let b2 = ac0;
        let b3 = ac1;
        let b4 = ac2;
        let b5 = ac3;
        let f0 = g_sub(g_add(ac0, w), total_weight % GOLDILOCKS_P);
        let f1 = g_sub(g_add(g_mul(ac1, alpha1), out0), committee_eval1);
        let f2 = g_sub(g_add(g_mul(ac2, alpha2), out1), committee_eval2);
        let f3 = g_sub(g_add(g_mul(ac3, alpha3), mode_val), msg_eval);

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

        let q = g_add(
            g_add(g_mul(num_zh, g_inv(z_h)), g_mul(num_b, g_inv(x_m1))),
            g_mul(num_f, g_inv(x_mlast)),
        );
        q_evals.push(q);
        x = g_mul(x, w_d);
    }

    // 4. FRI Commit Phase with paired leaves `(f[i], f[i + half])`
    let inv2 = g_inv(2);
    let mut fri_evals: Vec<Vec<u64>> = Vec::with_capacity(log_d);
    let mut fri_trees: Vec<MerkleTree16> = Vec::with_capacity(log_d);
    let mut cur_evals = q_evals;
    let mut cur_coset = COSET_G;
    let mut cur_w = w_d;
    let mut fri_state = [0u8; 32];

    for l in 0..log_d {
        let half = cur_evals.len() >> 1;
        let mut pair_leaves = Vec::with_capacity(half);
        for i in 0..half {
            pair_leaves.push(hash_vals_leaf(
                &host_sha256v,
                b"pqstark2:p:v2",
                &[cur_evals[i], cur_evals[i + half]],
            ));
        }
        let tree = MerkleTree16::build(pair_leaves);
        let root = tree.root();
        if l == 0 {
            fri_state = host_sha256v(&[b"swarmgov:pqstark:fri0:v2", &gamma_hash, &root]);
        } else {
            fri_state = host_sha256v(&[b"swarmgov:pqstark:frin:v2", &fri_state, &root]);
        }
        let b = u64::from_le_bytes(fri_state[0..8].try_into().unwrap()) % GOLDILOCKS_P;
        let beta = if b == 0 { 5 } else { b };

        let mut next_evals = Vec::with_capacity(half);
        let mut x_pos = cur_coset;
        for i in 0..half {
            let f_pos = cur_evals[i];
            let f_neg = cur_evals[i + half];
            let even = g_mul(g_add(f_pos, f_neg), inv2);
            let odd = g_mul(g_mul(g_sub(f_pos, f_neg), inv2), g_inv(x_pos));
            next_evals.push(g_add(even, g_mul(beta, odd)));
            x_pos = g_mul(x_pos, cur_w);
        }
        fri_evals.push(cur_evals);
        fri_trees.push(tree);
        cur_evals = next_evals;
        cur_coset = g_mul(cur_coset, cur_coset);
        cur_w = g_mul(cur_w, cur_w);
    }
    let final_const = cur_evals[0];
    let quot_root = fri_trees[0].root();

    // 5. Serialize Proof
    let query_seed = host_sha256v(&[b"swarmgov:pqstark:q:v2", &fri_state, &final_const.to_le_bytes()]);
    let mut proof = Vec::new();
    proof.extend_from_slice(&PROOF_MAGIC);
    proof.push(log_k);
    proof.push(q_count as u8);
    proof.extend_from_slice(&trace_root);
    proof.extend_from_slice(&aux_root);
    proof.extend_from_slice(&quot_root);
    for l in 1..log_d {
        proof.extend_from_slice(&fri_trees[l].root());
    }
    proof.extend_from_slice(&final_const.to_le_bytes());

    for q in 0..q_count {
        let qh = host_sha256v(&[b"swarmgov:pqstark:qi:v2", &query_seed, &(q as u32).to_le_bytes()]);
        let idx = (u64::from_le_bytes(qh[0..8].try_into().unwrap()) as usize) & (d - 1);
        let nxt_idx = (idx + BLOWUP) & (d - 1);

        for c in 0..MAIN_COLS {
            proof.extend_from_slice(&main_lde[c][idx].to_le_bytes());
        }
        for node in trace_tree.path(idx) {
            proof.extend_from_slice(&node);
        }
        for c in 0..MAIN_COLS {
            proof.extend_from_slice(&main_lde[c][nxt_idx].to_le_bytes());
        }
        for node in trace_tree.path(nxt_idx) {
            proof.extend_from_slice(&node);
        }
        for c in 0..AUX_COLS {
            proof.extend_from_slice(&aux_lde[c][idx].to_le_bytes());
        }
        for node in aux_tree.path(idx) {
            proof.extend_from_slice(&node);
        }
        for c in 0..AUX_COLS {
            proof.extend_from_slice(&aux_lde[c][nxt_idx].to_le_bytes());
        }
        for node in aux_tree.path(nxt_idx) {
            proof.extend_from_slice(&node);
        }
        proof.extend_from_slice(&fri_evals[0][idx].to_le_bytes());

        let mut cur_idx = idx;
        for l in 0..log_d {
            let half = fri_evals[l].len() >> 1;
            let pair_idx = cur_idx & (half - 1);
            let sib_idx = cur_idx ^ half;
            proof.extend_from_slice(&fri_evals[l][sib_idx].to_le_bytes());
            for node in fri_trees[l].path(pair_idx) {
                proof.extend_from_slice(&node);
            }
            cur_idx = pair_idx;
        }
    }

    let public = PqStarkPublic {
        proposal_hash,
        unit_id,
        choice,
        log_k,
        total_weight,
        committee_eval1,
        committee_eval2,
    };

    verify_pq_stark_with_hash(&host_sha256v, &public, &proof)
        .map_err(|e| format!("self-verify failed: {e:?}"))?;

    Ok(PqStarkBatchProof {
        public,
        proof_bytes: proof,
        num_voters_active: pub_sigs.len(),
        num_voters_padded: k,
        num_queries: q_count,
    })
}

/// Convenience wrapper when local keypairs sign and immediately aggregate into a `"PQSTARK2"` proof.
pub fn prove_pq_batch(
    proposal_hash: [u8; 32],
    unit_id: u64,
    choice: u8,
    voters: &[PqStarkKeypair],
    num_queries: usize,
) -> Result<PqStarkBatchProof, String> {
    let sigs: Vec<PqStarkPubSig> = voters
        .iter()
        .map(|v| v.sign_vote(&proposal_hash, unit_id, choice))
        .collect();
    prove_pq_pub_batch(proposal_hash, unit_id, choice, &sigs, num_queries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn pad_dummy_public_key_matches_onchain_constants() {
        let dummy = PqStarkKeypair::pad_dummy();
        let pk = dummy.public_key();
        eprintln!("PAD_PK = ({}, {})", pk.0, pk.1);
        assert_eq!(pk, (PAD_PK0, PAD_PK1), "update PAD_PK0/PAD_PK1 in swarmgov_treasury::pq_stark");
    }

    #[test]
    fn pq_stark_v2_public_signatures_zero_shared_keys_and_forgery_rejection() {
        let proposal = host_sha256v(&[b"swarmclock-pq-stark-v2-pubsig-test"]);
        let unit_id = 20261130u64;
        let choice = 1u8;

        // 1. 3 independent voters keep their keypairs strictly local and emit ONLY public signatures!
        //    (3 voters tests canonical PAD_PK padding to K = 4 as well!)
        let kps: Vec<PqStarkKeypair> = (0..3u32)
            .map(|i| {
                let seed = host_sha256v(&[b"voter-seed-v2", &i.to_le_bytes()]);
                PqStarkKeypair::from_seed(&seed, 1 + (i as u64))
            })
            .collect();
        let pub_sigs: Vec<PqStarkPubSig> = kps
            .iter()
            .map(|kp| kp.sign_vote(&proposal, unit_id, choice))
            .collect();
        let expected_weight: u64 = pub_sigs.iter().map(|s| s.weight).sum();

        // Untrusted aggregator has ONLY `pub_sigs` (drop `kps` before proving!)
        drop(kps);

        // Public signature must NOT verify for a different proposal or different choice!
        let other_proposal = host_sha256v(&[b"forged-proposal"]);
        assert!(!pub_sigs[0].verify(&other_proposal, unit_id, choice));
        assert!(!pub_sigs[0].verify(&proposal, unit_id, 2));
        assert!(prove_pq_pub_batch(other_proposal, unit_id, choice, &pub_sigs, 8).is_err());

        let t0 = Instant::now();
        let batch = prove_pq_pub_batch(proposal, unit_id, choice, &pub_sigs, 8)
            .expect("aggregate 3 public Chained DM4-FORS signatures (padded to 4)");
        let prove_ms = t0.elapsed().as_millis();

        assert_eq!(batch.num_voters_active, 3);
        assert_eq!(batch.num_voters_padded, 4);
        assert_eq!(batch.public.total_weight, expected_weight);

        let t1 = Instant::now();
        let (a1, a2) = verify_pq_stark_with_hash(&host_sha256v, &batch.public, &batch.proof_bytes)
            .expect("verify PQSTARK2 proof");
        let verify_us = t1.elapsed().as_micros();

        // Confirm RAP evaluation matches the 3 voters' public keys + canonical PAD_PK
        let mut pks: Vec<(u64, u64)> = pub_sigs.iter().map(|s| s.pk).collect();
        pks.push((PAD_PK0, PAD_PK1));
        assert_eq!(
            committee_evals(&pks, a1, a2),
            (batch.public.committee_eval1, batch.public.committee_eval2)
        );

        eprintln!(
            "PQSTARK2 (3 active -> 4 padded, zero shared keys): proof={} B, prove={} ms, verify={} us",
            batch.proof_bytes.len(),
            prove_ms,
            verify_us
        );

        // Tamper 1: wrong total weight must fail
        let mut bad_w = batch.public;
        bad_w.total_weight += 1;
        assert!(verify_pq_stark_with_hash(&host_sha256v, &bad_w, &batch.proof_bytes).is_err());

        // Tamper 2: wrong choice must fail
        let mut bad_c = batch.public;
        bad_c.choice = 2;
        assert!(verify_pq_stark_with_hash(&host_sha256v, &bad_c, &batch.proof_bytes).is_err());

        // Tamper 3: wrong proposal must fail
        let mut bad_p = batch.public;
        bad_p.proposal_hash[0] ^= 0x80;
        assert!(verify_pq_stark_with_hash(&host_sha256v, &bad_p, &batch.proof_bytes).is_err());

        // Tamper 4: wrong committee_eval1 must fail
        let mut bad_pk = batch.public;
        bad_pk.committee_eval1 ^= 1;
        assert!(verify_pq_stark_with_hash(&host_sha256v, &bad_pk, &batch.proof_bytes).is_err());

        // Tamper 5: 1-bit flip in proof body must fail
        let mut bad_bytes = batch.proof_bytes.clone();
        bad_bytes[140] ^= 0x01;
        assert!(verify_pq_stark_with_hash(&host_sha256v, &batch.public, &bad_bytes).is_err());
    }
}
