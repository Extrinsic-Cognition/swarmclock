//! Post-quantum on-chain voting instructions (`register_pq_key` tag 58, `attest_pq` tag 59).
//!
//! choosing curve-free voting) registers a 32-byte Winternitz WOTS+-128 Merkle root once
//! (`register_pq_key`), then casts up to `2^height` (up to 64) one-time post-quantum votes
//! verified natively on Solana SBF via `sol_sha256` (`attest_pq`) with on-chain leaf-reuse
//! bitmap enforcement and zero elliptic curves.

use crate::error::SwarmGovError;
use crate::pq::{verify_pq_vote, PQ_MAX_HEIGHT, PQ_NODE_LEN, PQ_WOTS_SIG_LEN};
use crate::state::PqKey;
use crate::util::{
    create_pda, envelope, expect_pda, expect_signer, expect_writable, find_and_expect_pda, sha256v,
    Data,
};
use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, ProgramResult, Resize,
};

/// data: [unit:8][root:32][height:1]
/// accounts: [holder (s,w), registry, pq_key (w), system]
/// Register or rotate a member's post-quantum Winternitz Merkle root (`1 <= height <= 6`).
/// Rotation resets `used_bitmap` to 0 so a holder can refresh their one-time leaf pool any time.
pub fn register_pq_key(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [holder, registry, key, _system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let d = Data(data);
    d.expect_len(8 + 32 + 1)?;
    let unit_id = d.u64(0)?;
    let root = d.h32(8)?;
    let height = data[40];
    if height == 0 || height > PQ_MAX_HEIGHT || root == [0u8; 32] {
        return Err(SwarmGovError::BadPqSignature.into());
    }
    expect_signer(holder)?;
    expect_writable(key)?;
    super::read_registry(registry, unit_id)?;
    let now = Clock::get()?.slot;
    super::expect_member(registry, holder, now)?;

    let who: [u8; 32] = *holder.address().as_array();
    let unit_le = unit_id.to_le_bytes();
    let seeds: [&[u8]; 3] = [b"pqkey", &unit_le, &who];
    let bump = if key.data_len() == 0 {
        let bump = find_and_expect_pda(key, &seeds)?;
        create_pda(holder, key, PqKey::SIZE, &seeds, bump)?;
        bump
    } else {
        let k = PqKey::read(key)?;
        if k.unit_id != unit_id || k.holder != who {
            return Err(SwarmGovError::InvalidAccount.into());
        }
        expect_pda(key, &seeds, k.bump)?;
        k.bump
    };
    PqKey { unit_id, holder: who, root, height, used_bitmap: 0, bump }.write(key)
}

/// data: [hash:32][unit:8][choice:1][leaf_idx:2][wots_sig:720][auth_path: height * 16]
/// accounts: [crank (s,w), registry (w), session (w), treasury (w), pq_key (w)]
/// Verify one curve-free Winternitz WOTS+-128 post-quantum vote over SwarmGov's canonical vote
/// envelope via `sol_sha256`, mark `leaf_idx` consumed in `pq_key.used_bitmap`, and land the
/// voice through `proposal::land` exactly as `attest` / `attest_bls` do.
pub fn attest_pq(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [crank, registry, session, treasury, pq_key] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let head_len = 32 + 8 + 1 + 2;
    if data.len() < head_len + PQ_WOTS_SIG_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let d = Data(data);
    let hash = d.h32(0)?;
    let unit_id = d.u64(32)?;
    let choice = data[40];
    if choice > crate::VOTE_CONTRA {
        return Err(ProgramError::InvalidInstructionData);
    }
    let leaf_idx = u16::from_le_bytes([data[41], data[42]]);

    expect_signer(crank)?;
    expect_writable(registry)?;
    expect_writable(session)?;
    expect_writable(pq_key)?;

    let mut s = super::proposal::read_session(session, &hash, unit_id)?;
    if s.terminal() {
        return Err(SwarmGovError::SessionClosed.into());
    }
    let now = Clock::get()?.slot;
    if now > s.deadline {
        return Err(SwarmGovError::SessionClosed.into());
    }
    super::read_registry(registry, unit_id)?;

    let mut k = PqKey::read(pq_key)?;
    if k.unit_id != unit_id {
        return Err(SwarmGovError::UnitMismatch.into());
    }
    let unit_le = unit_id.to_le_bytes();
    expect_pda(pq_key, &[b"pqkey", &unit_le, &k.holder], k.bump)?;

    let expected_len = head_len + PQ_WOTS_SIG_LEN + (k.height as usize) * PQ_NODE_LEN;
    if data.len() != expected_len {
        return Err(ProgramError::InvalidInstructionData);
    }
    if (leaf_idx as u32) >= (1u32 << k.height) {
        return Err(SwarmGovError::BadPqSignature.into());
    }
    let leaf_bit = 1u64 << leaf_idx;
    if k.used_bitmap & leaf_bit != 0 {
        return Err(SwarmGovError::PqLeafReused.into());
    }

    let env = envelope(&hash, unit_id, choice);
    let msg_hash = sha256v(&[&env]);
    let wots_sig = &data[head_len..head_len + PQ_WOTS_SIG_LEN];
    let auth_path = &data[head_len + PQ_WOTS_SIG_LEN..];

    verify_pq_vote(&k.root, k.height, unit_id, &k.holder, leaf_idx, &msg_hash, wots_sig, auth_path)?;

    // Consume the one-time leaf permanently on-chain
    k.used_bitmap |= leaf_bit;
    k.write(pq_key)?;

    let speakers = super::proposal::speakers(session, registry)?;
    let landed = super::proposal::land(&mut s, session, registry, &k.holder, choice, now, speakers)?;
    s.write(session)?;
    if landed {
        super::tip(registry, treasury, crank, unit_id, &hash, now)?;
    }
    Ok(())
}

// ---- Post-Quantum Goldilocks FRI-STARK Multi-Voter Batch Verifier (tags 60/61/62) ----

pub const DISC_PQ_STARK_BUF: u8 = 29;
pub const PQ_STARK_BUF_HEADER: usize = 2 + 32 + 8 + 32 + 1 + 4 + 4 + 1; // 84 bytes
pub const MAX_PQ_STARK_PROOF_BYTES: usize = 64 * 1024;
pub const RECEIPT_PQ_STARK: u8 = 9;

/// `IX_PQ_STARK_OPEN (60)`
/// data: `[batch_id:8][unit:8][hash:32][choice:1][proof_len:4]` (53 bytes)
/// accounts: `[crank (s,w), buf (w), system]`
/// Allocates a temporary `PqStarkBuf` PDA (`[b"pqstark", crank, batch_id_le]`) sized for
/// `proof_len` bytes. 100% of rent is refunded to `crank` upon `pq_stark_verify`.
pub fn pq_stark_open(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [crank, buf, _system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let d = Data(data);
    d.expect_len(8 + 8 + 32 + 1 + 4)?;
    let batch_id = d.u64(0)?;
    let unit_id = d.u64(8)?;
    let hash = d.h32(16)?;
    let choice = data[48];
    if choice > crate::VOTE_CONTRA {
        return Err(ProgramError::InvalidInstructionData);
    }
    let proof_len = u32::from_le_bytes(data[49..53].try_into().unwrap()) as usize;
    if proof_len < 64 || proof_len > MAX_PQ_STARK_PROOF_BYTES {
        return Err(ProgramError::InvalidInstructionData);
    }
    expect_signer(crank)?;
    expect_writable(buf)?;

    let bid_le = batch_id.to_le_bytes();
    let seeds: [&[u8]; 3] = [b"pqstark", crank.address().as_ref(), &bid_le];
    let bump = find_and_expect_pda(buf, &seeds)?;
    let final_size = PQ_STARK_BUF_HEADER + proof_len;
    let init_size = final_size.min(10_240);
    create_pda(crank, buf, init_size, &seeds, bump)?;
    if final_size > init_size {
        let full_rent = pinocchio::sysvars::rent::Rent::get()?.try_minimum_balance(final_size)?;
        let need = full_rent.saturating_sub(buf.lamports());
        if need > 0 {
            pinocchio_system::instructions::Transfer { from: crank, to: buf, lamports: need }.invoke()?;
        }
    }

    let mut out = buf.try_borrow_mut()?;
    out[0] = DISC_PQ_STARK_BUF;
    out[1] = crate::state::LAYOUT_VERSION;
    out[2..34].copy_from_slice(crank.address().as_ref());
    out[34..42].copy_from_slice(&unit_id.to_le_bytes());
    out[42..74].copy_from_slice(&hash);
    out[74] = choice;
    out[75..79].copy_from_slice(&(proof_len as u32).to_le_bytes());
    out[79..83].copy_from_slice(&0u32.to_le_bytes());
    out[83] = bump;
    Ok(())
}

/// `IX_PQ_STARK_APPEND (61)`
/// data: `[offset:4][chunk...]`
/// accounts: `[crank (s), buf (w)]`
pub fn pq_stark_append(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [crank, buf] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() <= 4 {
        return Err(ProgramError::InvalidInstructionData);
    }
    expect_signer(crank)?;
    expect_writable(buf)?;
    if !buf.owned_by(&crate::ID) {
        return Err(SwarmGovError::InvalidAccount.into());
    }
    let offset = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    let chunk = &data[4..];
    let (_total_len, end) = {
        let raw = buf.try_borrow()?;
        if raw.len() < PQ_STARK_BUF_HEADER || raw[0] != DISC_PQ_STARK_BUF || raw[1] != crate::state::LAYOUT_VERSION {
            return Err(SwarmGovError::InvalidAccount.into());
        }
        if &raw[2..34] != crank.address().as_ref() {
            return Err(SwarmGovError::InvalidAccount.into());
        }
        let total_len = u32::from_le_bytes(raw[75..79].try_into().unwrap()) as usize;
        let end = offset.checked_add(chunk.len()).ok_or(SwarmGovError::MathOverflow)?;
        if end > total_len {
            return Err(ProgramError::InvalidInstructionData);
        }
        (total_len, end)
    };
    let need_len = PQ_STARK_BUF_HEADER + end;
    if buf.data_len() < need_len {
        buf.resize(need_len)?;
    }
    let mut out = buf.try_borrow_mut()?;
    out[PQ_STARK_BUF_HEADER + offset..PQ_STARK_BUF_HEADER + end].copy_from_slice(chunk);
    // Any mutation to proof bytes clears `verified_mask` so partial proofs can never be forged.
    out[79..83].copy_from_slice(&0u32.to_le_bytes());
    Ok(())
}

/// `IX_PQ_STARK_STEP (63)`
/// data: `[log_k:1][total_weight:8][committee_eval1:8][committee_eval2:8][start_q:1][end_q:1]` (27 bytes)
/// accounts: `[crank (s), buf (w)]`
/// Verifies queries `start_q..end_q` zero-copy out of `buf` via `sol_sha256` and marks their bits in
/// `buf.verified_mask` (`out[79..81]`). Enables 128-256 voter STARK proofs well within Solana's 1.4M CU cap.
pub fn pq_stark_step(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [crank, buf] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let d = Data(data);
    d.expect_len(1 + 8 + 8 + 8 + 2)?;
    let log_k = data[0];
    let total_weight = d.u64(1)?;
    let committee_eval1 = d.u64(9)?;
    let committee_eval2 = d.u64(17)?;
    let start_q = data[25] as usize;
    let end_q = data[26] as usize;

    expect_signer(crank)?;
    expect_writable(buf)?;
    if !buf.owned_by(&crate::ID) {
        return Err(SwarmGovError::InvalidAccount.into());
    }
    let mut out = buf.try_borrow_mut()?;
    if out.len() < PQ_STARK_BUF_HEADER || out[0] != DISC_PQ_STARK_BUF || out[1] != crate::state::LAYOUT_VERSION {
        return Err(SwarmGovError::InvalidAccount.into());
    }
    if &out[2..34] != crank.address().as_ref() {
        return Err(SwarmGovError::InvalidAccount.into());
    }
    let unit_id = u64::from_le_bytes(out[34..42].try_into().unwrap());
    let hash: [u8; 32] = out[42..74].try_into().unwrap();
    let choice = out[74];
    let total_len = u32::from_le_bytes(out[75..79].try_into().unwrap()) as usize;
    if out.len() != PQ_STARK_BUF_HEADER + total_len {
        return Err(ProgramError::InvalidInstructionData);
    }
    let pub_in = crate::pq_stark::PqStarkPublic {
        proposal_hash: hash,
        unit_id,
        choice,
        log_k,
        total_weight,
        committee_eval1,
        committee_eval2,
    };
    let _ = crate::pq_stark::verify_pq_stark_range_onchain(
        &pub_in,
        &out[PQ_STARK_BUF_HEADER..],
        start_q,
        end_q,
    )?;
    let mut mask = u16::from_le_bytes(out[79..81].try_into().unwrap());
    for q in start_q..end_q {
        mask |= 1u16 << q;
    }
    out[79..81].copy_from_slice(&mask.to_le_bytes());
    Ok(())
}

/// `IX_PQ_STARK_VERIFY (62)`
/// data: `[log_k:1][total_weight:8][committee_eval1:8][committee_eval2:8]` (25 B = all queries)
///    or `[...25 B][start_q:1][end_q:1]` (27 B = final query slice, completing `verified_mask`)
/// accounts: `[crank (s,w), buf (w), registry (w), session (w), treasury (w), ...optional pq_keys]`
pub fn pq_stark_verify(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 5 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    if data.len() != 25 && data.len() != 27 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let d = Data(data);
    let log_k = data[0];
    let total_weight = d.u64(1)?;
    let committee_eval1 = d.u64(9)?;
    let committee_eval2 = d.u64(17)?;
    let slice_opt = if data.len() == 27 { Some((data[25] as usize, data[26] as usize)) } else { None };

    let (head_accs, extra_keys) = accounts.split_at_mut(5);
    let [crank, buf, registry, session, treasury] = head_accs else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    expect_signer(crank)?;
    expect_writable(crank)?;
    expect_writable(buf)?;
    expect_writable(registry)?;
    expect_writable(session)?;

    let (unit_id, hash, choice) = {
        if !buf.owned_by(&crate::ID) {
            return Err(SwarmGovError::InvalidAccount.into());
        }
        let raw = buf.try_borrow()?;
        if raw.len() < PQ_STARK_BUF_HEADER || raw[0] != DISC_PQ_STARK_BUF || raw[1] != crate::state::LAYOUT_VERSION {
            return Err(SwarmGovError::InvalidAccount.into());
        }
        if &raw[2..34] != crank.address().as_ref() {
            return Err(SwarmGovError::InvalidAccount.into());
        }
        let unit_id = u64::from_le_bytes(raw[34..42].try_into().unwrap());
        let hash: [u8; 32] = raw[42..74].try_into().unwrap();
        let choice = raw[74];
        let total_len = u32::from_le_bytes(raw[75..79].try_into().unwrap()) as usize;
        let prev_mask = u16::from_le_bytes(raw[79..81].try_into().unwrap());
        if raw.len() != PQ_STARK_BUF_HEADER + total_len {
            return Err(ProgramError::InvalidInstructionData);
        }

        let pub_in = crate::pq_stark::PqStarkPublic {
            proposal_hash: hash,
            unit_id,
            choice,
            log_k,
            total_weight,
            committee_eval1,
            committee_eval2,
        };
        let proof = &raw[PQ_STARK_BUF_HEADER..];
        let num_queries = *proof.get(9).ok_or(SwarmGovError::BadPqSignature)? as usize;
        let (start_q, end_q) = slice_opt.unwrap_or((0, num_queries));
        let (alpha1, alpha2) =
            crate::pq_stark::verify_pq_stark_range_onchain(&pub_in, proof, start_q, end_q)?;
        let mut full_mask = prev_mask;
        for q in start_q..end_q {
            full_mask |= 1u16 << q;
        }
        let required_mask = ((1u32 << num_queries) - 1) as u16;
        if full_mask != required_mask {
            return Err(SwarmGovError::BadPqSignature.into());
        }

        // When explicit voter PqKey accounts are supplied, verify their registered PQ roots
        // match the STARK's post-commitment RAP evaluations `(committee_eval1, committee_eval2)`.
        if !extra_keys.is_empty() {
            let k_slots = 1usize << (log_k as usize);
            if extra_keys.len() > k_slots {
                return Err(ProgramError::InvalidInstructionData);
            }
            let unit_le = unit_id.to_le_bytes();
            let (mut e1, mut e2) = (0u64, 0u64);
            for acc in extra_keys.iter() {
                let pk = PqKey::read(acc)?;
                if pk.unit_id != unit_id {
                    return Err(SwarmGovError::UnitMismatch.into());
                }
                expect_pda(acc, &[b"pqkey", &unit_le, &pk.holder], pk.bump)?;
                let pk0 = u64::from_le_bytes(pk.root[0..8].try_into().unwrap()) % crate::pq_stark::GOLDILOCKS_P;
                let pk1 = u64::from_le_bytes(pk.root[8..16].try_into().unwrap()) % crate::pq_stark::GOLDILOCKS_P;
                e1 = crate::pq_stark::g_add(crate::pq_stark::g_mul(e1, alpha1), pk0);
                e2 = crate::pq_stark::g_add(crate::pq_stark::g_mul(e2, alpha2), pk1);
            }
            let (pad0, pad1) = (crate::pq_stark::PAD_PK0, crate::pq_stark::PAD_PK1);
            for _ in extra_keys.len()..k_slots {
                e1 = crate::pq_stark::g_add(crate::pq_stark::g_mul(e1, alpha1), pad0);
                e2 = crate::pq_stark::g_add(crate::pq_stark::g_mul(e2, alpha2), pad1);
            }
            if e1 != committee_eval1 || e2 != committee_eval2 {
                return Err(SwarmGovError::BadPqSignature.into());
            }
        }
        (unit_id, hash, choice)
    };

    let mut s = super::proposal::read_session(session, &hash, unit_id)?;
    if s.terminal() {
        return Err(SwarmGovError::SessionClosed.into());
    }
    let now = Clock::get()?.slot;
    if now > s.deadline {
        return Err(SwarmGovError::SessionClosed.into());
    }
    super::read_registry(registry, unit_id)?;

    let mut any_landed = false;
    if !extra_keys.is_empty() {
        let speakers = super::proposal::speakers(session, registry)?;
        for acc in extra_keys.iter() {
            let pk = PqKey::read(acc)?;
            if super::proposal::land(&mut s, session, registry, &pk.holder, choice, now, speakers)? {
                any_landed = true;
            }
        }
        s.write(session)?;
        if any_landed {
            super::tip(registry, treasury, crank, unit_id, &hash, now)?;
        }
    }

    // Emit structured on-chain PQ-STARK receipt + refund 100% of buffer rent to `crank`
    crate::util::receipt(
        RECEIPT_PQ_STARK,
        unit_id,
        &hash,
        crank.address().as_array(),
        &[0u8; 32],
        total_weight,
        choice,
    );
    crate::util::close_to(buf, crank)
}

// ---- On-Chain SwarmClock Chained `0x53` RATUM Lineage Anchor (tag 64) ----

pub const DISC_LINEAGE: u8 = 30;
pub const LINEAGE_SIZE: usize = 2 + 8 + 8 + 32 + 32 + 1; // 83 bytes
pub const RECEIPT_LINEAGE: u8 = 10;

/// Return `true` iff `proposal` carries a chained 90-byte SwarmClock `CLASS_SIGNAL + 0x53` payload.
pub(crate) fn is_chained_swarmclock_0x53(proposal: &AccountView, p: &crate::state::Proposal) -> Result<bool, ProgramError> {
    if p.class_of() != crate::CLASS_SIGNAL || (p.payload_len as usize) < 90 {
        return Ok(false);
    }
    let raw = proposal.try_borrow()?;
    let off = crate::state::Proposal::OFF_PAYLOAD;
    Ok(raw.len() >= off + 90 && raw[off] == crate::CLASS_SIGNAL && raw[off + 1] == crate::SIGNAL_SWARMCLOCK)
}

/// Atomically verify `prev_ratum_hash` against the unit's `SwarmClockLineage` PDA (`[b"lineage", &unit_le]`)
/// and advance `(height, last_ratum_hash, last_book_root)`. Rejects forks with `SwarmGovError::LineageFork`.
pub(crate) fn advance_lineage(
    payer: &AccountView,
    proposal: &AccountView,
    lineage: &mut AccountView,
    hash: &[u8; 32],
    unit_id: u64,
    plen: usize,
) -> ProgramResult {
    expect_writable(lineage)?;
    if plen < 90 {
        return Err(SwarmGovError::BadPayload.into());
    }
    let (cls_b, kind_b, book_root, prev_ratum) = {
        let raw = proposal.try_borrow()?;
        let pl = &raw[crate::state::Proposal::OFF_PAYLOAD..crate::state::Proposal::OFF_PAYLOAD + plen];
        let mut br = [0u8; 32];
        br.copy_from_slice(&pl[26..58]);
        let mut pr = [0u8; 32];
        pr.copy_from_slice(&pl[58..90]);
        (pl[0], pl[1], br, pr)
    };
    if cls_b != crate::CLASS_SIGNAL || kind_b != crate::SIGNAL_SWARMCLOCK {
        return Err(SwarmGovError::BadPayload.into());
    }

    let unit_le = unit_id.to_le_bytes();
    let seeds: [&[u8]; 2] = [b"lineage", &unit_le];
    let (height, bump) = if lineage.data_len() == 0 {
        if prev_ratum != [0u8; 32] {
            return Err(SwarmGovError::LineageFork.into());
        }
        let bump = find_and_expect_pda(lineage, &seeds)?;
        create_pda(payer, lineage, LINEAGE_SIZE, &seeds, bump)?;
        (1u64, bump)
    } else {
        if !lineage.owned_by(&crate::ID) {
            return Err(SwarmGovError::InvalidAccount.into());
        }
        let (cur_height, cur_head, bump) = {
            let raw = lineage.try_borrow()?;
            if raw.len() != LINEAGE_SIZE
                || raw[0] != DISC_LINEAGE
                || raw[1] != crate::state::LAYOUT_VERSION
            {
                return Err(SwarmGovError::InvalidAccount.into());
            }
            let stored_u = u64::from_le_bytes(raw[2..10].try_into().unwrap());
            if stored_u != unit_id {
                return Err(SwarmGovError::UnitMismatch.into());
            }
            let cur_height = u64::from_le_bytes(raw[10..18].try_into().unwrap());
            let mut cur_head = [0u8; 32];
            cur_head.copy_from_slice(&raw[18..50]);
            (cur_height, cur_head, raw[82])
        };
        expect_pda(lineage, &seeds, bump)?;
        if prev_ratum != cur_head {
            return Err(SwarmGovError::LineageFork.into());
        }
        let next = cur_height.checked_add(1).ok_or(SwarmGovError::MathOverflow)?;
        (next, bump)
    };

    let mut out = lineage.try_borrow_mut()?;
    out[0] = DISC_LINEAGE;
    out[1] = crate::state::LAYOUT_VERSION;
    out[2..10].copy_from_slice(&unit_le);
    out[10..18].copy_from_slice(&height.to_le_bytes());
    out[18..50].copy_from_slice(hash);
    out[50..82].copy_from_slice(&book_root);
    out[82] = bump;
    drop(out);

    crate::util::receipt(
        RECEIPT_LINEAGE,
        unit_id,
        hash,
        &prev_ratum,
        &book_root,
        height,
        crate::STATE_PASSED,
    );
    Ok(())
}

/// `IX_ANCHOR_LINEAGE (64)`
/// data: `[hash:32][unit_id:8]` (40 bytes)
/// accounts: `[payer (s,w), proposal, session, lineage (w), system]`
/// Enforces on Solana L1 that a sealed `RATUM` `CLASS_SIGNAL + 0x53` SwarmClock checkpoint chains
/// strictly onto the unit's `SwarmClockLineage` PDA (`[b"lineage", &unit_le]`): genesis requires
/// `prev_ratum_hash == [0; 32]`; every subsequent checkpoint requires `prev_ratum_hash == last_ratum_hash`,
/// rejecting unauthorized forks on-chain with `SwarmGovError::LineageFork` (`Custom: 80`).
pub fn anchor_lineage(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [payer, proposal, session, lineage, _system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let d = Data(data);
    d.expect_len(40)?;
    let hash = d.h32(0)?;
    let unit_id = d.u64(32)?;
    expect_signer(payer)?;

    let p = crate::state::Proposal::read(proposal)?;
    if p.hash != hash {
        return Err(SwarmGovError::InvalidAccount.into());
    }
    expect_pda(proposal, &[b"proposal", &hash], p.bump)?;
    let s = super::proposal::read_session(session, &hash, unit_id)?;
    if s.state != crate::STATE_PASSED {
        return Err(SwarmGovError::SessionOpen.into());
    }
    advance_lineage(payer, proposal, lineage, &hash, unit_id, p.payload_len as usize)
}

// ---- On-Chain Release `0x52` (`SIGNAL_RELEASE`) Anti-Rollback Lineage Anchor (tag 65) ----

pub const DISC_RELEASE_LINEAGE: u8 = 31;
pub const RELEASE_LINEAGE_SIZE: usize = 2 + 8 + 8 + 32 + 32 + 8 + 1; // 91 bytes
pub const RECEIPT_RELEASE_LINEAGE: u8 = 11;

/// Returns true iff `proposal` carries a `CLASS_SIGNAL + SIGNAL_RELEASE (0x52)` commit payload (22 or 34 bytes).
pub fn is_release_0x52(proposal: &AccountView, p: &crate::state::Proposal) -> Result<bool, ProgramError> {
    let plen = p.payload_len as usize;
    if p.class_of() != crate::CLASS_SIGNAL || (plen != 22 && plen != 34) {
        return Ok(false);
    }
    let raw = proposal.try_borrow()?;
    let off = crate::state::Proposal::OFF_PAYLOAD;
    if raw.len() < off + plen {
        return Ok(false);
    }
    Ok(raw[off] == crate::CLASS_SIGNAL && raw[off + 1] == crate::SIGNAL_RELEASE)
}

/// Core `0x52` `ReleaseLineage` anti-rollback advance used both atomically inside `IX_SEAL (21)`
/// (before `STATE_PASSED` commits) and by standalone `IX_ANCHOR_RELEASE_LINEAGE (65)`.
#[allow(clippy::too_many_arguments)]
pub fn advance_release_lineage(
    payer: &AccountView,
    proposal: &AccountView,
    release_lineage: &mut AccountView,
    hash: &[u8; 32],
    unit_id: u64,
    opened: u64,
    plen: usize,
    expected_prev: Option<[u8; 32]>,
) -> ProgramResult {
    expect_writable(release_lineage)?;
    if plen != 22 && plen != 34 {
        return Err(SwarmGovError::BadPayload.into());
    }
    let (cls_b, kind_b, commit_32) = {
        let raw = proposal.try_borrow()?;
        let pl = &raw[crate::state::Proposal::OFF_PAYLOAD..crate::state::Proposal::OFF_PAYLOAD + plen];
        let mut c32 = [0u8; 32];
        c32[..plen - 2].copy_from_slice(&pl[2..plen]);
        (pl[0], pl[1], c32)
    };
    if cls_b != crate::CLASS_SIGNAL || kind_b != crate::SIGNAL_RELEASE {
        return Err(SwarmGovError::BadPayload.into());
    }

    let unit_le = unit_id.to_le_bytes();
    let seeds: [&[u8]; 2] = [b"release_lineage", &unit_le];
    let (height, prev_head, bump) = if release_lineage.data_len() == 0 {
        if let Some(exp) = expected_prev {
            if exp != [0u8; 32] {
                return Err(SwarmGovError::LineageFork.into());
            }
        }
        let bump = find_and_expect_pda(release_lineage, &seeds)?;
        create_pda(payer, release_lineage, RELEASE_LINEAGE_SIZE, &seeds, bump)?;
        (1u64, [0u8; 32], bump)
    } else {
        if !release_lineage.owned_by(&crate::ID) {
            return Err(SwarmGovError::InvalidAccount.into());
        }
        let (cur_height, cur_head, cur_commit, cur_opened, bump) = {
            let raw = release_lineage.try_borrow()?;
            if raw.len() != RELEASE_LINEAGE_SIZE
                || raw[0] != DISC_RELEASE_LINEAGE
                || raw[1] != crate::state::LAYOUT_VERSION
            {
                return Err(SwarmGovError::InvalidAccount.into());
            }
            let stored_u = u64::from_le_bytes(raw[2..10].try_into().unwrap());
            if stored_u != unit_id {
                return Err(SwarmGovError::UnitMismatch.into());
            }
            let cur_height = u64::from_le_bytes(raw[10..18].try_into().unwrap());
            let mut cur_head = [0u8; 32];
            cur_head.copy_from_slice(&raw[18..50]);
            let mut cur_commit = [0u8; 32];
            cur_commit.copy_from_slice(&raw[50..82]);
            let cur_opened = u64::from_le_bytes(raw[82..90].try_into().unwrap());
            (cur_height, cur_head, cur_commit, cur_opened, raw[90])
        };
        expect_pda(release_lineage, &seeds, bump)?;
        if expected_prev.is_some_and(|exp| exp != cur_head)
            || *hash == cur_head
            || commit_32 == cur_commit
            || opened <= cur_opened
        {
            return Err(SwarmGovError::LineageFork.into());
        }
        let next = cur_height.checked_add(1).ok_or(SwarmGovError::MathOverflow)?;
        (next, cur_head, bump)
    };

    let mut out = release_lineage.try_borrow_mut()?;
    out[0] = DISC_RELEASE_LINEAGE;
    out[1] = crate::state::LAYOUT_VERSION;
    out[2..10].copy_from_slice(&unit_le);
    out[10..18].copy_from_slice(&height.to_le_bytes());
    out[18..50].copy_from_slice(hash);
    out[50..82].copy_from_slice(&commit_32);
    out[82..90].copy_from_slice(&opened.to_le_bytes());
    out[90] = bump;
    drop(out);

    crate::util::receipt(
        RECEIPT_RELEASE_LINEAGE,
        unit_id,
        hash,
        &prev_head,
        &commit_32,
        height,
        crate::STATE_PASSED,
    );
    Ok(())
}

/// `IX_ANCHOR_RELEASE_LINEAGE (65)`
/// data: `[hash:32][unit_id:8][expected_prev_ratum:32]` (72 bytes)
/// accounts: `[payer (s,w), proposal, session, release_lineage (w), system]`
/// Anchors a sealed `RATUM` `CLASS_SIGNAL + 0x52` (`SIGNAL_RELEASE`) release commit onto the
/// unit's `ReleaseLineage` PDA (`[b"release_lineage", &unit_le]`), rejecting stale/forked
/// `expected_prev_ratum` or rollback/duplicate commits on-chain with `SwarmGovError::LineageFork` (`Custom: 80`).
pub fn anchor_release_lineage(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [payer, proposal, session, release_lineage, _system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let d = Data(data);
    d.expect_len(72)?;
    let hash = d.h32(0)?;
    let unit_id = d.u64(32)?;
    let expected_prev = d.h32(40)?;
    expect_signer(payer)?;

    let p = crate::state::Proposal::read(proposal)?;
    if p.hash != hash {
        return Err(SwarmGovError::InvalidAccount.into());
    }
    expect_pda(proposal, &[b"proposal", &hash], p.bump)?;
    let s = super::proposal::read_session(session, &hash, unit_id)?;
    if s.state != crate::STATE_PASSED {
        return Err(SwarmGovError::SessionOpen.into());
    }
    advance_release_lineage(
        payer,
        proposal,
        release_lineage,
        &hash,
        unit_id,
        p.opened,
        p.payload_len as usize,
        Some(expected_prev),
    )
}
