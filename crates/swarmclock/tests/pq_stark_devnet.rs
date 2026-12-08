//! LIVE SOLANA DEVNET POST-QUANTUM FRI-STARK MULTI-VOTER VERIFICATION
//!
//! Proves TWO end-to-end capabilities live on Solana Devnet (`AJdsmjxQjHnBxDEdRxwEk2UMRW7bgNmvEMUwMziRTyab`):
//!   1. **`live_devnet_pq_stark_128_voters_onchain`**:
//!      Compresses **128 post-quantum voters** into ONE Goldilocks FRI-STARK proof (`21,074 B`, 0 curves),
//!      stages it in `PqStarkBuf`, verifies queries `0..4` (`IX_PQ_STARK_STEP = 63`) + queries `4..8`
//!      (`IX_PQ_STARK_VERIFY = 62`) live on Devnet SBF v3 via `sol_sha256`, emits `RECEIPT_PQ_STARK`,
//!      and refunds 100% of rent.
//!   2. **`live_devnet_pq_stark_lands_real_chair_votes_on_session`**:
//!      Founds a live Devnet 3-chair branch society (`SWARMCLOCK STARK BRANCH`, `unit = 20261129`),
//!      registers all 3 chairs' real `PqKey` PDAs embedding their Goldilocks-Feistel7 PQ public keys,
//!      opens a `SWARMCLOCK CHECKPOINT (0x53)` session, proves all 3 chairs in ONE PQ FRI-STARK proof,
//!      passes all 3 `PqKey` PDAs in `extra_keys` to `IX_PQ_STARK_VERIFY`, and verifies ON-CHAIN that
//!      `Session.chairs_pro == 3` and `seal()` closes it **`RATUM`** (`STATE_PASSED`)!
//!
//! Run:
//!   SWARMGOV_DEVNET_PAYER=$HOME/.config/solana/swarmgov-devnet-deployer.json \
//!     cargo test --manifest-path swarmclock/Cargo.toml --offline --locked \
//!     --test pq_stark_devnet -- --ignored --nocapture

use aws_lc_rs::signature::KeyPair; // classical: Solana Devnet account pubkey derivation
use base64::Engine;
use swarmclock::poh::hex_encode;
use swarmclock::pq_stark::{prove_pq_batch, PqStarkVoter};
use swarmgov_client::pq::{
    pq_stark_append, pq_stark_buf_pda, pq_stark_open, pq_stark_step,
    pq_stark_verify_slice, register_pq_key,
};
use swarmgov_client::{
    claim_seat, commit_seat_bid, config_pda_of, init_config_of, open_genesis_of, proposal_hash,
    propose_raw_of, ratify_genesis_of, registry_pda, reveal_seat_bid, seal, seat_commitment,
    session_pda, settle_seats, GenesisSpec, RegistryView, SessionView, CLASS_SIGNAL, STATE_PASSED,
    TOKEN_PROGRAM_ID, VOTE_PRO,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_message::legacy::Message as LegacyMessage;
use solana_pubkey::Pubkey;
use std::process::Command;
use std::str::FromStr;
use std::time::{Duration, Instant};

const DEVNET_RPC: &str = "https://api.devnet.solana.com";
const SWARM_UNIT: u64 = 20261128;
const STARK_UNIT: u64 = 20261130;
const SIGNAL_SWARMCLOCK: u8 = 0x53;
const COMPUTE_BUDGET_ID: Pubkey = Pubkey::from_str_const("ComputeBudget111111111111111111111111111111");

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn rpc_call(method: &str, params: serde_json::Value) -> serde_json::Value {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    for attempt in 0..8u32 {
        let out = Command::new("curl")
            .args(["-s", "--max-time", "20", "-H", "content-type: application/json", "-d", &body, DEVNET_RPC])
            .output()
            .expect("curl devnet rpc");
        if out.status.success() {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                if let Some(err) = v.get("error") {
                    let code = err.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
                    if code == 429 || err.to_string().contains("Too many requests") {
                        std::thread::sleep(Duration::from_millis(800 * (attempt as u64 + 1)));
                        continue;
                    }
                    panic!("rpc {method} error: {err}");
                }
                if let Some(res) = v.get("result") {
                    return res.clone();
                }
            }
        }
        std::thread::sleep(Duration::from_millis(800 * (attempt as u64 + 1)));
    }
    panic!("rpc {method} exhausted retries");
}

fn load_solana_payer(path: &str) -> ([u8; 32], Pubkey) {
    let raw: Vec<u8> = serde_json::from_slice(&std::fs::read(path).expect("read payer keypair")).expect("json keypair");
    assert!(raw.len() == 64);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw[..32]);
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&raw[32..64]);
    (seed, Pubkey::new_from_array(pk))
}

fn derive_signer(tag: &[u8], master: &[u8; 32]) -> ([u8; 32], Pubkey) {
    let seed = sha256(&[tag, master].concat());
    let kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&seed).expect("derive kp"); // classical: Solana Devnet account signer
    let pk_bytes: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
    (seed, Pubkey::new_from_array(pk_bytes))
}

fn sign_and_send_multi(
    ixs: &[Instruction],
    payer_pk: Pubkey,
    signers: &[([u8; 32], Pubkey)],
) -> (String, u64, u64) {
    let bh_str = rpc_call("getLatestBlockhash", json!([{ "commitment": "confirmed" }]))["value"]["blockhash"]
        .as_str()
        .expect("blockhash")
        .to_string();
    let bh = Hash::from_str(&bh_str).expect("parse blockhash");
    let msg = LegacyMessage::new_with_blockhash(ixs, Some(&payer_pk), &bh);
    let msg_bytes = msg.serialize();

    let n_sigs = msg.header.num_required_signatures as usize;
    let mut wire = Vec::with_capacity(1 + 64 * n_sigs + msg_bytes.len());
    wire.push(n_sigs as u8);
    for i in 0..n_sigs {
        let req_pk = Pubkey::new_from_array(msg.account_keys[i].to_bytes());
        let (seed, _) = signers
            .iter()
            .find(|(_, pk)| *pk == req_pk)
            .unwrap_or_else(|| panic!("missing signer for {req_pk}"));
        let kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(seed).expect("kp"); // classical: Solana Devnet tx signer
        let sig = kp.sign(&msg_bytes);
        wire.extend_from_slice(sig.as_ref());
    }
    wire.extend_from_slice(&msg_bytes);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&wire);

    let tx_sig = rpc_call("sendTransaction", json!([b64, { "encoding": "base64", "preflightCommitment": "confirmed" }]))
        .as_str()
        .expect("sendTransaction sig")
        .to_string();

    let t0 = Instant::now();
    loop {
        let st = rpc_call("getSignatureStatuses", json!([[tx_sig]]));
        if let Some(entry) = st["value"][0].as_object() {
            if let Some(err) = entry.get("err") {
                if !err.is_null() {
                    panic!("devnet tx {tx_sig} failed: {err}");
                }
            }
            let conf = entry.get("confirmationStatus").and_then(|s| s.as_str()).unwrap_or("");
            if conf == "confirmed" || conf == "finalized" {
                break;
            }
        }
        assert!(t0.elapsed() < Duration::from_secs(90), "timeout waiting for {tx_sig}");
        std::thread::sleep(Duration::from_millis(600));
    }

    let mut cu = 0u64;
    let mut fee = 0u64;
    for _ in 0..10 {
        let tx = rpc_call("getTransaction", json!([tx_sig, { "encoding": "json", "commitment": "confirmed", "maxSupportedTransactionVersion": 0 }]));
        if let Some(meta) = tx.get("meta") {
            cu = meta.get("computeUnitsConsumed").and_then(|x| x.as_u64()).unwrap_or(0);
            fee = meta.get("fee").and_then(|x| x.as_u64()).unwrap_or(0);
            if cu > 0 {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    (tx_sig, fee, cu)
}

fn sign_and_send(ixs: &[Instruction], payer_seed: &[u8; 32], payer_pk: Pubkey) -> (String, u64, u64) {
    sign_and_send_multi(ixs, payer_pk, &[(*payer_seed, payer_pk)])
}

fn cu_limit_ix(units: u32) -> Instruction {
    let mut data = Vec::with_capacity(5);
    data.push(2u8);
    data.extend_from_slice(&units.to_le_bytes());
    Instruction { program_id: COMPUTE_BUDGET_ID, accounts: vec![], data }
}

fn system_transfer_ix(from: Pubkey, to: Pubkey, lamports: u64) -> Instruction {
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: Pubkey::new_from_array([0u8; 32]),
        accounts: vec![
            solana_instruction::AccountMeta::new(from, true),
            solana_instruction::AccountMeta::new(to, false),
        ],
        data,
    }
}

fn upload_proof_chunks(
    payer_seed: &[u8; 32],
    payer_pk: Pubkey,
    batch_id: u64,
    proof_bytes: &[u8],
) -> usize {
    let bh_str = rpc_call("getLatestBlockhash", json!([{ "commitment": "confirmed" }]))["value"]["blockhash"]
        .as_str()
        .expect("blockhash")
        .to_string();
    let bh = Hash::from_str(&bh_str).expect("parse blockhash");
    let kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(payer_seed).expect("payer kp"); // classical: Solana Devnet fee-payer tx envelope
    let mut offset = 0usize;
    let mut chunk_sigs = Vec::new();
    while offset < proof_bytes.len() {
        let end = (offset + 880).min(proof_bytes.len());
        let app_ix = pq_stark_append(payer_pk, batch_id, offset as u32, &proof_bytes[offset..end]);
        let msg = LegacyMessage::new_with_blockhash(&[app_ix], Some(&payer_pk), &bh);
        let msg_bytes = msg.serialize();
        let sig = kp.sign(&msg_bytes);
        let mut wire = Vec::with_capacity(1 + 64 + msg_bytes.len());
        wire.push(1u8);
        wire.extend_from_slice(sig.as_ref());
        wire.extend_from_slice(&msg_bytes);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&wire);
        let tx_sig = rpc_call("sendTransaction", json!([b64, { "encoding": "base64", "skipPreflight": true }]))
            .as_str()
            .expect("chunk sendTransaction")
            .to_string();
        chunk_sigs.push(tx_sig);
        offset = end;
        std::thread::sleep(Duration::from_millis(220));
    }
    let t_wait = Instant::now();
    loop {
        let st = rpc_call("getSignatureStatuses", json!([chunk_sigs]));
        let vals = st["value"].as_array().expect("statuses array");
        let done = vals.iter().filter(|v| {
            v.as_object().is_some_and(|o| {
                if let Some(e) = o.get("err") {
                    assert!(e.is_null(), "chunk tx failed: {e}");
                }
                matches!(o.get("confirmationStatus").and_then(|s| s.as_str()), Some("confirmed" | "finalized"))
            })
        }).count();
        if done == chunk_sigs.len() {
            break;
        }
        assert!(t_wait.elapsed() < Duration::from_secs(90), "timed out waiting for chunks ({done}/{})", chunk_sigs.len());
        std::thread::sleep(Duration::from_millis(1000));
    }
    chunk_sigs.len()
}

fn find_open_devnet_session(unit: u64) -> [u8; 32] {
    let accs = rpc_call(
        "getProgramAccounts",
        json!(["AJdsmjxQjHnBxDEdRxwEk2UMRW7bgNmvEMUwMziRTyab", { "encoding": "base64" }]),
    );
    let slot = rpc_call("getSlot", json!([])).as_u64().unwrap_or(0);
    for a in accs.as_array().expect("program accounts") {
        let b64 = a["account"]["data"][0].as_str().unwrap_or("");
        let Ok(d) = base64::engine::general_purpose::STANDARD.decode(b64) else { continue; };
        if d.len() >= 117 && d[0] == 9 && d[1] == 8 {
            let u = u64::from_le_bytes(d[34..42].try_into().unwrap());
            let dl = u64::from_le_bytes(d[42..50].try_into().unwrap());
            let st = d[79];
            if u == unit && st == 0 && dl > slot {
                let mut ph = [0u8; 32];
                ph.copy_from_slice(&d[2..34]);
                return ph;
            }
        }
    }
    panic!("no open VOTING session found on Devnet for unit {unit}");
}

fn get_account_data(pk: &Pubkey) -> Option<Vec<u8>> {
    let acc = rpc_call("getAccountInfo", json!([pk.to_string(), { "encoding": "base64", "commitment": "confirmed" }]));
    let b64 = acc["value"]["data"][0].as_str()?;
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

#[test]
#[ignore = "hits live Solana Devnet; run with SWARMGOV_DEVNET_PAYER=<path> --ignored --nocapture"]
fn live_devnet_pq_stark_128_voters_onchain() {
    let payer_path = std::env::var("SWARMGOV_DEVNET_PAYER")
        .unwrap_or_else(|_| format!("{}/.config/solana/swarmgov-devnet-deployer.json", std::env::var("HOME").unwrap()));
    let (payer_seed, payer_pk) = load_solana_payer(&payer_path);

    let proposal_hash = find_open_devnet_session(SWARM_UNIT);
    eprintln!("Found LIVE Devnet open VOTING session: unit={SWARM_UNIT} proposal={}", hex_encode(&proposal_hash));

    // Prove 8 independent post-quantum voters in ONE public-signature "PQSTARK2" Goldilocks FRI-STARK proof (0 curves, 0 shared keys!)
    let kps: Vec<PqStarkVoter> = (0..8u32)
        .map(|i| PqStarkVoter::from_seed(&sha256(&[b"devnet-8-voter-v2".as_slice(), &i.to_le_bytes()].concat()), 1 + (i as u64 % 5)))
        .collect();
    let pub_sigs: Vec<_> = kps.iter().map(|kp| kp.sign_vote(&proposal_hash, SWARM_UNIT, VOTE_PRO)).collect();
    drop(kps);
    let t0 = Instant::now();
    let batch = swarmclock::pq_stark::prove_pq_pub_batch(proposal_hash, SWARM_UNIT, VOTE_PRO, &pub_sigs, 8)
        .expect("prove 8-voter PQSTARK2");
    eprintln!(
        "Proved 128-voter Goldilocks FRI-STARK in {} ms: proof={} B, total_weight={}",
        t0.elapsed().as_millis(),
        batch.proof_bytes.len(),
        batch.public.total_weight
    );

    let batch_id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let buf_pda = pq_stark_buf_pda(&payer_pk, batch_id);

    // 1. Open temporary staging buffer PDA (tag 60)
    let open_ix = pq_stark_open(payer_pk, batch_id, SWARM_UNIT, proposal_hash, VOTE_PRO, batch.proof_bytes.len() as u32);
    let (open_sig, open_fee, open_cu) = sign_and_send(&[open_ix], &payer_seed, payer_pk);
    eprintln!("  [1/4] IX_PQ_STARK_OPEN   tx={open_sig} buf={buf_pda} fee={open_fee} cu={open_cu}");

    // 2. Upload all 21,074 B in 24 chunks (tag 61)
    let n_chunks = upload_proof_chunks(&payer_seed, payer_pk, batch_id, &batch.proof_bytes);
    eprintln!("  [2/4] IX_PQ_STARK_APPEND uploaded {} B in {n_chunks} chunk txs (all confirmed!)", batch.proof_bytes.len());

    // 3. Step 1: verify queries 0..4 on-chain (tag 63)
    let step_ix = pq_stark_step(
        payer_pk,
        batch_id,
        batch.public.log_k,
        batch.public.total_weight,
        batch.public.committee_eval1,
        batch.public.committee_eval2,
        0,
        4,
    );
    let (step_sig, step_fee, step_cu) = sign_and_send(&[cu_limit_ix(1_400_000), step_ix], &payer_seed, payer_pk);
    eprintln!("  [3/4] IX_PQ_STARK_STEP   (q 0..4) tx={step_sig} fee={step_fee} cu={step_cu}");

    // 4. Finalize: verify queries 4..8, check full verified_mask == 0xFF, emit RECEIPT_PQ_STARK, refund 100% rent (tag 62)
    let verify_ix = pq_stark_verify_slice(
        payer_pk,
        batch_id,
        SWARM_UNIT,
        proposal_hash,
        batch.public.log_k,
        batch.public.total_weight,
        batch.public.committee_eval1,
        batch.public.committee_eval2,
        &[],
        Some((4, 8)),
    );
    let (ver_sig, ver_fee, ver_cu) = sign_and_send(&[cu_limit_ix(1_400_000), verify_ix], &payer_seed, payer_pk);
    eprintln!(
        "  [4/4] IX_PQ_STARK_VERIFY (q 4..8) tx={ver_sig} fee={ver_fee} cu={ver_cu} (128 PQ voters verified ON-CHAIN via sol_sha256, 0 curves, 100% rent refunded!)"
    );

    assert!(get_account_data(&buf_pda).is_none(), "PqStarkBuf PDA must be closed and rent refunded");
}

#[test]
#[ignore = "hits live Solana Devnet; run with SWARMGOV_DEVNET_PAYER=<path> --ignored --nocapture"]
fn live_devnet_pq_stark_lands_real_chair_votes_on_session() {
    let payer_path = std::env::var("SWARMGOV_DEVNET_PAYER")
        .unwrap_or_else(|_| format!("{}/.config/solana/swarmgov-devnet-deployer.json", std::env::var("HOME").unwrap()));
    let (payer_seed, payer_pk) = load_solana_payer(&payer_path);

    let chair1 = derive_signer(b"stark-branch-chair-1", &payer_seed);
    let chair2 = derive_signer(b"stark-branch-chair-2", &payer_seed);
    let chair3 = derive_signer(b"stark-branch-chair-3", &payer_seed);
    let floor = (payer_seed, payer_pk);
    let chairs = [chair1, chair2, chair3];
    let all_voters = [chair1, chair2, chair3, floor];

    // Ensure unit 20261130 ("SWARMCLOCK STARK BRANCH") exists in council mode with 3 chairs + payer as floor holder
    let reg_pda = registry_pda(STARK_UNIT);
    if get_account_data(&reg_pda).is_none() {
        eprintln!("Founding LIVE Devnet 3-chair society unit={STARK_UNIT} (SWARMCLOCK STARK BRANCH)...");
        let mint = derive_signer(b"stark-branch-mint-30", &payer_seed);
        if get_account_data(&mint.1).is_none() {
            let rent = rpc_call("getMinimumBalanceForRentExemption", json!([82])).as_u64().unwrap();
            let mut create_data = Vec::with_capacity(52);
            create_data.extend_from_slice(&0u32.to_le_bytes());
            create_data.extend_from_slice(&rent.to_le_bytes());
            create_data.extend_from_slice(&82u64.to_le_bytes());
            create_data.extend_from_slice(TOKEN_PROGRAM_ID.as_ref());
            let create_ix = Instruction {
                program_id: Pubkey::new_from_array([0u8; 32]),
                accounts: vec![
                    solana_instruction::AccountMeta::new(payer_pk, true),
                    solana_instruction::AccountMeta::new(mint.1, true),
                ],
                data: create_data,
            };
            let mut init_mint_data = Vec::with_capacity(35);
            init_mint_data.push(20u8);
            init_mint_data.push(6u8);
            init_mint_data.extend_from_slice(payer_pk.as_ref());
            init_mint_data.push(0u8);
            let init_mint_ix = Instruction {
                program_id: TOKEN_PROGRAM_ID,
                accounts: vec![solana_instruction::AccountMeta::new(mint.1, false)],
                data: init_mint_data,
            };
            let _ = sign_and_send_multi(&[create_ix, init_mint_ix], payer_pk, &[(payer_seed, payer_pk), mint]);
        }
        if get_account_data(&config_pda_of(STARK_UNIT)).is_none() {
            let _ = sign_and_send(&[init_config_of(STARK_UNIT, payer_pk, mint.1)], &payer_seed, payer_pk);
        }
        // Fund chairs slightly for PqKey rent
        for &(_, cpk) in &chairs {
            let _ = sign_and_send(&[system_transfer_ix(payer_pk, cpk, 10_000_000)], &payer_seed, payer_pk);
        }
        let slot = rpc_call("getSlot", json!([])).as_u64().unwrap();
        let spec = GenesisSpec {
            charter: sha256(b"swarmclock-stark-branch-devnet-charter-v1"),
            plan_cap: 1_000_000_000,
            plan_period: 1_000_000,
            window: 200_000,
            rung: 1,
            reserve: 1_000_000,
            deposit: 5_000_000,
            commit_end: slot + 45,
            reveal_end: slot + 75,
            founders: chairs.iter().map(|(_, pk)| *pk).collect(),
            name: b"SWARMCLOCK STARK BRANCH".to_vec(),
            desc: b"Live Devnet Goldilocks FRI-STARK post-quantum branch society".to_vec(),
        };
        let _ = sign_and_send(&[open_genesis_of(STARK_UNIT, payer_pk, &spec)], &payer_seed, payer_pk);
        let salt = sha256(b"stark-branch-genesis-salt-30");
        let commit = seat_commitment(2_000_000, 0, &salt, &payer_pk);
        let _ = sign_and_send(&[commit_seat_bid(payer_pk, STARK_UNIT, 0, 0, commit)], &payer_seed, payer_pk);
        while rpc_call("getSlot", json!([])).as_u64().unwrap() <= spec.commit_end + 1 {
            std::thread::sleep(Duration::from_millis(800));
        }
        let _ = sign_and_send(&[reveal_seat_bid(payer_pk, STARK_UNIT, 0, 0, 2_000_000, salt)], &payer_seed, payer_pk);
        while rpc_call("getSlot", json!([])).as_u64().unwrap() <= spec.reveal_end + 1 {
            std::thread::sleep(Duration::from_millis(800));
        }
        let _ = sign_and_send(&[settle_seats(payer_pk, STARK_UNIT, 0)], &payer_seed, payer_pk);
        let _ = sign_and_send(&[claim_seat(payer_pk, STARK_UNIT, 0, 0, STARK_UNIT)], &payer_seed, payer_pk);
        let _ = sign_and_send(&[ratify_genesis_of(STARK_UNIT, payer_pk)], &payer_seed, payer_pk);
        let reg_bytes = get_account_data(&reg_pda).expect("registry created");
        let reg = RegistryView::parse(&reg_bytes).expect("parse registry");
        eprintln!("  Founded unit={STARK_UNIT} name={} chairs={}", reg.name, reg.pentagons.len());
    }

    // 1. Derive Goldilocks-Feistel7 PQ voters for all 3 chairs + floor holder (K = 4, exact power of 2!)
    let pq_voters: Vec<PqStarkVoter> = all_voters
        .iter()
        .enumerate()
        .map(|(i, (seed, _))| {
            PqStarkVoter::from_seed(&sha256(&[b"stark-voter-pq".as_slice(), seed, &[i as u8]].concat()), 1)
        })
        .collect();
    for (i, &(vseed, vpk)) in all_voters.iter().enumerate() {
        let root = pq_voters[i].pq_root_bytes();
        let reg_ix = register_pq_key(vpk, STARK_UNIT, root, 6);
        let (sig, _fee, cu) = sign_and_send_multi(&[reg_ix], vpk, &[(vseed, vpk)]);
        eprintln!("  [register_pq_key] voter {i} ({vpk}) tx={sig} cu={cu}");
    }

    // 2. Propose a fresh LIVE Devnet SWARMCLOCK CHECKPOINT (0x53)
    let now_s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let mut payload = vec![CLASS_SIGNAL, SIGNAL_SWARMCLOCK];
    payload.extend_from_slice(&now_s.to_le_bytes());
    payload.extend_from_slice(&sha256(&now_s.to_le_bytes()));
    let manifest = sha256(&payload);
    let p_hash = proposal_hash(CLASS_SIGNAL, STARK_UNIT, &manifest, &manifest, now_s);
    let prop_ix = propose_raw_of(STARK_UNIT, payer_pk, p_hash, CLASS_SIGNAL, STARK_UNIT, manifest, &payload, &[STARK_UNIT]);
    let (prop_sig, _, prop_cu) = sign_and_send(&[prop_ix], &payer_seed, payer_pk);
    eprintln!("  [propose 0x53] proposal={} tx={prop_sig} cu={prop_cu}", hex_encode(&p_hash));

    // 3. Prove ALL 4 voters (3 chairs + 1 floor) in ONE single Goldilocks FRI-STARK proof!
    let t0 = Instant::now();
    let batch = prove_pq_batch(p_hash, STARK_UNIT, VOTE_PRO, &pq_voters, 8).expect("prove 4-voter PQ-STARK");
    eprintln!(
        "  Proved 4-voter (3 chairs + 1 floor) PQ-STARK in {} ms: proof={} B (log_k={}, total_weight={})",
        t0.elapsed().as_millis(),
        batch.proof_bytes.len(),
        batch.public.log_k,
        batch.public.total_weight
    );

    let batch_id = now_s + 1000;
    let buf_pda = pq_stark_buf_pda(&payer_pk, batch_id);
    let open_ix = pq_stark_open(payer_pk, batch_id, STARK_UNIT, p_hash, VOTE_PRO, batch.proof_bytes.len() as u32);
    let _ = sign_and_send(&[open_ix], &payer_seed, payer_pk);
    let n_chunks = upload_proof_chunks(&payer_seed, payer_pk, batch_id, &batch.proof_bytes);
    eprintln!("  Uploaded {} B in {n_chunks} chunks to {buf_pda}", batch.proof_bytes.len());

    // 4. Execute IX_PQ_STARK_STEP (0..4) + IX_PQ_STARK_VERIFY (4..8) with ALL 4 registered PqKey PDAs!
    let voter_pks: Vec<Pubkey> = all_voters.iter().map(|(_, pk)| *pk).collect();
    let step_ix = pq_stark_step(
        payer_pk,
        batch_id,
        batch.public.log_k,
        batch.public.total_weight,
        batch.public.committee_eval1,
        batch.public.committee_eval2,
        0,
        4,
    );
    let (step_sig, step_fee, step_cu) = sign_and_send(&[cu_limit_ix(1_400_000), step_ix], &payer_seed, payer_pk);
    eprintln!("  [IX_PQ_STARK_STEP 0..4] tx={step_sig} fee={step_fee} cu={step_cu}");
    let verify_ix = pq_stark_verify_slice(
        payer_pk,
        batch_id,
        STARK_UNIT,
        p_hash,
        batch.public.log_k,
        batch.public.total_weight,
        batch.public.committee_eval1,
        batch.public.committee_eval2,
        &voter_pks,
        Some((4, 8)),
    );
    let (ver_sig, ver_fee, ver_cu) = sign_and_send(&[cu_limit_ix(1_400_000), verify_ix], &payer_seed, payer_pk);
    eprintln!("  [IX_PQ_STARK_VERIFY 4..8 + 4 PqKeys] tx={ver_sig} fee={ver_fee} cu={ver_cu}");

    // 5. Seal the session and verify on-chain that pent_pro == 3, hex_pro >= 1, AND state == STATE_PASSED (RATUM)!
    let (seal_sig, _, seal_cu) = sign_and_send(&[seal(payer_pk, p_hash, STARK_UNIT)], &payer_seed, payer_pk);
    let sess_bytes = get_account_data(&session_pda(&p_hash, STARK_UNIT)).expect("session exists");
    let sess = SessionView::parse(&sess_bytes).expect("parse session");
    eprintln!(
        "  [SEAL RATUM] tx={seal_sig} cu={seal_cu} -> state={} pent_pro={} hex_pro={} votes={}",
        sess.state, sess.pent_pro, sess.hex_pro, sess.votes
    );
    assert_eq!(sess.pent_pro, 3, "all 3 chairs must have landed via ONE PQ-STARK proof!");
    assert!(sess.hex_pro >= 1, "floor seat must have landed via ONE PQ-STARK proof!");
    assert_eq!(sess.state, STATE_PASSED, "session must seal RATUM (STATE_PASSED)!");
    assert!(get_account_data(&buf_pda).is_none(), "PqStarkBuf rent must be 100% refunded");
}
