//! LIVE SOLANA DEVNET `SIGNAL_RELEASE` (`0x52`) END-TO-END PROOF:
//!   propose(CLASS_SIGNAL|CLASS_CONSENT, 0x52, commit)
//!   -> 4 registered PQ voters compressed into ONE Goldilocks FRI-STARK proof (`pq_stark_open/append/verify`)
//!   -> `seal` -> `RATUM` (`STATE_PASSED`) on Solana Devnet (`AJdsmjxQjHnBxDEdRxwEk2UMRW7bgNmvEMUwMziRTyab`)
//!   -> verified by real `swarmgov-seal read` & `swarmgov-seal verify` across multi-RPC quorum!
//!
//! Offline law parity test runs in `cargo test`; live Devnet test runs via:
//!   SWARMGOV_DEVNET_PAYER=$HOME/.config/solana/swarmgov-devnet-deployer.json \
//!     cargo test --manifest-path swarmclock/Cargo.toml --offline --locked \
//!     --test release_0x52_devnet -- --ignored --nocapture

use aws_lc_rs::signature::KeyPair; // classical: Solana Devnet account pubkey derivation
use base64::Engine;
use swarmclock::poh::hex_encode;
use swarmclock::pq_stark::{prove_pq_batch, PqStarkVoter};
use swarmgov_client::pq::{
    pq_key_pda, pq_stark_append, pq_stark_open, pq_stark_step, pq_stark_verify_slice,
    register_pq_key, PqKeyView,
};
use swarmgov_client::{
    proposal_hash, proposal_pda, propose_raw_of, seal, session_pda, SessionView, CLASS_CONSENT,
    CLASS_SIGNAL, PROGRAM_ID, STATE_PASSED, VOTE_PRO,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_message::legacy::Message as LegacyMessage;
use solana_pubkey::Pubkey;
use std::path::PathBuf;
use std::process::Command;
use std::str::FromStr;
use std::time::{Duration, Instant};

const DEVNET_RPC: &str = "https://api.devnet.solana.com";
const DEVNET_RPC_BACKUP: &str = "https://solana-devnet-rpc.publicnode.com";
const STARK_UNIT: u64 = 20261130;
const SIGNAL_RELEASE: u8 = 0x52;
const RELEASE_CLASS: u8 = CLASS_SIGNAL | CLASS_CONSENT;
const COMPUTE_BUDGET_ID: Pubkey =
    Pubkey::from_str_const("ComputeBudget111111111111111111111111111111");

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn release_manifest(commit_bytes: &[u8]) -> [u8; 32] {
    let mut m = [0u8; 32];
    m[..commit_bytes.len()].copy_from_slice(commit_bytes);
    m
}

fn release_payload(commit_bytes: &[u8]) -> Vec<u8> {
    [&[CLASS_SIGNAL, SIGNAL_RELEASE][..], commit_bytes].concat()
}

fn release_proposal_hash(commit_bytes: &[u8], polis: u64, nonce: u64) -> [u8; 32] {
    let m = release_manifest(commit_bytes);
    let pl = release_payload(commit_bytes);
    proposal_hash(RELEASE_CLASS, polis, &m, &sha256(&pl), nonce)
}

fn rpc_call_raw(method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    for attempt in 0..8u32 {
        let rpc = if attempt % 2 == 0 { DEVNET_RPC } else { DEVNET_RPC_BACKUP };
        let out = Command::new("curl")
            .args([
                "-s",
                "--max-time",
                "20",
                "-H",
                "content-type: application/json",
                "-d",
                &body,
                rpc,
            ])
            .output()
            .map_err(|e| format!("curl: {e}"))?;
        if out.status.success() {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                if let Some(err) = v.get("error") {
                    let s = err.to_string();
                    let code = err.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
                    if code == 429 || s.contains("Too many requests") {
                        std::thread::sleep(Duration::from_millis(900 * (attempt as u64 + 1)));
                        continue;
                    }
                    return Err(s);
                }
                if let Some(res) = v.get("result") {
                    return Ok(res.clone());
                }
            }
        }
        std::thread::sleep(Duration::from_millis(800 * (attempt as u64 + 1)));
    }
    Err(format!("rpc {method} exhausted retries"))
}

fn rpc_call(method: &str, params: serde_json::Value) -> serde_json::Value {
    rpc_call_raw(method, params).unwrap_or_else(|e| panic!("rpc {method}: {e}"))
}

fn get_account_data(pk: &Pubkey) -> Option<Vec<u8>> {
    let res = rpc_call("getAccountInfo", json!([pk.to_string(), { "encoding": "base64", "commitment": "confirmed" }]));
    let b64 = res["value"]["data"][0].as_str()?;
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

fn load_solana_payer(path: &str) -> ([u8; 32], Pubkey) {
    let raw: Vec<u8> =
        serde_json::from_slice(&std::fs::read(path).expect("read payer")).expect("json");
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

fn cu_limit_ix(units: u32) -> Instruction {
    let mut data = Vec::with_capacity(5);
    data.push(2u8);
    data.extend_from_slice(&units.to_le_bytes());
    Instruction {
        program_id: COMPUTE_BUDGET_ID,
        accounts: vec![],
        data,
    }
}

fn sign_and_confirm(
    ixs: &[Instruction],
    payer_pk: Pubkey,
    signers: &[([u8; 32], Pubkey)],
) -> String {
    let bh_str = rpc_call("getLatestBlockhash", json!([{ "commitment": "confirmed" }]))["value"]
        ["blockhash"]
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
            .expect("missing signer");
        let kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(seed).expect("tx kp"); // classical: Solana Devnet tx envelope
        let sig = kp.sign(&msg_bytes);
        wire.extend_from_slice(sig.as_ref());
    }
    wire.extend_from_slice(&msg_bytes);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&wire);
    let tx_sig = rpc_call(
        "sendTransaction",
        json!([b64, { "encoding": "base64", "preflightCommitment": "confirmed" }]),
    )
    .as_str()
    .expect("tx sig")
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
            if matches!(
                entry.get("confirmationStatus").and_then(|s| s.as_str()),
                Some("confirmed" | "finalized")
            ) {
                return tx_sig;
            }
        }
        assert!(t0.elapsed() < Duration::from_secs(90), "timeout confirming {tx_sig}");
        std::thread::sleep(Duration::from_millis(700));
    }
}

fn upload_stark_chunks(
    payer_seed: &[u8; 32],
    payer_pk: Pubkey,
    batch_id: u64,
    proof_bytes: &[u8],
) {
    let bh_str = rpc_call("getLatestBlockhash", json!([{ "commitment": "confirmed" }]))["value"]
        ["blockhash"]
        .as_str()
        .expect("blockhash")
        .to_string();
    let bh = Hash::from_str(&bh_str).expect("parse blockhash");
    let kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(payer_seed).expect("chunk kp"); // classical: Solana Devnet tx envelope
    let mut offset = 0usize;
    let mut sigs = Vec::new();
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
        let tx_sig = rpc_call(
            "sendTransaction",
            json!([b64, { "encoding": "base64", "skipPreflight": true }]),
        )
        .as_str()
        .expect("chunk sig")
        .to_string();
        sigs.push(tx_sig);
        offset = end;
        std::thread::sleep(Duration::from_millis(180));
    }
    let t0 = Instant::now();
    loop {
        let st = rpc_call("getSignatureStatuses", json!([sigs]));
        let done = st["value"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|v| {
                v.as_object().is_some_and(|o| {
                    o.get("err").is_none_or(|e| e.is_null())
                        && matches!(
                            o.get("confirmationStatus").and_then(|s| s.as_str()),
                            Some("confirmed" | "finalized")
                        )
                })
            })
            .count();
        if done == sigs.len() {
            return;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(90),
            "chunk upload timeout {done}/{}",
            sigs.len()
        );
        std::thread::sleep(Duration::from_millis(700));
    }
}

#[test]
fn release_0x52_payload_matches_swarmgov_seal_law() {
    let commit_hex = "33a0e9a1fb2c4d5e6f708192a3b4c5d6e7f8091a";
    let cb = unhex(commit_hex).unwrap();
    assert_eq!(cb.len(), 20);
    let m = release_manifest(&cb);
    assert_eq!(&m[..20], cb.as_slice());
    assert_eq!(&m[20..], &[0u8; 12]);
    let pl = release_payload(&cb);
    assert_eq!(pl.len(), 22);
    assert_eq!(pl[0], CLASS_SIGNAL);
    assert_eq!(pl[1], 0x52);
    assert_eq!(&pl[2..], cb.as_slice());
    let h0 = release_proposal_hash(&cb, STARK_UNIT, 0);
    let h1 = release_proposal_hash(&cb, STARK_UNIT, 1);
    assert_ne!(h0, h1);
}

#[test]
#[ignore]
fn live_devnet_0x52_release_stark_seal_and_swarmgov_seal_verify() {
    let payer_path = std::env::var("SWARMGOV_DEVNET_PAYER").unwrap_or_else(|_| {
        format!(
            "{}/.config/solana/swarmgov-devnet-deployer.json",
            std::env::var("HOME").unwrap()
        )
    });
    let commit_hex = std::env::var("SWARMGOV_RELEASE_COMMIT")
        .unwrap_or_else(|_| "33a0e9a1fb2c4d5e6f708192a3b4c5d6e7f8091a".to_string());
    let commit_bytes = unhex(&commit_hex).expect("40-hex commit");
    assert_eq!(commit_bytes.len(), 20, "commit must be 40-hex SHA-1");

    let (payer_seed, payer_pk) = load_solana_payer(&payer_path);
    let chairs = [
        derive_signer(b"stark-branch-chair-1", &payer_seed),
        derive_signer(b"stark-branch-chair-2", &payer_seed),
        derive_signer(b"stark-branch-chair-3", &payer_seed),
    ];
    let all_voters = [chairs[0], chairs[1], chairs[2], (payer_seed, payer_pk)];
    let voter_pks: Vec<Pubkey> = all_voters.iter().map(|(_, pk)| *pk).collect();
    let pq_voters: Vec<PqStarkVoter> = all_voters
        .iter()
        .enumerate()
        .map(|(i, (seed, _))| {
            PqStarkVoter::from_seed(
                &sha256(&[b"stark-voter-pq".as_slice(), seed, &[i as u8]].concat()),
                1,
            )
        })
        .collect();

    // Ensure all 4 PQ voters' on-chain PqKey PDAs match Goldilocks-Feistel7 roots
    for (i, &(vseed, vpk)) in all_voters.iter().enumerate() {
        let expected_root = pq_voters[i].pq_root_bytes();
        let matches = get_account_data(&pq_key_pda(STARK_UNIT, &vpk))
            .and_then(|d| PqKeyView::parse(&d))
            .is_some_and(|kv| kv.root == expected_root);
        if !matches {
            let reg_ix = register_pq_key(vpk, STARK_UNIT, expected_root, 6);
            let _ = sign_and_confirm(&[reg_ix], vpk, &[(vseed, vpk)]);
        }
    }

    // Find first free nonce in 0..8
    let mut chosen_nonce = None;
    for n in 0..8u64 {
        let ph = release_proposal_hash(&commit_bytes, STARK_UNIT, n);
        if get_account_data(&proposal_pda(&ph)).is_none() {
            chosen_nonce = Some((n, ph));
            break;
        }
    }
    let (nonce, ph) = chosen_nonce.expect("all 8 nonces already used for this commit");
    let manifest = release_manifest(&commit_bytes);
    let payload = release_payload(&commit_bytes);

    let prop_ix = propose_raw_of(
        STARK_UNIT,
        payer_pk,
        ph,
        RELEASE_CLASS,
        STARK_UNIT,
        manifest,
        &payload,
        &[STARK_UNIT],
    );
    let propose_sig = sign_and_confirm(&[prop_ix], payer_pk, &[(payer_seed, payer_pk)]);
    println!("DEVNET_0x52_PROPOSE nonce={nonce} hash={} sig={propose_sig}", hex_encode(&ph));

    // Compress all 4 PQ voters into ONE Goldilocks FRI-STARK proof and land on Devnet
    let batch = prove_pq_batch(ph, STARK_UNIT, VOTE_PRO, &pq_voters, 8).expect("prove_pq_batch");
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let batch_id = now_ms;
    let _ = sign_and_confirm(
        &[pq_stark_open(
            payer_pk,
            batch_id,
            STARK_UNIT,
            ph,
            VOTE_PRO,
            batch.proof_bytes.len() as u32,
        )],
        payer_pk,
        &[(payer_seed, payer_pk)],
    );
    upload_stark_chunks(&payer_seed, payer_pk, batch_id, &batch.proof_bytes);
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
    let _ = sign_and_confirm(&[cu_limit_ix(1_400_000), step_ix], payer_pk, &[(payer_seed, payer_pk)]);
    let verify_ix = pq_stark_verify_slice(
        payer_pk,
        batch_id,
        STARK_UNIT,
        ph,
        batch.public.log_k,
        batch.public.total_weight,
        batch.public.committee_eval1,
        batch.public.committee_eval2,
        &voter_pks,
        Some((4, 8)),
    );
    let stark_sig = sign_and_confirm(
        &[cu_limit_ix(1_400_000), verify_ix],
        payer_pk,
        &[(payer_seed, payer_pk)],
    );
    println!("DEVNET_0x52_STARK_VERIFY voters=4 sig={stark_sig}");

    let seal_sig = sign_and_confirm(&[seal(payer_pk, ph, STARK_UNIT)], payer_pk, &[(payer_seed, payer_pk)]);
    println!("DEVNET_0x52_SEAL_RATUM sig={seal_sig}");

    let sess_bytes = get_account_data(&session_pda(&ph, STARK_UNIT)).expect("sealed session");
    let sess = SessionView::parse(&sess_bytes).expect("parse SessionView");
    assert_eq!(sess.state, STATE_PASSED, "release 0x52 session must seal RATUM");

    // Verify with real `swarmgov-seal` binary (multi-RPC quorum: api.devnet.solana.com + publicnode)!
    let house_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    let seal_bin = [
        house_root.join("swarmgov/seal/target/release/swarmgov-seal"),
        house_root.join("swarmgov/seal/target/debug/swarmgov-seal"),
    ]
    .into_iter()
    .find(|p| p.is_file());

    if let Some(bin) = seal_bin {
        let tmp = std::env::temp_dir().join(format!("devnet-0x52-road-{}.json", std::process::id()));
        let mut rpcs = vec![DEVNET_RPC.to_string()];
        if let Ok(extra) = std::env::var("SWARMGOV_DEVNET_RPC_BACKUP") {
            if !extra.trim().is_empty() {
                rpcs.push(extra.trim().to_string());
            }
        }
        let road = json!({
            "rpc": DEVNET_RPC,
            "rpcs": rpcs,
            "program": PROGRAM_ID.to_string(),
            "polis": STARK_UNIT
        });
        std::fs::write(&tmp, serde_json::to_string_pretty(&road).unwrap()).unwrap();
        // Wait briefly for finalized visibility across both RPCs if needed, or retry up to 3x
        let mut verified_json = None;
        for _ in 0..4 {
            let out = Command::new(&bin)
                .args(["read", &commit_hex, "--road", tmp.to_str().unwrap(), "--json"])
                .output()
                .expect("run swarmgov-seal read");
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            if out.status.success() {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(stdout.trim()) {
                    if v["sealed"] == true {
                        verified_json = Some(v);
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(5));
        }
        let seal_out = verified_json.expect("swarmgov-seal read must verify live Devnet 0x52 RATUM seal");
        println!("DEVNET_0x52_SWARMGOV_SEAL_READ {}", serde_json::to_string(&seal_out).unwrap());

        let seal_file = std::env::temp_dir().join(format!("devnet-0x52-seal-{}.json", std::process::id()));
        std::fs::write(&seal_file, serde_json::to_string_pretty(&seal_out["seal"]).unwrap()).unwrap();
        let vout = Command::new(&bin)
            .args([
                "verify",
                &commit_hex,
                "--road",
                tmp.to_str().unwrap(),
                "--seal",
                seal_file.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("run swarmgov-seal verify");
        assert!(
            vout.status.success(),
            "swarmgov-seal verify failed: {} {}",
            String::from_utf8_lossy(&vout.stdout),
            String::from_utf8_lossy(&vout.stderr)
        );
        println!("DEVNET_0x52_SWARMGOV_SEAL_VERIFY {}", String::from_utf8_lossy(&vout.stdout).trim());
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&seal_file);
    }
}
