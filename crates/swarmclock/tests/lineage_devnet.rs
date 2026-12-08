//! UNBROKEN ZERO-MESSAGE-BOARD LIVE DEVNET LINEAGE & RED-TEAM PROOF
//!
//! Proves the complete SwarmClock + Swarmgov architecture directly on Solana Devnet
//! (`AJdsmjxQjHnBxDEdRxwEk2UMRW7bgNmvEMUwMziRTyab`) with **no central message board**:
//!
//!   1. **4 Independent P2P `SwarmNode`s** speak ML-KEM-1024 QUIC (`ec/swarmclock/v1`)
//!      with ML-DSA-87 + Membrane admission and local C-4 PoH `SwarmBook`.
//!   2. **Round 1 (`cp_0` -> `RATUM`):**
//!      - Cause 0 gossips over live ML-KEM-1024 QUIC across honest peers.
//!      - Byzantine equivocation attempt (conflicting `CONTRA` after `PRO`) is caught & rejected locally by `BftRound`.
//!      - Chained `0x53` checkpoint `cp_0` (`prev_ratum_hash = 0x00..00`, `book_merkle_root_0`) proposed on Devnet.
//!      - All 4 registered PQ voters compressed into ONE Goldilocks FRI-STARK proof -> `IX_PQ_STARK_VERIFY` -> `seal` -> **`RATUM`**.
//!   3. **Round 2 (`cp_1` chained to `cp_0` -> `RATUM`):**
//!      - Cause 1 gossips over live ML-KEM-1024 QUIC, advancing `SwarmBook` to `book_merkle_root_1`.
//!      - Chained `0x53` checkpoint `cp_1` (`prev_ratum_hash = cp_0`) proposed on Devnet -> Goldilocks FRI-STARK -> **`RATUM`**.
//!   4. **Live Devnet On-Chain Red-Team #1 (Forged FRI-STARK):**
//!      - Flip 1 bit in a FRI-STARK proof and submit `IX_PQ_STARK_VERIFY` to Solana Devnet -> **REJECTED ON-CHAIN**.
//!   5. **Live Devnet On-Chain Red-Team #2 (WOTS+-128 Leaf-Reuse Replay):**
//!      - Register a fresh WOTS+-128 tree, cast leaf #0 once on Devnet (succeeds), then replay leaf #0 -> **REJECTED ON-CHAIN**.
//!   6. **Trustless Latecomer Verification (Zero Message Board!):**
//!      - An offline outsider peer receives `(BookProof, cp_1)` directly over P2P and calls
//!        `verify_claim_against_devnet`: verifies unbroken 2-hop Solana `RATUM` lineage (`cp_1 -> cp_0`) -> **`verified = true, depth = 2`**.
//!      - A lying peer hands the outsider a tampered message claiming `cp_1` -> **`verified = false`** immediately!
//!
//! Run:
//!   SWARMGOV_DEVNET_PAYER=$HOME/.config/solana/swarmgov-devnet-deployer.json \
//!     cargo test --manifest-path swarmclock/Cargo.toml --offline --locked \
//!     --test lineage_devnet -- --ignored --nocapture

use aws_lc_rs::signature::KeyPair; // classical: Solana Devnet account pubkey derivation
use base64::Engine;
use swarmclock_membrane::gate::{Gate, Verdict};
use swarmclock_membrane::lattice::{Actor, Compartments, Conf, Holds, Integ, Labels};
use swarmclock_sign::Signer;
use swarmclock::bft::{
    BftRound, Committee, QuorumRule, SignatureMode, SignedBftVote, Validator,
};
use swarmclock::envelope::{Envelope, EnvelopeKind, MemberCredential};
use swarmclock::lineage::{
    verify_claim_against_devnet, CheckpointPayload, LineageClaim,
};
use swarmclock::membrane::{SinkPolicy, SwarmMembrane};
use swarmclock::poh::{hex_encode, PohClock};
use swarmclock::pq_stark::{prove_pq_batch, PqStarkVoter};
use swarmclock::winternitz::WinternitzTree;
use swarmclock::wire::{SwarmNode, SwarmState};
use iroh::SecretKey;
use swarmgov_client::pq::{
    attest_pq, pq_stark_append, pq_stark_buf_pda, pq_stark_open, pq_stark_verify,
    register_pq_key, PqKeyTree,
};
use swarmgov_client::{
    proposal_hash, propose_raw_of, seal, session_pda, SessionView, CLASS_SIGNAL, STATE_PASSED,
    VOTE_CONTRA, VOTE_PRO,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_message::legacy::Message as LegacyMessage;
use solana_pubkey::Pubkey;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DEVNET_RPC: &str = "https://api.devnet.solana.com";
const STARK_UNIT: u64 = 20261130;
const COMPUTE_BUDGET_ID: Pubkey = Pubkey::from_str_const("ComputeBudget111111111111111111111111111111");

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn rpc_call_raw(method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    for attempt in 0..8u32 {
        let out = Command::new("curl")
            .args(["-s", "--max-time", "20", "-H", "content-type: application/json", "-d", &body, DEVNET_RPC])
            .output()
            .map_err(|e| format!("curl: {e}"))?;
        if out.status.success() {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                if let Some(err) = v.get("error") {
                    let s = err.to_string();
                    let code = err.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
                    if code == 429 || s.contains("Too many requests") {
                        std::thread::sleep(Duration::from_millis(800 * (attempt as u64 + 1)));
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

fn load_solana_payer(path: &str) -> ([u8; 32], Pubkey) {
    let raw: Vec<u8> = serde_json::from_slice(&std::fs::read(path).expect("read payer")).expect("json");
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

fn build_signed_wire(
    ixs: &[Instruction],
    payer_pk: Pubkey,
    signers: &[([u8; 32], Pubkey)],
) -> String {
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
    base64::engine::general_purpose::STANDARD.encode(&wire)
}

fn sign_and_send_multi(
    ixs: &[Instruction],
    payer_pk: Pubkey,
    signers: &[([u8; 32], Pubkey)],
) -> (String, u64) {
    let b64 = build_signed_wire(ixs, payer_pk, signers);
    let tx_sig = rpc_call("sendTransaction", json!([b64, { "encoding": "base64", "preflightCommitment": "confirmed" }]))
        .as_str()
        .expect("sig")
        .to_string();
    let t0 = Instant::now();
    loop {
        let st = rpc_call("getSignatureStatuses", json!([[tx_sig]]));
        if let Some(entry) = st["value"][0].as_object() {
            if let Some(err) = entry.get("err") {
                assert!(err.is_null(), "devnet tx {tx_sig} failed: {err}");
            }
            if matches!(entry.get("confirmationStatus").and_then(|s| s.as_str()), Some("confirmed" | "finalized")) {
                break;
            }
        }
        assert!(t0.elapsed() < Duration::from_secs(90), "timeout {tx_sig}");
        std::thread::sleep(Duration::from_millis(600));
    }
    let mut cu = 0u64;
    for _ in 0..8 {
        let tx = rpc_call("getTransaction", json!([tx_sig, { "encoding": "json", "commitment": "confirmed", "maxSupportedTransactionVersion": 0 }]));
        if let Some(c) = tx["meta"]["computeUnitsConsumed"].as_u64() {
            cu = c;
            if cu > 0 {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    (tx_sig, cu)
}

fn sign_and_send(ixs: &[Instruction], payer_seed: &[u8; 32], payer_pk: Pubkey) -> (String, u64) {
    sign_and_send_multi(ixs, payer_pk, &[(*payer_seed, payer_pk)])
}

fn cu_limit_ix(units: u32) -> Instruction {
    let mut data = Vec::with_capacity(5);
    data.push(2u8);
    data.extend_from_slice(&units.to_le_bytes());
    Instruction { program_id: COMPUTE_BUDGET_ID, accounts: vec![], data }
}

fn upload_proof_chunks(payer_seed: &[u8; 32], payer_pk: Pubkey, batch_id: u64, proof_bytes: &[u8]) {
    let bh_str = rpc_call("getLatestBlockhash", json!([{ "commitment": "confirmed" }]))["value"]["blockhash"]
        .as_str()
        .expect("bh")
        .to_string();
    let bh = Hash::from_str(&bh_str).expect("bh");
    let kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(payer_seed).expect("kp"); // classical: Solana Devnet fee-payer tx envelope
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
        let tx_sig = rpc_call("sendTransaction", json!([b64, { "encoding": "base64", "skipPreflight": true }]))
            .as_str()
            .expect("chunk sig")
            .to_string();
        sigs.push(tx_sig);
        offset = end;
        std::thread::sleep(Duration::from_millis(200));
    }
    let t0 = Instant::now();
    loop {
        let st = rpc_call("getSignatureStatuses", json!([sigs]));
        let done = st["value"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| {
                v.as_object().is_some_and(|o| {
                    if let Some(e) = o.get("err") {
                        assert!(e.is_null(), "chunk failed: {e}");
                    }
                    matches!(o.get("confirmationStatus").and_then(|s| s.as_str()), Some("confirmed" | "finalized"))
                })
            })
            .count();
        if done == sigs.len() {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(90), "chunk timeout {done}/{}", sigs.len());
        std::thread::sleep(Duration::from_millis(800));
    }
}

fn default_policy() -> SinkPolicy {
    SinkPolicy {
        sink_class: "swarmclock-lineage".into(),
        sink_actor: Actor::Agent,
        sink_granted: Conf::C2Branch,
        sink_holds: Holds::Named(Compartments::of(["lineage"])),
        sink_min_integrity: Integ::T1Observed,
        offered: vec![],
        lease: vec![],
        rules: vec![],
        policy_ref: "swarmclock/lineage/v1".into(),
        policy_epoch: 1,
    }
}

fn get_account_data(pk: &Pubkey) -> Option<Vec<u8>> {
    let r = rpc_call("getAccountInfo", json!([pk.to_string(), { "encoding": "base64", "commitment": "confirmed" }]));
    let b64 = r["value"]["data"][0].as_str()?;
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

#[tokio::test]
#[ignore = "live Solana Devnet P2P lineage + FRI-STARK + red-team rejection proof; requires SWARMGOV_DEVNET_PAYER"]
async fn live_devnet_p2p_to_stark_ratum_lineage_and_red_team_rejections() {
    let payer_path = std::env::var("SWARMGOV_DEVNET_PAYER").expect("set SWARMGOV_DEVNET_PAYER");
    let (payer_seed, payer_pk) = load_solana_payer(&payer_path);

    // Same 3 Chairs + 1 Floor holder already seated on Devnet unit 20261130 (SWARMCLOCK STARK BRANCH)
    let chairs = [
        derive_signer(b"stark-branch-chair-1", &payer_seed),
        derive_signer(b"stark-branch-chair-2", &payer_seed),
        derive_signer(b"stark-branch-chair-3", &payer_seed),
    ];
    let all_voters = [chairs[0], chairs[1], chairs[2], (payer_seed, payer_pk)];
    let voter_pks: Vec<Pubkey> = all_voters.iter().map(|(_, pk)| *pk).collect();

    // Derive Goldilocks-Feistel7 PQ voters & ensure PqKey PDAs match on Devnet
    let pq_voters: Vec<PqStarkVoter> = all_voters
        .iter()
        .enumerate()
        .map(|(i, (seed, _))| {
            PqStarkVoter::from_seed(&sha256(&[b"stark-voter-pq".as_slice(), seed, &[i as u8]].concat()), 1)
        })
        .collect();
    for (i, &(vseed, vpk)) in all_voters.iter().enumerate() {
        let reg_ix = register_pq_key(vpk, STARK_UNIT, pq_voters[i].pq_root_bytes(), 6);
        let (sig, cu) = sign_and_send_multi(&[reg_ix], vpk, &[(vseed, vpk)]);
        eprintln!("  [setup register_pq_key] voter {i} tx={sig} cu={cu}");
    }

    // 1. Boot 4 independent P2P SwarmNodes over live ML-KEM-1024 QUIC (zero message board!)
    let mut nodes = Vec::new();
    let mut signers = Vec::new();
    let mut wots_trees = Vec::new();
    let mut validators = Vec::new();
    for i in 0..4usize {
        let seed = sha256(&[b"lineage-p2p-node".as_slice(), &[i as u8], &payer_seed].concat());
        let signer = Arc::new(Signer::from_seed(&seed).expect("mldsa"));
        let wots = WinternitzTree::from_seed(&sha256(&[b"lineage-wots".as_slice(), &seed].concat()), 4).unwrap();
        let cred = MemberCredential::issue_pq_only(STARK_UNIT, voter_pks[i], &signer, Some(wots.root())).unwrap();
        let node = SwarmNode::bind_with_key(
            PohClock::from_genesis("swarmclock-lineage-v1"),
            SwarmMembrane::new(default_policy(), 64),
            signer.clone(),
            SecretKey::from_bytes(&sha256(&[b"lineage-iroh".as_slice(), &seed].concat())),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .await
        .expect("bind SwarmNode");
        validators.push(Validator { credential: cred, weight: 1 });
        signers.push(signer);
        wots_trees.push(wots);
        nodes.push(node);
    }
    let committee = Committee::with_rule(STARK_UNIT, validators, QuorumRule::BranchTwoOfThree).unwrap();

    // Helper: run one complete zero-message-board round:
    //   P2P ML-KEM-1024 QUIC cause gossip -> chained 0x53 proposal -> BFT equivocation check ->
    //   Goldilocks FRI-STARK proof -> Devnet IX_PQ_STARK_VERIFY -> seal RATUM!
    let mut prev_ratum = [0u8; 32];
    let mut cp_hashes = Vec::new();

    for round_idx in 0..2u64 {
        let cause_payload = format!(
            "{{\"round\":{round_idx},\"claim\":\"lineage-cause-{round_idx}\",\"unit\":{STARK_UNIT}}}"
        )
        .into_bytes();

        // Peer 0 seals cause with ML-DSA-87, appends locally, and gossips over ML-KEM-1024 QUIC to Peers 1..3
        let env = {
            let st = nodes[0].state();
            let mut g = st.lock().unwrap();
            let head = g.clock.head();
            let e = Envelope::seal(
                &signers[0],
                EnvelopeKind::Cause,
                STARK_UNIT,
                head,
                Labels::new(Conf::C1Hive, Integ::T2Verified),
                &Compartments::of(["lineage"]),
                false,
                cause_payload,
            )
            .unwrap();
            assert!(matches!(
                g.membrane.inspect(Gate::IngressInspector, &e, &signers[0]),
                Ok(o) if o.decision.verdict != Verdict::Deny
            ));
            let bytes = e.to_bytes().unwrap();
            let SwarmState { clock, book, .. } = &mut *g;
            book.append(bytes, clock).unwrap();
            e
        };
        for peer_idx in 1..4usize {
            let peer_addr = nodes[peer_idx].addr();
            let (admitted, agreed_pq) = nodes[0].send_envelope(peer_addr, &env).await.expect("quic gossip");
            assert!(admitted && agreed_pq, "peer {peer_idx} must admit over ML-KEM-1024 QUIC");
            let adm = nodes[peer_idx].recv().await.expect("peer recv");
            assert!(adm.agreed_pq);
        }

        // Verify ALL 4 independent P2P peers converged to the EXACT SAME SwarmBook Merkle root & PoH head
        let (root_0, poh_0, len_0) = {
            let st = nodes[0].state();
            let g = st.lock().unwrap();
            (g.book.root(), g.clock.head().count, g.book.len())
        };
        for peer_idx in 1..4usize {
            let st = nodes[peer_idx].state();
            let g = st.lock().unwrap();
            assert_eq!(g.book.root(), root_0, "peer {peer_idx} book root must converge");
            assert_eq!(g.clock.head().count, poh_0, "peer {peer_idx} poh_count must converge");
        }
        eprintln!(
            "  [Round {round_idx} P2P QUIC] 4/4 peers converged via ML-KEM-1024: entries={len_0} root={}",
            hex_encode(&root_0)
        );

        // Propose chained 0x53 checkpoint (prev_ratum -> root_0) on Solana Devnet
        let now_s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + round_idx * 10;
        let payload = CheckpointPayload {
            timestamp_s: now_s,
            poh_count: poh_0,
            book_entries: len_0 as u64,
            book_merkle_root: root_0,
            prev_ratum_hash: prev_ratum,
        }
        .encode();
        let manifest = sha256(&payload);
        let p_hash = proposal_hash(CLASS_SIGNAL, STARK_UNIT, &manifest, &manifest, now_s);
        let prop_ix = propose_raw_of(STARK_UNIT, payer_pk, p_hash, CLASS_SIGNAL, STARK_UNIT, manifest, &payload, &[STARK_UNIT]);
        let (prop_sig, prop_cu) = sign_and_send(&[prop_ix], &payer_seed, payer_pk);
        eprintln!(
            "  [Round {round_idx} PROPOSE 0x53] ph={} prev={} tx={prop_sig} cu={prop_cu}",
            hex_encode(&p_hash),
            hex_encode(&prev_ratum)
        );

        // BFT round with LIVE Byzantine equivocation attack on Round 0!
        let mut bft = BftRound::with_mode(committee.clone(), round_idx + 1, 0, p_hash, SignatureMode::PostQuantumOnly);
        for i in 0..4usize {
            let v = SignedBftVote::sign_pq_only(
                round_idx + 1,
                0,
                STARK_UNIT,
                p_hash,
                root_0,
                poh_0,
                VOTE_PRO,
                voter_pks[i],
                &signers[i],
                Some(&mut wots_trees[i]),
            )
            .unwrap();
            bft.ingest_vote(v).unwrap();
        }
        if round_idx == 0 {
            // Byzantine Chair 0 attempts to equivocate (CONTRA after PRO) -> BftRound MUST catch & reject!
            let equiv = SignedBftVote::sign_pq_only(
                round_idx + 1,
                0,
                STARK_UNIT,
                p_hash,
                root_0,
                poh_0,
                VOTE_CONTRA,
                voter_pks[0],
                &signers[0],
                Some(&mut wots_trees[0]),
            )
            .unwrap();
            let err = bft.ingest_vote(equiv).expect_err("Byzantine equivocation MUST be caught");
            eprintln!("  [Round 0 RED-TEAM BFT] Byzantine Chair 0 equivocation caught & rejected: {err}");
        }
        let cert = bft.finalize(root_0, VOTE_PRO).expect("2/3 PQ BFT quorum");
        cert.verify(&committee).expect("cert verify");

        // Any honest peer builds ONE Goldilocks FRI-STARK proof and posts IX_PQ_STARK_VERIFY + seal (RATUM)!
        let batch = prove_pq_batch(p_hash, STARK_UNIT, VOTE_PRO, &pq_voters, 8).expect("FRI-STARK prove");
        let batch_id = now_s + 50_000 + round_idx;
        let buf_pda = pq_stark_buf_pda(&payer_pk, batch_id);
        let _ = sign_and_send(&[pq_stark_open(payer_pk, batch_id, STARK_UNIT, p_hash, VOTE_PRO, batch.proof_bytes.len() as u32)], &payer_seed, payer_pk);
        upload_proof_chunks(&payer_seed, payer_pk, batch_id, &batch.proof_bytes);
        let verify_ix = pq_stark_verify(
            payer_pk,
            batch_id,
            STARK_UNIT,
            p_hash,
            batch.public.log_k,
            batch.public.total_weight,
            batch.public.committee_eval1,
            batch.public.committee_eval2,
            &voter_pks,
        );
        let (ver_sig, ver_cu) = sign_and_send(&[cu_limit_ix(1_400_000), verify_ix], &payer_seed, payer_pk);
        let (seal_sig, seal_cu) = sign_and_send(&[seal(payer_pk, p_hash, STARK_UNIT)], &payer_seed, payer_pk);
        let sess = SessionView::parse(&get_account_data(&session_pda(&p_hash, STARK_UNIT)).unwrap()).unwrap();
        assert_eq!(sess.state, STATE_PASSED, "round {round_idx} MUST seal RATUM");
        assert_eq!(sess.pent_pro, 3);
        assert!(sess.hex_pro >= 1);
        assert!(get_account_data(&buf_pda).is_none(), "100% rent refunded");
        eprintln!(
            "  [Round {round_idx} STARK -> RATUM] verify={ver_sig} ({ver_cu} CU) seal={seal_sig} ({seal_cu} CU) state=RATUM pent_pro={} hex_pro={}",
            sess.pent_pro, sess.hex_pro
        );

        prev_ratum = p_hash;
        cp_hashes.push(p_hash);
    }

    // 2. LIVE DEVNET ON-CHAIN RED-TEAM #1: Forged 1-bit-flipped Goldilocks FRI-STARK proof rejected on-chain!
    {
        let now_s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 99;
        let mut fake_payload = CheckpointPayload {
            timestamp_s: now_s,
            poh_count: 999,
            book_entries: 999,
            book_merkle_root: sha256(b"forged-stark-root"),
            prev_ratum_hash: prev_ratum,
        }
        .encode();
        fake_payload[0] = CLASS_SIGNAL;
        let m = sha256(&fake_payload);
        let ph = proposal_hash(CLASS_SIGNAL, STARK_UNIT, &m, &m, now_s);
        let _ = sign_and_send(&[propose_raw_of(STARK_UNIT, payer_pk, ph, CLASS_SIGNAL, STARK_UNIT, m, &fake_payload, &[STARK_UNIT])], &payer_seed, payer_pk);

        let mut forged = prove_pq_batch(ph, STARK_UNIT, VOTE_PRO, &pq_voters, 8).unwrap();
        // Flip 1 bit in the FRI-STARK proof bytes!
        let mid = forged.proof_bytes.len() / 2;
        forged.proof_bytes[mid] ^= 0x01;
        let bad_batch_id = now_s + 77_000;
        let _ = sign_and_send(&[pq_stark_open(payer_pk, bad_batch_id, STARK_UNIT, ph, VOTE_PRO, forged.proof_bytes.len() as u32)], &payer_seed, payer_pk);
        upload_proof_chunks(&payer_seed, payer_pk, bad_batch_id, &forged.proof_bytes);
        let bad_ix = pq_stark_verify(
            payer_pk,
            bad_batch_id,
            STARK_UNIT,
            ph,
            forged.public.log_k,
            forged.public.total_weight,
            forged.public.committee_eval1,
            forged.public.committee_eval2,
            &voter_pks,
        );
        let wire = build_signed_wire(&[cu_limit_ix(1_400_000), bad_ix], payer_pk, &[(payer_seed, payer_pk)]);
        let res = rpc_call_raw("sendTransaction", json!([wire, { "encoding": "base64", "preflightCommitment": "confirmed" }]));
        assert!(res.is_err(), "forged 1-bit-flipped FRI-STARK MUST be rejected on-chain by Devnet SBF!");
        eprintln!("  [RED-TEAM #1 FORGED FRI-STARK] Devnet SBF rejected forged proof on-chain: {}", res.unwrap_err().chars().take(140).collect::<String>());

        // 3. LIVE DEVNET ON-CHAIN RED-TEAM #2: Spent WOTS+-128 leaf replay rejected on-chain!
        let wots_tree = PqKeyTree::from_seed(&sha256(&[b"redteam-wots-replay".as_slice(), &now_s.to_le_bytes()].concat()), STARK_UNIT, &payer_pk, 3);
        let _ = sign_and_send(&[register_pq_key(payer_pk, STARK_UNIT, wots_tree.root(), 3)], &payer_seed, payer_pk);
        let sig0 = wots_tree.sign_vote(&ph, VOTE_PRO, 0);
        let att_ix = attest_pq(payer_pk, payer_pk, ph, STARK_UNIT, VOTE_PRO, &sig0);
        let (first_sig, first_cu) = sign_and_send(&[cu_limit_ix(450_000), att_ix.clone()], &payer_seed, payer_pk);
        eprintln!("  [RED-TEAM #2 WOTS+ LEAF 0] initial honest vote landed tx={first_sig} cu={first_cu}");
        let replay_wire = build_signed_wire(&[cu_limit_ix(450_000), att_ix], payer_pk, &[(payer_seed, payer_pk)]);
        let replay_res = rpc_call_raw("sendTransaction", json!([replay_wire, { "encoding": "base64", "preflightCommitment": "confirmed" }]));
        assert!(replay_res.is_err(), "replayed spent WOTS+-128 leaf #0 MUST be rejected on-chain by Devnet SBF!");
        eprintln!("  [RED-TEAM #2 WOTS+ REPLAY] Devnet SBF rejected spent leaf #0 on-chain: {}", replay_res.unwrap_err().chars().take(140).collect::<String>());
    }

    // 4. TRUSTLESS LATECOMER VERIFICATION AGAINST SOLANA DEVNET (ZERO MESSAGE BOARD!)
    let honest_proof = {
        let st = nodes[0].state();
        let g = st.lock().unwrap();
        g.book.prove(1).expect("prove entry 1")
    };
    let honest_claim = LineageClaim {
        unit: STARK_UNIT,
        proposal_hash: cp_hashes[1],
        proof: honest_proof.clone(),
    };
    let ok_report = verify_claim_against_devnet(DEVNET_RPC, &honest_claim, 16);
    eprintln!(
        "  [LATECOMER HONEST CLAIM] verified={} depth={} head_root={}",
        ok_report.verified, ok_report.depth, ok_report.head_book_root
    );
    assert!(ok_report.verified, "honest 2-hop Solana RATUM lineage MUST verify: {:?}", ok_report.reason);
    assert_eq!(ok_report.depth, 2, "must traverse unbroken 2-hop lineage cp_1 -> cp_0");

    // Lying peer hands offline latecomer a tampered message claiming cp_1 -> MUST FAIL against Solana Devnet!
    let mut forged_proof = honest_proof;
    forged_proof.line = b"{\"round\":1,\"claim\":\"LYING PEER FAKE TREASURY DRAIN\"}".to_vec();
    let liar_claim = LineageClaim {
        unit: STARK_UNIT,
        proposal_hash: cp_hashes[1],
        proof: forged_proof,
    };
    let bad_report = verify_claim_against_devnet(DEVNET_RPC, &liar_claim, 16);
    eprintln!(
        "  [LATECOMER LYING PEER] verified={} reason={:?}",
        bad_report.verified, bad_report.reason
    );
    assert!(!bad_report.verified, "lying peer claim MUST be rejected against Solana Devnet RATUM root!");

    for n in nodes {
        let _ = n.shutdown().await;
    }
}
