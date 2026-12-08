//! Full Vertical-Slice End-to-End Integration Proof (L0 -> L7):
//!   L0: ML-DSA-87 envelopes + ML-DSA-87 <-> BLS MemberCredentials + forward-secret EpochKeyRatchet
//!   L1: 4 live iroh QUIC nodes enforcing ML-KEM-1024 only (ec/swarmclock/v1 + ec/ingress/v1)
//!   L2: Rust C-4 SHA-256 Proof-of-History clock (zero idle cost, multi-core parallel verification)
//!   L3: Canonical Merkle book (`swarmclock/book-vector@v0`) bound into PoH checkpoints + inclusion proofs
//!   L4: Mandatory FIDES / Membrane boundary enforcement + ML-DSA-87 signed quarantine receipts
//!   L5: Deterministic WASM causal replicator (`swarmclock-law-host` wasmi) producing byte-identical frames
//!       from scrambled-arrival-order PoH-stamped causes
//!   L6: 4-node off-chain BFT consensus tolerating 1 Byzantine equivocator (with verifiable slashing proof)
//!   L7: BLS aggregation verified through Solana's real runtime BLS syscalls +
//!       legacy and 80-voter Solana v0 + ALT transaction compilation under 1,232 bytes

use box_game_law::sample::{bodies, clips, rows};
use swarmclock_contract::pack::{Look, Manifest, Part, Table};
use swarmclock_contract::{hex, name};
use swarmclock_law_host::Pack;
use swarmclock_membrane::lattice::{Actor, Compartments, Conf, Holds, Integ, Labels};
use swarmclock_sign::Signer;
use swarmclock::aggregator::{
    bls_alt_account, pack_attest_bls_message, swarmclock_checkpoint_proposal, AggregatedSide,
    BlsVoteAggregator, BlsVoteShare, PackedAttestMessage, SOLANA_PACKET_BYTES,
};
use swarmclock::bft::{BftError, BftRound, Committee, SignedBftVote, Validator};
use swarmclock::causal::CausalReplicator;
use swarmclock::envelope::{Envelope, EnvelopeKind, MemberCredential};
use swarmclock::epoch_keys::EpochKeyRatchet;
use swarmclock::membrane::{SinkPolicy, SwarmMembrane};
use swarmclock::poh::{
    hex_encode, seed_of, sha256_bytes, verify_segments_parallel, PohClock, MAX_SEGMENT,
};
use swarmclock::wire::{SwarmNode, SwarmState};
use swarmgov_client::bls::{self, BlsKeypair};
use swarmgov_client::{CLASS_SIGNAL, VOTE_CONTRA, VOTE_PRO};
use swarmgov_treasury::bls::{clear_cofactor_by, negate, FQ_LEN, G2_LEN, GT_LEN};
use solana_bls12_381_syscall::{ // classical: Solana SIMD-0388 on-chain syscall
    bls12_381_g1_addition_unchecked, bls12_381_g2_addition_unchecked, bls12_381_pairing_map, // classical: Solana SIMD-0388 on-chain syscall
    Endianness, PodG1Point, PodG2Point, Version,
};
use solana_pubkey::Pubkey;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;

fn sink_policy(compartment: &str) -> SinkPolicy {
    SinkPolicy {
        sink_class: "swarm_validator".into(),
        sink_actor: Actor::Agent,
        sink_granted: Conf::C2Branch,
        sink_holds: Holds::Named(Compartments::of([compartment])),
        sink_min_integrity: Integ::T1Observed,
        offered: vec![],
        lease: vec![],
        rules: vec![],
        policy_ref: "swarmclock/e2e/v1".into(),
        policy_epoch: 1,
    }
}

fn build_box_game_pack() -> Pack {
    let law_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../swarmclock-law-host/box-game-law");
    let target_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/wasm-box-game");
    let st = Command::new("cargo")
        .args([
            "build",
            "--offline",
            "--release",
            "--lib",
            "--target",
            "wasm32-unknown-unknown",
        ])
        .current_dir(&law_dir)
        .env("RUSTFLAGS", format!("-C link-arg=--max-memory={}", 512usize * 65536))
        .env("CARGO_TARGET_DIR", &target_dir)
        .status()
        .expect("build box-game-law for wasm32");
    assert!(st.success(), "box-game-law wasm32 build failed");
    let wasm = std::fs::read(target_dir.join("wasm32-unknown-unknown/release/box_game_law.wasm")).unwrap();

    let pack_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/e2e-pack");
    let _ = std::fs::remove_dir_all(&pack_dir);
    std::fs::create_dir_all(pack_dir.join("objects")).unwrap();
    let b = bodies();
    let c = clips();
    let m = Manifest {
        game: "box-game".into(),
        name: "SwarmClock Causal Test".into(),
        row_prefix: "box-game.".into(),
        row_shared: vec!["mccr.".into(), "player.".into(), "world.".into()],
        row_format: "mccr-ndjson/1".into(),
        law: name(&wasm),
        memory_pages: 512,
        fuel_per_frame: 2_000_000,
        fuel_per_batch: None,
        lookahead_us: 600_000,
        tables: vec![
            Table {
                name: "bodies".into(),
                parts: vec![Part { sha256: name(&b), bytes: b.len() as u64 }],
            },
            Table {
                name: "clips".into(),
                parts: vec![Part { sha256: name(&c), bytes: c.len() as u64 }],
            },
        ],
        look: vec![Look::Blocks],
        live: true,
    };
    std::fs::write(pack_dir.join("pack.json"), m.encode().unwrap()).unwrap();
    std::fs::write(pack_dir.join("objects").join(hex(&name(&wasm))), &wasm).unwrap();
    std::fs::write(pack_dir.join("objects").join(hex(&name(&b))), &b).unwrap();
    std::fs::write(pack_dir.join("objects").join(hex(&name(&c))), &c).unwrap();
    Pack::open(&pack_dir).unwrap()
}

/// Verify an aggregated BLS signature using Solana's exact on-chain runtime syscalls
/// (`bls12_381_g1_addition_unchecked`, `bls12_381_g2_addition_unchecked`, `bls12_381_pairing_map` — classical: Solana SIMD-0388).
fn verify_via_solana_runtime_syscalls(side: &AggregatedSide, pks: &[[u8; G2_LEN]]) -> bool {
    let raw = bls::raw_point(
        swarmgov_treasury::bls::VOTE_DST,
        &[&swarmgov_client::vote_envelope(&side.proposal_hash, side.unit, side.choice)],
        side.point.ctr,
    )
    .expect("raw curve point");
    let h = clear_cofactor_by(&raw, |a, b| {
        bls12_381_g1_addition_unchecked(Version::V0, &PodG1Point(*a), &PodG1Point(*b), Endianness::BE) // classical: Solana SIMD-0388 on-chain syscall
            .map(|p| p.0)
    })
    .expect("cofactor clear via syscall");

    let mut agg_pk = pks[0];
    for pk in &pks[1..] {
        agg_pk = bls12_381_g2_addition_unchecked( // classical: Solana SIMD-0388 on-chain syscall
            Version::V0,
            &PodG2Point(agg_pk),
            &PodG2Point(*pk),
            Endianness::BE,
        )
        .expect("g2 add via syscall")
        .0;
    }

    let mut neg_sig = side.aggregate_sig;
    let mut y: [u8; FQ_LEN] = neg_sig[FQ_LEN..].try_into().unwrap();
    negate(&mut y);
    neg_sig[FQ_LEN..].copy_from_slice(&y);
    let g1s = [PodG1Point(h), PodG1Point(neg_sig)];
    let g2s = [PodG2Point(agg_pk), PodG2Point(swarmgov_treasury::bls::G2_GENERATOR)];
    let gt = bls12_381_pairing_map(Version::V0, &g1s, &g2s, Endianness::BE).expect("pairing syscall"); // classical: Solana SIMD-0388 on-chain syscall
    let mut identity = [0u8; GT_LEN];
    identity[GT_LEN - 1] = 1;
    gt.0 == identity
}

#[tokio::test]
async fn full_vertical_slice_l0_to_l7_over_live_pq_iroh() {
    let unit = 1u64;
    let compartment = "swarm-genesis";

    // === L0: Issue ML-DSA-87 + BLS credentials for 4 validators ===
    let mut signers = Vec::new();
    let mut bls_keys = Vec::new();
    let mut holders = Vec::new();
    let mut validators = Vec::new();
    for i in 1u8..=4 {
        let pq = Arc::new(Signer::from_seed(&[i; 32]).unwrap());
        let bls_kp = BlsKeypair::from_seed(&[i + 80; 32]);
        let holder = Pubkey::new_from_array([i + 40; 32]);
        let cred = MemberCredential::issue(unit, holder, &pq, &bls_kp).unwrap();
        cred.verify().unwrap();
        validators.push(Validator { credential: cred, weight: 1 });
        signers.push(pq);
        bls_keys.push(bls_kp);
        holders.push(holder);
    }
    let committee = Committee::new(unit, validators.clone()).unwrap();
    assert_eq!(committee.quorum_weight(), 3);

    // === L1: Bind 4 live post-quantum iroh QUIC nodes (ML-KEM-1024 only) ===
    let mut nodes = Vec::new();
    for i in 0..4 {
        let clock = PohClock::new(seed_of(&format!("swarm-node-{i}")), 2_000).unwrap();
        let node = SwarmNode::bind_loopback(
            clock,
            SwarmMembrane::new(sink_policy(compartment), 32),
            signers[i].clone(),
        )
        .await
        .unwrap();
        nodes.push(node);
    }

    // === L0/L6: Forward-secret EpochKeyRatchet for private cause payloads ===
    let roster_hash = sha256_bytes(b"v1,v2,v3,v4");
    let poh_seed = seed_of("epoch-0");
    let mut sender_ratchet = EpochKeyRatchet::init(&[0x55; 32], &poh_seed, roster_hash).unwrap();
    let receiver_ratchet = EpochKeyRatchet::init(&[0x55; 32], &poh_seed, roster_hash).unwrap();

    // === L2 + L3 + L4: Stream encrypted PoH-stamped causes over live ML-KEM-1024 QUIC ===
    let mut master_clock = PohClock::new(seed_of("swarm-master"), 2_000).unwrap();
    let raw_rows = rows();
    let row_lines: Vec<&[u8]> = raw_rows.split_inclusive(|&c| c == b'\n').collect();
    let mut cause_envelopes = Vec::new();
    for (idx, chunk) in row_lines.chunks(16).enumerate() {
        master_clock.advance_steps(250);
        let batch_plain: Vec<u8> = chunk.concat();
        let receipt = master_clock.mix_record(&sha256_bytes(&batch_plain)).unwrap();
        let aad = format!("epoch=0|poh={}", receipt.count);
        let ct = sender_ratchet.seal(aad.as_bytes(), &batch_plain).unwrap();
        let env = Envelope::seal(
            &signers[idx % 3],
            EnvelopeKind::Cause,
            0,
            master_clock.head(),
            Labels::new(Conf::C1Hive, Integ::T2Verified),
            &Compartments::of([compartment]),
            true,
            ct,
        )
        .unwrap();
        // Send to node 0 over live iroh ML-KEM-1024
        let (admitted, agreed_pq) = nodes[1].send_envelope(nodes[0].addr(), &env).await.unwrap();
        assert!(admitted);
        assert!(agreed_pq);
        cause_envelopes.push(env);
    }

    // Verify a cross-compartment leak is REFUSED on the live QUIC wire + quarantined
    let leak = Envelope::seal(
        &signers[3],
        EnvelopeKind::Cause,
        0,
        master_clock.head(),
        Labels::new(Conf::C3Private, Integ::T3Core),
        &Compartments::of(["forbidden-vault"]),
        false,
        b"leaked-secret".to_vec(),
    )
    .unwrap();
    let (leak_admitted, leak_pq) = nodes[3].send_envelope(nodes[0].addr(), &leak).await.unwrap();
    assert!(!leak_admitted, "Membrane must refuse C3/foreign-compartment over QUIC");
    assert!(leak_pq);

    // Receive all admitted envelopes on node 0
    let mut received_causes = Vec::new();
    for _ in 0..cause_envelopes.len() {
        let got = nodes[0].recv().await.unwrap();
        assert!(got.agreed_pq);
        received_causes.push(got.envelope);
    }

    // Seal Merkle Book checkpoint + verify PoH chain in parallel on node 0
    let (checkpoint, book_proof_0, poh_segments) = {
        let st_arc = nodes[0].state();
        let mut st = st_arc.lock().unwrap();
        let SwarmState { clock, book, membrane } = &mut *st;
        assert_eq!(membrane.quarantine().len(), 1);
        assert_eq!(book.len(), cause_envelopes.len());
        let cp = book.seal_checkpoint(1, clock).unwrap();
        clock.seal_tick();
        let proof0 = book.prove(0).unwrap();
        (cp, proof0, clock.segments())
    };
    assert!(book_proof_0.verify(&checkpoint.root));
    let poh_report = verify_segments_parallel(&poh_segments, 4, MAX_SEGMENT).unwrap();
    assert!(poh_report.total_steps >= 2_000);
    assert_eq!(poh_report.total_mixins, cause_envelopes.len() + 1);

    // === L5: Deterministic WASM causal replay on 2 peers with SCRAMBLED arrival order ===
    let pack = build_box_game_pack();
    let mut peer_a = CausalReplicator::from_pack(&pack).unwrap();
    let mut peer_b = CausalReplicator::from_pack(&pack).unwrap();

    // Decrypt causes & feed Peer A in forward order, Peer B in REVERSE arrival order
    let mut decrypted_envs = Vec::new();
    for env in &received_causes {
        let aad = format!("epoch=0|poh={}", env.poh_count);
        let plain = receiver_ratchet.open(0, aad.as_bytes(), &env.payload).unwrap();
        let clear_env = Envelope::seal(
            &signers[0],
            EnvelopeKind::Cause,
            0,
            swarmclock::poh::Checkpoint {
                tick: env.poh_tick,
                count: env.poh_count,
                hash: env.poh_hash,
            },
            Labels::new(Conf::C1Hive, Integ::T2Verified),
            &Compartments::of([compartment]),
            false,
            plain,
        )
        .unwrap();
        decrypted_envs.push(clear_env);
    }
    let max_poh = decrypted_envs.iter().map(|e| e.poh_count).max().unwrap();
    for env in &decrypted_envs {
        peer_a.ingest_envelope(env).unwrap();
    }
    for env in decrypted_envs.iter().rev() {
        peer_b.ingest_envelope(env).unwrap();
    }
    assert_eq!(peer_a.apply_through(max_poh).unwrap(), decrypted_envs.len());
    assert_eq!(peer_b.apply_through(max_poh).unwrap(), decrypted_envs.len());
    peer_a.finish();
    peer_b.finish();
    for k in 0..=30 {
        let t = k * 1_000_000;
        let fa = peer_a.frame(t).unwrap();
        let fb = peer_b.frame(t).unwrap();
        assert_eq!(fa.bytes, fb.bytes, "peers diverged at t={t}");
    }

    // === L6 + L7: BFT consensus over live QUIC -> BLS aggregation -> Solana syscalls ===
    let (proposal_hash, propose_ix) =
        swarmclock_checkpoint_proposal(holders[0], unit, &checkpoint, CLASS_SIGNAL, 0);
    assert_eq!(propose_ix.program_id, swarmgov_client::PROGRAM_ID);

    // Validators send their dual-signed (ML-DSA-87 + BLS) BFT votes over live iroh QUIC
    let mut round = BftRound::new(committee.clone(), 1, 0, proposal_hash);

    // Node 3 (index 3) is Byzantine: sends PRO then CONTRA over live QUIC!
    for bad_choice in [VOTE_PRO, VOTE_CONTRA] {
        let bv = SignedBftVote::sign(
            1,
            0,
            unit,
            proposal_hash,
            checkpoint.root,
            checkpoint.poh_count,
            bad_choice,
            holders[3],
            &signers[3],
            &bls_keys[3],
        )
        .unwrap();
        let env = Envelope::seal(
            &signers[3],
            EnvelopeKind::Vote,
            1,
            master_clock.head(),
            Labels::new(Conf::C1Hive, Integ::T2Verified),
            &Compartments::of([compartment]),
            false,
            serde_json::to_vec(&bv).unwrap(),
        )
        .unwrap();
        let (ok, pq) = nodes[3].send_envelope(nodes[0].addr(), &env).await.unwrap();
        assert!(ok && pq);
    }

    // Honest nodes 0, 1, 2 send PRO over live QUIC
    for i in 0..3 {
        let v = SignedBftVote::sign(
            1,
            0,
            unit,
            proposal_hash,
            checkpoint.root,
            checkpoint.poh_count,
            VOTE_PRO,
            holders[i],
            &signers[i],
            &bls_keys[i],
        )
        .unwrap();
        let env = Envelope::seal(
            &signers[i],
            EnvelopeKind::Vote,
            1,
            master_clock.head(),
            Labels::new(Conf::C1Hive, Integ::T2Verified),
            &Compartments::of([compartment]),
            false,
            serde_json::to_vec(&v).unwrap(),
        )
        .unwrap();
        let sender_node = if i == 0 { 1 } else { i };
        let (ok, pq) = nodes[sender_node].send_envelope(nodes[0].addr(), &env).await.unwrap();
        assert!(ok && pq);
    }

    let mut caught_equivocation = false;
    for _ in 0..5 {
        let admitted = nodes[0].recv().await.unwrap();
        let vote: SignedBftVote = serde_json::from_slice(&admitted.envelope.payload).unwrap();
        match round.ingest_vote(vote) {
            Ok(()) => {}
            Err(BftError::EquivocationDetected(proof)) => {
                assert!(proof.verify(&committee));
                caught_equivocation = true;
            }
            Err(e) => panic!("unexpected BFT error: {e:?}"),
        }
    }
    assert!(caught_equivocation, "Byzantine equivocator must be caught & slashed");

    let qc = round.finalize(checkpoint.root, VOTE_PRO).unwrap();
    qc.verify(&committee).unwrap();
    let side = AggregatedSide::from_qc(&qc).unwrap();

    // Verify aggregated BLS signature using Solana's REAL runtime BLS syscalls!
    let signer_pks: Vec<[u8; G2_LEN]> = side
        .signers
        .iter()
        .map(|h| {
            let v = committee.get(&h.to_bytes()).unwrap();
            v.credential.bls_pk.as_slice().try_into().unwrap()
        })
        .collect();
    assert!(
        verify_via_solana_runtime_syscalls(&side, &signer_pks),
        "Solana runtime BLS12-381 pairing syscall must accept QC aggregate signature" // classical: Solana SIMD-0388 on-chain syscall
    );

    // Pack into a 1-signature Solana transaction (5,000 lamports)
    let crank = Pubkey::new_from_array([0xee; 32]);
    let packed = pack_attest_bls_message(&side, crank, [0x77; 32], &[]).unwrap();
    assert!(packed.estimated_tx_bytes() <= SOLANA_PACKET_BYTES);

    // Also prove 80-voter society aggregation into ONE v0 + ALT transaction
    let mut agg80 = BlsVoteAggregator::new();
    let mut h80 = Vec::with_capacity(80);
    for i in 1u8..=80 {
        let mut hb = [0u8; 32];
        hb[0] = i;
        hb[1] = 0x55;
        let h = Pubkey::new_from_array(hb);
        h80.push(h);
        let kp = BlsKeypair::from_seed(&[i; 32]);
        let hp = bls::vote_point(&proposal_hash, unit, VOTE_PRO);
        agg80
            .add_share(&BlsVoteShare {
                proposal_hash,
                unit,
                choice: VOTE_PRO,
                holder: hb,
                bls_pk: kp.pk_bytes().to_vec(),
                bls_sig: bls::point_bytes(&kp.sign(&hp.point)).to_vec(),
            })
            .unwrap();
    }
    let side80 = agg80.finalize_side(proposal_hash, unit, VOTE_PRO).unwrap();
    let alt = bls_alt_account(Pubkey::new_from_array([0xaa; 32]), unit, &h80);
    let packed80 = pack_attest_bls_message(&side80, crank, [0x77; 32], &[alt]).unwrap();
    assert!(matches!(packed80, PackedAttestMessage::V0WithAlt { signers_count: 80, .. }));
    assert!(packed80.estimated_tx_bytes() <= SOLANA_PACKET_BYTES);

    // Benchmark Rust C-4 PoH throughput (50,000 sequential hashes)
    let mut bench_clock = PohClock::new(seed_of("bench"), 5_000).unwrap();
    let t0 = Instant::now();
    bench_clock.advance_steps(50_000);
    let dt = t0.elapsed();
    let rate = 50_000.0 / dt.as_secs_f64();
    let par_rep = verify_segments_parallel(&bench_clock.segments(), 4, MAX_SEGMENT).unwrap();

    println!(
        "FULL STACK PROOF GREEN: 4 live ML-KEM-1024 iroh nodes | PoH {:.2}M hashes/s (50k parallel verify in {} us) | book root {} | 31 WASM frames byte-equal across scrambled peers | 1 Byzantine equivocator slashed | QC aggregate BLS verified via Solana runtime syscalls ({} B legacy tx, {} B 80-voter v0+ALT tx)",
        rate / 1_000_000.0,
        par_rep.elapsed_us,
        &hex_encode(&checkpoint.root)[..16],
        packed.estimated_tx_bytes(),
        packed80.estimated_tx_bytes()
    );

    for n in nodes {
        n.shutdown().await.unwrap();
    }
}
