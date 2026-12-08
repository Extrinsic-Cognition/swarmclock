//! THE DOOR CHECKS WHO SIGNS (Nov 27 2026): one envelope of this crate, kept as a file, that the house's door (harmony-iroh/src/swarmclock.rs) verifies
//! by its own copy of the bytes an envelope signs. Two crates, one kept envelope: whichever changes what is signed turns its own test red.
use swarmclock_membrane::lattice::{Compartments, Conf, Integ, Labels};
use swarmclock_sign::Signer;
use swarmclock::envelope::{Envelope, EnvelopeKind};
use swarmclock::poh::Checkpoint;

fn kept_at() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/envelope-v2.json")
}

/// The envelope the file keeps: a key of this test alone (a seed of sevens), every signed field set to something a reader can tell apart.
fn sealed() -> Envelope {
    let signer = Signer::from_seed(&[7u8; 32]).unwrap();
    Envelope::seal(
        &signer,
        EnvelopeKind::Cause,
        3,
        Checkpoint { tick: 5, count: 10_000, hash: [9u8; 32] },
        Labels::new(Conf::C1Hive, Integ::T2Verified),
        &Compartments::of(["house", "box-room"]),
        false,
        b"the door checks who signs".to_vec(),
    )
    .unwrap()
}

#[test]
fn the_kept_envelope_is_one_this_crate_seals_and_verifies() {
    let kept = Envelope::from_bytes(&std::fs::read(kept_at()).expect("tests/fixtures/envelope-v2.json")).unwrap();
    kept.verify().unwrap();
    let again = sealed();
    assert_eq!(kept.signing_preimage(), again.signing_preimage(), "the same key over the same fields signs the same bytes");
    assert_eq!((kept.sender_name, &kept.sender_pk), (again.sender_name, &again.sender_pk));
    let mut moved = kept.clone();
    moved.payload[0] ^= 1;
    assert!(moved.verify().is_err(), "a payload that moved by a bit does not verify");
}

#[test]
#[ignore = "writes tests/fixtures/envelope-v2.json: by hand, once, when what an envelope signs changes (then harmony-iroh's door changes with it)"]
fn write_the_kept_envelope() {
    std::fs::create_dir_all(kept_at().parent().unwrap()).unwrap();
    std::fs::write(kept_at(), sealed().to_bytes().unwrap()).unwrap();
}
