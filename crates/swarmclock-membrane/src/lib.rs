//! ONE MEMBRANE LAW (Nov 20 2026).
//!
//!
//! The law is two canonical specs, `cyber-senate/antimirror/specs/gis-v1.md` (the lattice) and `membrane-v1.md` (the gates). On
//! Nov 20 2026 the house held it as thirteen separately written label tables in JavaScript, with no join anywhere and two opposite
//! defaults for an unknown thing. This crate is the law once: [`lattice`] (labels, join, meet, the actor-class ceiling), [`gate`]
//! (the five gates, the seven transforms, one decision for a crossing, the receipt's canonical text) and [`nest`] (the Nest's own
//! label table, `nest.ceiling/1`, ported row for row from `tools/harmony-mesh/lib/nest-ceiling.mjs`).
//!
//! a set of compartments ([`lattice::Compartments`]; joined, the union), a sink holds compartments ([`lattice::Holds`]), and a datum
//! leaves a compartment only by a rule that names it ([`gate::decide`]). [`nest::compartments_of`] and [`nest::holds_of`] read the
//! Nest's own-branch rows as compartments; `tests/compartments.rs` holds the general law to the Nest's special case.
//!
//! over a seat's answer on his money that its own hook laid on the Nest and the warden's judge copied on): [`said`] classifies a line a
//! seat or the judge is about to put where every seat and glass reads it (a money amount, a wallet address or a key-like string never
//! leaves `C3_PRIVATE`), asks [`gate::decide`], and masks or drops it. The hand's `cross` verb (`src/main.rs`) writes the receipt.
//!
//! Pure: no clock, no key, no network, no file (the hand's `cross` verb alone takes the clock and appends its receipt). A caller brings the hashes, the time and the signature (the house signs by
//! `swarmclock-sign` alone).

pub mod gate;
pub mod lattice;
pub mod nest;
pub mod said;
pub mod wire;

pub use gate::{decide, Crossing, Decision, Gate, Receipt, Rule, Transform, Verdict};
pub use lattice::{derive, derive_marked, Actor, Compartments, Conf, Holds, Integ, Labels, Marked};
