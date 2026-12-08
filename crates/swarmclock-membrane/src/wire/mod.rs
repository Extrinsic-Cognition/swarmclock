//! THE WIRE'S GATE IS THE ONE LAW (Nov 20 2026): the Canvas wire's membrane, ported from its JavaScript text into the one law.
//!
//!
//! The text is `tools/canvas-wire/gate.mjs` and `tools/canvas-wire/lateral.mjs` (with `TOOLS`, `LEVELS` and `ROOM_BOARDS` from
//! `grant.mjs`, and `checkCanvasOp` from `tools/harmony-mesh/lib/canvas-fold.mjs`). This module is its pure half, held to it answer for
//! answer by `tests/wire_parity.rs`. No caller is moved: the door still runs the text.
//!
//! ## Each piece, in the law's words
//!
//! Labels. A grant's level (`grant.mjs` LEVELS) is a sink's clearance and the trust of the words that come through it:
//! [`gate::labels_for`] gives the text's labels, [`gate::WireLabels::in_law`] the same as [`crate::Labels`] (`ceiling` is the [`crate::Conf`],
//! `integrity` the [`crate::Integ`]), [`gate::actor_of_level`] the law's actor class. agent: C1_HIVE / T1_OBSERVED, `Agent` (the law caps an
//! agent at C2; this door at C1, canon C-10). colleague, friend: C2_BRANCH / T2_VERIFIED, `VerifiedHuman` granted C2 (a member on a
//! client the house verified). public: C0_PUBLIC / T0_UNTRUSTED, `Unknown`. A grant without a level: C1_HIVE / T1_OBSERVED ([`gate::LABELS`]).
//!
//! `IngressInspector` (a cloud seat into the house), [`gate`]:
//! - [`gate::opened_tools`], [`gate::ingress_why`]: the check. A tool the grant does not name, `canvas_open`, `table_pull`, arguments not
//!   an object or past [`gate::MAX_ARGS_BYTES`]: the call is denied, and the receipt writes `drop` (nothing of it crosses).
//! - [`gate::mark_of`], [`gate::label_args`]: the mark before every written word (`label` in the text's receipt). This is NOT one of the
//!   seven transforms: it changes no confidentiality. It is the classify step said on the bytes: the words are marked as the seat's,
//!   T1_OBSERVED or what the level says, so every reader sees which hand wrote them. The cut at [`gate::MAX_BODY`] is a bound, not a transform.
//! - [`gate::parse_hello`]: the door's first line, bounded and shaped; classify, not a decision.
//!
//! `EgressSanitizer` (the house out to the seat), [`gate`]:
//! - [`gate::sanitize`]: a key of [`gate::STRIP_KEYS`] (on its lowercase) or `imageContent` is `drop`; a value past the depth rule is `drop`
//!   (counted with the dropped); a long hex word or base64 run is `mask` ([`gate::mask_text`]); a pointer key is `allow`.
//! - [`gate::project_for_cloud`], [`gate::cloud_comment`]: the far seat's view (`project` in the text's receipt). Also NOT one of the
//!   seven: it is several `drop`s of fields (a comment's anchor, the board's geometry and digests, the Nest's receipt) and keeps the
//!   words and their kinds as they are; nothing is coarsened, so it is not `generalize`. The law has no word for "keep these fields".
//! - [`gate::egress`], [`gate::cross`]: the gate's row (`allow` with the transforms applied, or `deny` with `drop`), the bound on the
//!   answer, and the receipt's own fields. [`gate::receipt_body`] is the receipt the Nest keeps, but its signer and signature.
//! - [`gate::canonical`]: the bytes a receipt is signed over. [`crate::Receipt::canonical`] writes the same text for the receipt's own
//!   keys; for any value this one is the text's (an index-like key first in numeric order, keys sorted by UTF-16 units).
//!
//! `LateralProjector` (one house to another at one table, same tier), [`lateral`]: every refusal of [`lateral::op_why`],
//! [`lateral::outbound_why`] and [`lateral::inbound_why`] is `drop` of one entry with its reason word; [`lateral::told`] is `drop` of two
//! counts (what his other boards hold, that a third house sits at the table); the entries that cross are `allow`. The re-namespacing of
//! an id under the table prefix ([`lateral::inbound`]) is NOT one of the seven either: it hides nothing, it marks provenance (which house
//! made the item), as the ingress mark does for words. [`lateral::pull_statement`] is the statement a door signs; [`lateral::pull_args`]
//! is the door's check of its own tool; [`lateral::PerMinute`] the bound in time, the instant brought by the caller.
//!
//! ## Not here
//!
//! - Every signature and its check (`receiptVerifies`, `signPull`, `verifyPull`, the grant's own, `publicKeyFromHex`): they are of the
//!   older kind, and the house signs post-quantum only (`swarmclock-sign`).
//! - The money policy (`moneyComment`, `moneyAnswer`, `keepMoneyHome`, `house-sheet.mjs`): another caller's lane. [`gate::cross`] is the
//!   gate without a sheet; the door with a sheet still runs the text.
//! - `createGate`'s I/O: the service call (a closure the caller brings), the Nest's append, the clock, the random receipt id.
//!
//! Pure: no clock, no key, no network, no file. The values are the engine's ([`js`]), so the port answers what the text answers.

pub mod fold;
pub mod gate;
pub mod js;
pub mod lateral;

pub use js::{Js, Obj, Throw};
