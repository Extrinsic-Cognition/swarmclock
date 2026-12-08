//! THE CONTRACT AS FORMATS (Nov 16 2026). No game in this crate, and no game's crate under it.
//!
//! Two things cross the wire and nothing else: the PROGRAM, once, named by the sha256 of its bytes (a pack's law, the scene's assets, the
//! pack's tables), and the CAUSES, live (the recorder's own rows at the game's tick, opaque to everything but the law). Never pixels, never
//! frames, never a stream of baked scenes. A [`frame::Frame`] is what a law gives its host for an instant ON THE VIEWER; it never crosses.
//!
//! - [`asset`]: `scene/0.1`'s assets (mesh, clip, texture, material), each an object named by its sha256.
//! - [`frame`]: `scene/0.1`'s frame, the scene at one instant as the law says it.
//! - [`law`]: `law/0.1`, the module's exports, its (empty) imports, determinism and limits, as constants a host checks.
//! - [`pack`]: `pack/0.1`, a game's manifest.
//! - [`rows`]: `rows/0.1`, the rows every game shares (the causes a pack that knows no game reads).
//! - [`folder`]: `pack-folder/0.1`, what a streamer's machine is given for a game: the manifest, the objects, the pack's programs.
//! - [`join`]: a late joiner: the decode's answer at T (the tables as they stand, the snapshot's rows) and how a host hands it on.
//! - [`skin`]: the two laws a viewer applies to a frame (a clip sampled at a time; a vertex skinned), written once so every host agrees.
//!
//! CONTRACT.md beside this file is the text; the golden files under `golden/` are the bytes; `tests/golden.rs` holds them to each other.
pub mod asset;
pub mod codec;
pub mod folder;
pub mod frame;
pub mod join;
pub mod law;
pub mod pack;
pub mod rows;
pub mod skin;

use sha2::{Digest, Sha256};

/// an object's name: the sha256 of its whole bytes (header included)
pub type Name = [u8; 32];

/// the name of these bytes
pub fn name(bytes: &[u8]) -> Name {
    Sha256::digest(bytes).into()
}

/// a name as 64 lower-case hex digits (the form every path and manifest writes)
pub fn hex(n: &Name) -> String {
    n.iter().map(|b| format!("{b:02x}")).collect()
}

/// 64 hex digits as a name (either case)
pub fn unhex(s: &str) -> Option<Name> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let d = |c: u8| (c as char).to_digit(16).map(|v| v as u8);
    let mut n = [0u8; 32];
    for i in 0..32 {
        n[i] = d(b[2 * i])? << 4 | d(b[2 * i + 1])?;
    }
    Some(n)
}

/// the scene form's version, read by MCCR's rule: a newer minor of the same major loads (its unknown sections skipped), a new major is
/// refused by name
pub const SCENE_MAJOR: u8 = 0;
pub const SCENE_MINOR: u8 = 1;
pub const SCENE_FORM: &str = "scene/0.1";
pub const LAW_FORM: &str = "law/0.1";
pub const PACK_FORM: &str = "pack/0.1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// not this kind of object (the four bytes it starts with)
    Magic([u8; 4]),
    /// a major this crate does not read
    Major(u8),
    /// the bytes end before the object does
    Short,
    /// a float that is not a number (refused: its bits differ between processors)
    NaN,
    /// a count, a size or an index past the form's limit, or out of range
    Range(&'static str),
    /// a canonical order broken (sorted lists, sections ascending and once)
    Order(&'static str),
    /// bytes after the object's end
    Trailing,
    /// the manifest's text
    Manifest(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
