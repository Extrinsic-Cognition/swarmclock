//! `rows/0.1`: THE ROWS EVERY GAME SHARES (CONTRACT.md says them in full). A recorder of any game writes them, or the game's pack ASSEMBLES
//! them where the rows are, so a pack that knows no game (Blocks) draws every actor in view. These are the names a reader and a checker hold.
pub const ROWS_FORM: &str = "rows/0.1";
/// the row format every recorder writes: one JSON object a line, UTF-8, newline-ended
pub const FORMAT: &str = "mccr-ndjson/1";

pub const HEADER: &str = "mccr.header";
pub const CAPTURE_START: &str = "mccr.capture_start";
pub const CAPTURE_END: &str = "mccr.capture_end";
pub const SPATIAL_SNAPSHOT: &str = "mccr.spatial_snapshot";
pub const WORLD_EVENT: &str = "world.event";
pub const PLAYER_POSITION: &str = "player.position";
pub const ACTOR_LIFECYCLE: &str = "mccr.actor_lifecycle";
pub const ACTOR_POSE: &str = "mccr.actor_pose";
/// every shared kind
pub const KINDS: [&str; 8] = [HEADER, CAPTURE_START, CAPTURE_END, SPATIAL_SNAPSHOT, WORLD_EVENT, PLAYER_POSITION, ACTOR_LIFECYCLE, ACTOR_POSE];
/// the shared prefixes (a pack's manifest names them in `rows.shared`)
pub const PREFIXES: [&str; 3] = ["mccr.", "player.", "world."];

/// an actor pose's `kind`
pub const ACTOR_KINDS: [&str; 3] = ["player", "creature", "thing"];
/// an actor pose's `act`
pub const ACTS: [&str; 7] = ["idle", "walk", "run", "act", "hit", "fall", "dead"];
/// a lifecycle row's `state`
pub const STATES: [&str; 2] = ["joined", "left"];
/// an actor with no pose row for this long is out of view (microseconds)
pub const OUT_OF_VIEW_US: i64 = 1_200_000;
/// the metres of one cell when the header says none
pub const DEFAULT_CELL_M: f64 = 1.0;

/// a reader keys an actor by FNV-1a 32 of its `actor_id`
pub fn actor_key(actor_id: &[u8]) -> u32 {
    actor_id.iter().fold(0x811c_9dc5u32, |h, &b| (h ^ b as u32).wrapping_mul(0x0100_0193))
}
