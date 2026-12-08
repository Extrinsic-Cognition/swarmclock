# The contract as formats: scene/0.1, law/0.1, pack/0.1 (Nov 16 2026)

solution i dont want spaghetti code for each game"; "think about harmony as a players network... you must not lose track of the
the team's four stages: decision 0015 (game packs).

## The invariant, never lost

Two things cross the wire and nothing else.

1. **PROGRAM, once, named by hash**: a pack's manifest, its law (one WebAssembly module), its tables, and the scene's assets (meshes, clips,
   textures, materials, units). Each object is named by the sha256 of its whole bytes and fetched once.
2. **CAUSES, live**: the recorder's own rows at the game's tick, in the batches the recorder wrote them. Opaque to everything but the law.

Never pixels, never frames, never a stream of baked scenes. A FRAME (below) is made on the viewer by the law the viewer runs, and drawn
there; it never crosses.

| Stage (0015) | Runs | Crosses the wire as |
|---|---|---|
| Capture, Assemble | in the game, on the player's machine | CAUSES (rows) |
| Decode | where the game's files are (publisher, streamer) | PROGRAM: the neutral assets and the pack's tables, by hash; never a raw game file |
| Interpret = the LAW | on the viewer, sandboxed | PROGRAM: one module by hash |
| Draw | on the viewer | nothing |

This crate holds no game and depends on no game's crate. It builds for the Mac, `aarch64-apple-ios` and `wasm32-unknown-unknown`.

## Versions

Each form has a major and a minor, read by MCCR's rule: a newer minor of the same major loads (what it adds is passed over), another
major is refused by name. Every object below carries its major and minor in its head; the manifest carries `"form": "pack/0.1"`
(`pack/0.2` when it names a late joiner's look back: "A late joiner" below). A pack folder's `folder.json` carries `"form": "pack-folder/0.1"`.

## The bytes every object shares

Little-endian, no padding. A float is IEEE (f32 unless said); a NaN is refused on the way in and on the way out (its bits differ between
processors). The head, 12 bytes:

| at | type | field |
|---|---|---|
| 0 | [u8; 4] | magic: `ESMH` mesh, `ESCL` clip, `ESTX` texture, `ESMT` material, `ESFR` frame |
| 4 | u8 | major (0) |
| 5 | u8 | minor (1) |
| 6 | u16 | flags (0) |
| 8 | u32 | the body's length; the object is exactly 12 + this |

At its own minor a reader refuses a byte left over: one object, one encoding, so one name. A newer minor only appends.
A name is the sha256 of the whole object; on paths and in the manifest, 64 lower-case hex digits.

## scene/0.1: the ASSETS

### Mesh (`ESMH`)
The painter's vertex (the 24 bytes the phone's painter already uploads):

| at | type | field |
|---|---|---|
| 0 | f32 x 3 | position in the mesh's own space |
| 12 | u8 x 4 | r g b (the lit colour; under a texture, the light alone), a (the face's opacity) |
| 16 | f16 x 2 | u v (repeat-wrapped) |
| 20 | i16 | layer: an index into the mesh's own `layers`, -1 none |
| 22 | u8 | level (the storey it stands on; an instance's level replaces it) |
| 23 | u8 | rank (drawing priority among faces at one depth; 0 when the game has none) |

Body: `material` (name; all zeros = the default: baked vertex colour, opaque, one-sided) · `layers` (u16 n, n texture names) · `joints`
(u16; 0 = rigid) · `vertices` (u32 n, n x 24 bytes) · one joint a vertex (n x u8, each below max(joints, 1)) · `indices` (u32 n, u32
solid, n x u32; the solid triangles first, then the see-through). Limits: 2^22 vertices, 3 x 2^22 indices, 4096 layers, 256 joints.

### Clip (`ESCL`)
Body: `joints` u16 (1..256) · `between` u8 (0 step, 1 linear) · `keys` u32 · `times` (keys x f32, seconds from the clip's start, the first
at or after 0, strictly ascending) · `rows` (keys x joints x 12 f32, key-major). A joint's transform is a 3x4 affine (three rows of four,
p' = M . [p, 1]), mesh space to mesh space: an affine, not a rotation and translation, because some games scale and shear their joints.
Sampling (`skin::sample`): before the first key the first; at or after the last the last; step takes the last key at or before the time;
linear takes u = (t - t_k) / (t_k+1 - t_k) and each of the twelve values a + (b - a) * u, in f32, in that order.

### Texture (`ESTX`)
Body: `width` u16, `height` u16 (1..4096), `format` u8 (0: RGBA8, sRGB, straight alpha), width x height x 4 bytes, rows from the top.

### Material (`ESMT`)
Body: `shading` u8 (0 baked vertex colour, 1 vertex colour lit by the frame's light, 2 texture times vertex colour, lit) · `alpha` u8 (0
opaque, 1 blended by the vertex's alpha, 2 cut below 128) · `sides` u8 (1 or 2).

### Units
A unit (a map square or any static piece a pack lays) stays the form it is today: an index object and its cells, named by hash, laid where
the game's files are. The frame names a unit by its index's name and places it. A viewer fetches a unit a frame names as it fetches any asset a frame names.

## scene/0.1: the FRAME (`ESFR`)

What a law returns for an instant. The space is the painter's: metres, x east, y up, z south.
Body: `t` (i64, microseconds on the moment's clock, the host's ask given back), then SECTIONS, each `tag u8, length u32, body`, tags
strictly ascending, each at most once. An empty list or an absent value is no section. Every list is in its canonical order, and a reader
at its own minor re-encodes and refuses bytes that are not the frame's one encoding.

| tag | section | body |
|---|---|---|
| 1 | units | u16 n; each: index name, origin f32 x 3. Each unit once; a placement names a unit by its position here |
| 2 | instances | u32 n, strictly ascending by id; each: `id` u32 (the law's own, the same across frames while it is the same thing), `flags` u8 (0), `level` u8 (255: the mesh's own), `mesh` name, `transform` 12 f32 (mesh space after its joints to the scene), `pose` u8 and its body: 0 rest; 1 clip (clip name, `time` f32 seconds into it); 2 palette (u16 n at most 256, n x 12 f32, joint k is row k) |
| 3 | light | the one light rig, colours 0..1 sRGB: `sky` 3, `ambient` 3, `sun_dir` 3 (towards the sun, unit), `sun` 3, `fog` 3, `fog_near`, `fog_far` (metres; 0, 0 none): 17 f32 |
| 4 | placements | u32 n, strictly ascending by (unit, placement); each: `unit` u16, `placement` u32 (its cell's place in the unit's index << 16 | its place among that cell's placements, so a viewer hides it reading that cell alone), `shown` u8. Only those that differ from the unit as laid |
| 5 | effects | u32 n, strictly ascending by (at, id); each: `id` u32, `kind` u16 (0 text, 1 sound, 2 hit, 3 mark: a mesh shown at pos; a viewer passes over a kind it does not know), `at` i64, `until` i64 (µs; the frame lists every event with at <= t < until; a viewer fires one the first frame it sees its id), `on` u32 (an instance, or 0xFFFFFFFF), `pos` f32 x 3 (relative to `on` when it has one), `asset` name (zeros none), `param` u32, `text` (u16 n at most 1024, UTF-8) |
| 6 | camera | the camera the law suggests (a viewer may take its own): `eye` 3, `target` 3, `fov_y` (radians), +y up: 7 f32; then `field` u8: 0 `fov_y` is the vertical field at every aspect, 1 it is the vertical field at aspect 1 with the horizontal field held (a lens across the frame's width: at aspect a the vertical field is 2 atan(tan(fov_y / 2) / a), `Camera::fov_y_at`). A law's camera is a function of the rows and the tables only, never of what a viewer happens to hold |
| 7 | cut | `levels` u8 (levels 0 .. levels - 1 drawn; 255 all), `subject` u32 (the instance the cameras follow, or 0xFFFFFFFF) |

THE SKIN LAW (`skin::skin`): a vertex's place = T . (J[joint] . [p, 1]); a rest pose, or a joint past the palette, is the identity. Each row
is ((m0 x + m1 y) + m2 z) + m3, in f32.

The golden frame (`golden/frame.esfr`, 824 bytes, sha256 `6018aaf9…`) carries every section; `tests/golden.rs` makes it from invented
numbers and holds it, the five other golden objects and `golden/NAMES` byte for byte.

## law/0.1: what a game's law is to a host

One WebAssembly module, named by its hash, that **imports nothing** (a module with any import is refused: no clock, no randomness, no
host call that could differ between two hosts) and exports:

| export | signature | what |
|---|---|---|
| `memory` | memory | its one memory, a declared maximum at most the manifest's `memory_pages` |
| `law_abi` | () -> i32 | (major << 8) \| minor: 0x0001 |
| `law_alloc` | (len i32) -> i32 | where the host may write len bytes (valid until its next call into the law) |
| `law_table` | (index i32, ptr i32, len i32) -> i32 | ONE PART of the manifest's table `index` (its place in `tables`); a table's parts in their order; 0 or an error |
| `law_rows` | (seq i64, ptr i32, len i32) -> i64 | one batch of causes, seq 0, 1, 2 ... with no gap; returns the REACH (the latest row time held, µs on the moment's clock) or an error |
| `law_frame` | (t i64) -> i32 | the frame at t (µs), any t, both ways; its length, or an error |
| `law_out` | () -> i32 | where the last frame's bytes stand (until the next call) |

Errors: -1 bad bytes, -2 out of order, -3 not ready, -4 a limit.

**Tables in, by parts.** A table is a list of PARTS, each an object named by its hash (a finished moment usually has one part a table).
The host hands the law every part the manifest names, table by table in their order, before any rows. A live stream's further parts
arrive between any two batches: a batch may bring `needs`, an ordered list of `{table, sha256, bytes}` the host hands the law (by
`law_table`, the same instance, nothing replayed) before that batch's rows. The law gives the same frames whatever the parts'
boundaries, as it must for batches: one table handed whole to one instance and in several parts to another make byte-equal frames. To
the transport these are opaque names. So a stream's manifest never changes during it: the law's hash and the first parts once, then
parts in order.

**Rows in.** A batch is the recorder's own rows as it wrote them, unparsed by the host (for MCCR, newline-ended JSON lines; one live
append is one batch; a moment's slice is cut at line ends into batches of at most 1 MiB). The law gives the same frames whatever the
batch boundaries. A batch lost on the wire is fetched again: the law is never handed a gap.

**What a frame may read.** The frame at t is a function of the tables and the rows whose time is at most t + `lookahead_us` (the manifest
says it). A host asks for t only once the reach is at least t + lookahead: so a live viewer about a second behind and a viewer of the
finished moment make the same bytes for the same t.

**How a pack chooses its lookahead** (the method OSRS's was chosen by, Nov 16 2026). Every 100 ms of `lookahead_us` is 100 ms of every
viewer's delay behind the play, and it is set by the longest gap between two samples the law bridges, not by the game's usual motion.
Measure the game's own gaps on real takes (each sample to the next, for each kind of sample the law interpolates), as a distribution: the
median, p99, p99.9 and the share past each candidate. Choose the smallest that the usual cadence and its jitter stay under, and read a
longer gap as a hole every viewer reads alike (held, then a step), so EQUAL holds. Write the number and the share past it beside the
constant. OSRS: tick poses every 0.600 s (median), 0.701 s at the p99; 0.75 s leaves 0.27 % of pose gaps and 1 moving client-tick gap in
84,003 as holes (0.65 s would leave 6.6 %): `lookahead_us` 750,000.

**Asking ahead.** A host may ask the law for a frame AHEAD of the one it draws (a viewer plays about a second behind the newest rows),
only to learn early the assets that frame names, and fetch what it lacks. It costs nothing but fuel, and changes nothing: a frame is a
function of the instant, the tables and the rows. Assets need no announcement: a frame names them by hash and a viewer fetches a name
it lacks. An instance whose mesh has not landed is drawn as its box or not at all, and never holds the moment.

foundation 2: "every screen is a replicator that draws its own view and predicts the present. The latency target is zero; a flush window is
not a floor"). A law whose manifest names `present.bound_us` (pack/0.3) may be asked a frame at ANY t up to the rows' reach R (the latest
row time held) plus that bound; the door is the same `law_frame`. Three bands:
- t + `lookahead_us` at or before R: today's frame, byte for byte (the equality every pack owes, whatever the batching, a joiner's too).
- t at or before R, past R - `lookahead_us`: the frame the rows held give (a pure function of them; it may differ from the full reach's).
- t past R, the capture not ended (no `mccr.capture_end` held): PREDICTED. Each body's place is carried on from its own last samples (the
  pack says how: OSRS its last client-tick speed, or its last tile step, for at most 0.3 s, then held), its look and animation as at t, the
  camera on the predicted player; what no row has said yet (a new look, a spawn, an effect) appears when its row arrives. A new batch moves
  R, and a body then goes from where the batch before predicted it to where the new rows put it, never a jump: the offset let go linearly
  from R over at least 0.25 s, at most 4 tiles a second (OSRS's numbers). Past R + `present.bound_us` the frame is the bound's (held), and a
  host says the streamer paused.
A predicted frame is a pure function of the rows the law was given, their batches and t: two viewers fed the same batches draw the same
frame; a late joiner draws what a viewer from the first row draws once their last two batches are the same. Equality between hosts is owed
at a reach, never across reaches. A host knows which band it is in from what it already holds (t, the reach `law_rows` returned, the
manifest's lookahead and bound), so the frame's form carries no flag. A host that reads pack/0.1 or pack/0.2 never asks past R minus the
lookahead and draws as before. OSRS, measured over the five takes at an instant every 100 ms (tests/the_law_predicts_the_present.rs):
the picture drawn at the present instead of 0.75 s behind, a body off by more than half a cell 4.39 % of the time with the recorder
posting every second, 0.81 % every 250 ms, 0.39 % at every row.

**One camera a frame.** A frame offers one camera (its section 6), the one a viewer draws from first: a live stream's is the streamer's own
when the rows carry it (OSRS: the game's camera of the last `osrs.camera` row, held and moved with the player), else a follow the law
raises over cover by a rule that reads none; a made moment's is its `reel.cut` row's. A second camera to choose from is not carried: it
would cost every viewer its bytes in every frame for a choice most never make, and a viewer that wants another view orbits its own from
the frame's instances. Nothing in the frame's form changed for this (Nov 17 2026).

**Not in the frame: how long it holds** (the coordinator's ruling, Nov 16 2026). A frame does not say when its content next changes, and nothing
leaves it so that it could: two viewers giving the same bytes outweighs the calls it would spare; not proposed again without a phone's numbers.

**Drawing levels.** An instance whose `level` (or, at OWN_LEVEL, a vertex whose level) is at or above the cut's `levels` is not drawn.

**Determinism.** WebAssembly's integer and float arithmetic is the same on every host except a NaN's bits, and a NaN never leaves (the
frame refuses it). The law brings its own maths (a pure-Rust libm compiled into the module; never a host's `sin`), and the same source
built natively uses the same libm, so the native law and the module give byte-equal frames: proven per pack (OSRS's is piece 2). Refused
features: threads, SIMD, relaxed SIMD, memory64, exceptions, GC, multi-memory, tail calls. Allowed beside the MVP: mutable globals,
sign extension, saturating float-to-int, multi-value, bulk memory. One encoding beside them: `call_indirect`'s table index written in five
bytes (0 as an overlong LEB), as rustc's wasm32 output writes it, which a strict reader takes for reference types; every other
reference-typed construct (`ref.*`, `table.*` beyond bulk memory's, a table of another type, a second table) is refused.

**Limits.** Memory: the manifest's `memory_pages` (at most 4096 pages, 256 MiB). Time: counted in instructions, never in wall time, so a
law refused on one host is refused on every host with the same meter: `fuel_per_frame` in law/0.1 is wasmi 1.x fuel (an iPhone app may
not compile code at run time, so the phone's host is an interpreter). A frame past its fuel is not drawn and the host says so. `law_table` and `law_rows` are given the manifest's `fuel_per_batch`, or 64 frames' fuel (`fuel_per_frame` x 64) when it names none;
`law_alloc`, `law_abi` and `law_out` 64 frames'; the same on every host; a call past its budget ends the instance. Fuel depends on
the law's history (the first frame pays its allocator's growth, a batch the rows before it), so "refused on every host" holds for the
same sequence of calls with the same bytes, never for one call taken alone.

## pack/0.1: a game's manifest

JSON in one encoding (keys sorted, no space: what serde_json writes for a value), named by the sha256 of those bytes. The golden one,
for a game invented here, `golden/pack.json`:

```json
{"form":"pack/0.1","game":{"label":"box-game","name":"The Box Game"},"law":{"abi":"law/0.1","fuel_per_frame":2000000,"lookahead_us":600000,"memory_pages":512,"sha256":"1111…"},"live":"live","look":["blocks","install","grant"],"rows":{"format":"mccr-ndjson/1","prefix":"box-game.","shared":["mccr.","player.","world."]},"scene":"scene/0.1","tables":[{"name":"bodies","parts":[{"bytes":4096,"sha256":"2222…"},{"bytes":512,"sha256":"2323…"}]},{"name":"clips","parts":[{"bytes":1024,"sha256":"3333…"}]}]}
```

| field | what |
|---|---|
| `form` | `pack/0.1` |
| `game.label`, `game.name` | the one word (a-z 0-9 -) every path and row prefix uses; the name people say |
| `rows.prefix` | the game's own rows: the label and a dot; empty for a universal pack that reads only the shared rows (rows/0.1), which then names them in `rows.shared` |
| `rows.shared` | the shared prefixes the law also reads (the rows every recorder writes) |
| `rows.format` | the rows' form as the recorder writes them |
| `law.sha256`, `law.abi` | the module; `law/0.1` |
| `law.memory_pages`, `law.fuel_per_frame`, `law.lookahead_us` | its limits and its look past t |
| `law.fuel_per_batch` (optional) | the budget of one `law_rows` and of one `law_table`; absent, 64 frames' (`fuel_per_frame` x 64). A pack whose frames are cheap and whose batches are heavy names it, so `fuel_per_frame` stays a frame's |
| `tables` | `{name, parts: [{sha256, bytes}]}`: the pack's own data, opaque to the host (a game's ids to asset names, its clips' joints, its light presets); the parts that stand when the moment or the stream starts; `law_table`'s index is the table's place in this list |
| `scene` | `scene/0.1` |
| `look` | where the look comes from, `blocks` first and always: `install` (the viewer's own install of the game), `clip` (what the player's clip carries), `grant` (the publisher's grant) |
| `live` | `live` (the rows can be read while the game is played) or `after-play` |
| `join.look_back_us` (`pack/0.2`) | the longest a frame at t reads behind t, µs: the pack's decode answers a late joiner ("A late joiner" below); absent, a joiner is fed from the first row |

## rows/0.1: the rows every game shares

What a recorder of ANY game writes, so that a pack that knows no game (Blocks, the look every game has from its first stream) draws its
world and every actor in it. Rows are causes: facts at the game's tick, never pixels and never a scene. The draft this adopts is
`harmony-blocks-pack/ROWS-EVERY-GAME-SHARES.md`; `kit rows check` holds a file of rows to it. The names are `src/rows.rs`.

**Every row** is one JSON object a line (`mccr-ndjson/1`), UTF-8, newline-ended, with `type` (a shared kind below, or the game's own
`<game>.<kind>`), `elapsed_s` (seconds on the moment's clock, the capture's start 0; a reader takes µs as round(elapsed_s x 10^6)),
`user_id` (the RECORDING player, on every row, the lifecycle rows included) and `payload`. The header is the one row without `elapsed_s`,
the first line.

**Space**: cells, `x` east, `y` up, `z` south (minus the game's north), one cell `spatial.cell_m` metres (the header; absent, 1). A cell
[x, y, z] is the box from (x, y, z) to (x + 1, y + 1, z + 1); an actor's `coords` is the centre of its footprint at its feet. **Yaw**:
degrees clockwise seen from above, 0 facing north (-z), 90 east.

| `type` | payload | written |
|---|---|---|
| `mccr.header` | `actors` [{id, color}], `spatial.cell_m` | once, first |
| `mccr.capture_start`, `mccr.capture_end` | `scope`, `reason` | at the start and the end |
| `mccr.spatial_snapshot` | `cells` [[x, y, z, material]] (`air` and its kin empty) | when the recorder sees the world |
| `world.event` | `kind`, `at` {x, y, z}, `before`, `after` | when a cell changes |
| `player.position` | `coords`, `yaw` (the real facing), `plane` | the recording player at the game's tick |
| `mccr.actor_lifecycle` | `actor_id`, `state` (`joined`, `left`) | when an actor comes into view or goes |
| `mccr.actor_pose` | `actor_id`, `kind` (`player`, `creature`, `thing`), `coords`, `yaw`, `height_m`, `act` (`idle`, `walk`, `run`, `act`, `hit`, `fall`, `dead`) | every actor in view, at the game's tick |

An actor with no pose row for 1.2 s is out of view; a reader keys an actor by FNV-1a 32 of `actor_id`; the recording player's own pose
rows use its `user_id`.

**A recorder that writes only its game's own rows**: its pack ASSEMBLES the shared ones where the rows are (the streamer's machine, the
publisher), decision 0015's Assemble stage, and the wire carries the assembled rows. OSRS's: `harmony-osrs/src/assemble.rs` (a pose row
from the recorder's own samples at their own time, so it reads no row after it; `joined` and `left` where the recorder wrote none; the
header's `cell_m`; the lifecycle rows' `user_id`).

## A late joiner: the tables as they stand and the snapshot

A viewer who arrives at T, an hour into a stream, is handed what a viewer from the first row holds at T, made small, and nothing else:
the tables as they stand and a SNAPSHOT, rows that bring a fresh law to the law's state at T. A snapshot is rows, in the rows' own form,
so the law's doors do not change: no new export, no state crosses, the joiner's law makes its own state from causes as every law does.
The names are `src/join.rs`.

**What a pack's decode answers at T** (T is the end of any batch it was fed; it answers whenever asked, as often as asked):

1. **The tables as they stand**: for each table, by its index, every part of the decode's own that a law needs at T, in the order the law
   takes them, each named by its sha256. A part said earlier and since superseded (OSRS: a square's heights laid again, a unit's hidden
   placements) is left out; a part said earlier and still standing is said again, by the same name, so a viewer that holds it fetches
   nothing. The manifest's start parts are not in it (the host has them).
2. **The snapshot**: rows of the pack's own and the shared forms (rows/0.1), the header first, whole lines, each newline-ended, none as long
   as a batch (`join::check_snapshot`). Its rows need not be rows the recorder wrote (OSRS's carry the latest of each key, folded, and a row
   of its own kind for what no row says, `osrs.snapshot_squares`); they are causes a law reads like any other.

The same batches give the same answer, whatever process or map order made it: a join is program, named by the hashes of its bytes (OSRS's
snapshot orders every row it makes by time, then key).

**What a joiner is handed, in this order**: the manifest and the law by hash (as any viewer); the manifest's start parts; the join's parts
(`law_table`, table by table); the snapshot's rows as batches cut at line ends, seq 0, 1, ... (`join::batches`, `law_rows`); then the
live batches after T, the seq continuing with no gap, each with its `needs` as any live viewer gets them. The first live batch is the one
after the batch the join was asked at; a host keeps each join beside the batch it closes. Assets are not in the join: a frame names them
by hash and the joiner fetches what it lacks, from the host that kept every asset any answer carried.

**The equality a pack must pass.** At joins spread over a take (at least one a minute, from the first minute to the last), a joiner's
frame at every t after T that a host may ask (the reach at least t + `lookahead_us`) is byte-equal to the frame of a law fed from the
first row. A frame at or before T is not owed. OSRS's, natively at T every 60 s of every take: 59 of 59 joins, 6,636 of 6,636 frames
(`harmony-osrs/tests/the_late_joiner.rs`); through the host, 29 joins, 1,555 of 1,555 frames
(`harmony-osrs-law/tests/the_module_through_the_host.rs`); through the decode as a process, the answer read off its stdout,
29 joins, 1,555 of 1,555 frames (`harmony-osrs-law/tests/the_join_through_the_decode.rs`).

**The bound.** A snapshot's size depends on the scene (the actors, objects and squares in it) and on the law's look back, never on the
stream's age: what is older than the look back reaches it only as the latest of each key. The pack names its LONGEST LOOK BACK, the
furthest a frame at t reads behind t, in the manifest (below), at most ten minutes (`join::MAX_LOOK_BACK_US`): a law that reads further
keeps state of the stream's age and is no pack for a join. OSRS's is 12 s (`harmony-osrs/src/snapshot.rs` WINDOW_S): a frame at t
reads tick poses back 10 s (an effect's start), samples back 1.5 s (a held sample) and the catch-up smoothing back one gap before a
jump; 12 s covers them all, and its rows go verbatim. Measured on the takes: the snapshot 0.79 to 0.92 MB raw, 54 to 61 KB deflated, the
same at minute 1 and at the last minute (791 KB at 30 s, 835 KB at 570 s); the tables as they stand 240 to 398 KB raw.

**The rules the two faults taught** (OSRS's first joiner gave 49 of 59 joins equal, Nov 16 2026):

- **No id in a frame may depend on the order rows were met.** OSRS numbered an actor by its place in the order its track was first met;
  a joiner meets fewer tracks, so its numbers differ. An id is a function of the row's own content: OSRS's actor is FNV-1a 32 of its
  track's id (as rows/0.1 keys an actor), its spawned objects a hash of their time and key.
- **No id may be an index into a list a late joiner does not rebuild.** OSRS named an effect by its pose's index in the actor's list of
  poses, a list a joiner holds only from T - 12 s; the effect is now named by a hash of its track's id and its start.

The same holds for any number a frame says that a law could count from the first row (a serial, a running total): a joiner's law counts
from its snapshot, so the pack puts the total in a snapshot row, or the frame does not say it.

**A pack with no snapshot is allowed.** Its joiner is handed the chain from the first row, which is correct by definition: the cost
grows with the stream's age, never the bytes of a frame. A finished moment of a few minutes needs nothing more, and a pack is still a pack
on the day its decode cannot fold its rows. A host may refuse a late join past its own budget (rows or seconds to replay), and says so;
it never hands a joiner a part of the chain. A pack whose tables stand whole in its manifest (the kit's `decode: none`) has no decode to
ask, so no join: its joiner replays.

**The manifest says it.** A pack that answers a join writes `"join": {"look_back_us": <µs>}` and the form `pack/0.2`; every other byte is
pack/0.1's (`join::encode`, `join::decode`, `join::look_back_us`). A pack/0.1 reader loads it as a newer minor and passes `join` over, so
it feeds the chain from the first row as before; a pack/0.1 manifest still names no join and stays valid everywhere. OSRS's:
`{"form":"pack/0.2",...,"join":{"look_back_us":12000000},"law":{...},...}` (`osrs-kit-folder`).

**The decode as a process** (the kit's `"decode":"command:<path>"`, KIT.md "A decode as a process"): after any answer, a host whose
manifest names a join may write the u32 `0xFFFF_FFFF` (`join::JOIN_ASK`) where a batch's length would stand. The decode answers, before
it reads on: `parts`, then for each part `table`, `length`, `length` bytes (the tables as they stand at the last batch it read, all of
them, a part it gave before included), then `length`, `length` bytes (the snapshot); little-endian u32s, no assets (`join::answer`
writes it, `join::read_answer` reads it). The ask changes nothing after it: the next batch is answered as if no ask came. A host asks
only after the decode's first batch (before it, a joiner starts from the first row anyway), and never asks a decode whose manifest names
no join (a decode of pack/0.1 reads the ask as a 4 GiB batch). OSRS's: `harmony-osrs-law/src/bin/osrs-decode.rs`.

## pack-folder/0.1: what a streamer's machine is given for a game

from its PACK FOLDER and holds no line of the game: it spawns the pack's own programs from the folder, as processes. Adding a game to a
streamer's machine is a pack folder and the game's own files, nothing else. The names are `src/folder.rs`.

**The folder.**

| path | owner | what |
|---|---|---|
| `pack.json` | the contract | the manifest: pack/0.1, or pack/0.2 naming a join ("A late joiner") |
| `objects/<hex>` | the contract | the law and every part the manifest names at the start, each under the sha256 of its bytes |
| `folder.json` | the contract | `pack-folder/0.1`: the pack's programs, when a host opens a stream, the game's files the programs need, by name |
| the programs | the pack | executables at the paths `folder.json` names (relative, inside the folder: no `..`, no root) |
| `kit.json` | the kit (KIT.md) | the proof kit's own file (rows, clock, window, scene, and its `decode` until the kit reads `folder.json`) |

`folder.json`, one encoding (keys sorted, no space), a newer minor of major 0 loaded with what it adds passed over. OSRS's:

```json
{"assemble":"command:osrs-assemble-proc","decode":"command:osrs-decode","form":"pack-folder/0.1","needs":[{"env":"OSRS_CACHE","says":"Old School RuneScape's own cache, the folder its launcher keeps the game's files in"}],"open":"first-part","units":"command:osrs-units"}
```

| field | what |
|---|---|
| `form` | `pack-folder/0.1` |
| `decode` | `command:<path>`, or `none` when the tables stand whole in the manifest (then no join: a manifest naming one is refused) |
| `assemble` (optional) | `command:<path>`; absent, the recorder's rows are the causes as they are |
| `units` (optional) | `command:<path>`; absent, the pack's frames name no unit a host lays |
| `open` | `at-once` (the stream opens at its first batch) or `first-part` (once the decode has said its first part: a law that draws nothing before its place) |
| `needs` | `[{env, says}]`: each of the game's own files the programs read, as an environment variable the streamer sets and what it is in words a streamer reads; never where it is (a `says` with a `/` or `\` is refused). A host that lacks one tells the streamer `says`, by name |

`folder::check` is what a host runs before it spawns anything: the manifest, `folder.json`, the law and every start part present under
its own name and length, a decode when the manifest names a join.

**Every program** runs with the folder as its working directory, the host's environment and the `needs` the streamer gives. It reads
stdin and writes stdout, every number a u32 little-endian; it logs on stderr only (a host may show it, never parses it); it ends when its
stdin closes. The same input in the same order gives the same bytes, in any process (no map order, no clock, no randomness reaches an
answer).

**How a host bounds and refuses a program.** Every read of an answer is bounded (`folder::READ_S`, 30 s, unless the streamer gives
another: a decode's first batch may build a place). A length past `folder::MAX_ANSWER` (256 MiB), a count past `folder::MAX_COUNT`
(65,536), a part of a table the manifest does not name, a units answer whose first file is not its index: nonsense. On a program that
will not start, ends mid-answer, hangs past the bound or answers nonsense, the host ends the cast (or the job) with words a streamer reads
(`folder::Fault::words`: "the pack's decode ended mid-answer (exit status: 3): the cast ends", "the pack's decode gave no answer within 3 s:
the cast ends (its program hangs)", "the pack's decode answered nonsense (a length of 2147483647 bytes): the cast ends"), closes every
program's stdin, gives each `folder::END_GRACE_MS` (1 s) and ends what is left: nothing of the pack is left running. Never a stall, never a
retry that hides it.

**The five, decided:**

- **decode: the contract's stage, as before** (KIT.md "A decode as a process"; the join ask, "A late joiner"). The folder adds only where
  it runs (its working directory, its `needs`), the bound, and that a host asks a join only of a decode whose manifest names one.
- **assemble: the contract's stage, optional (decision 0015's Assemble), the wire's protocol adopted.** In: `length`, a batch of the
  recorder's rows (whole lines); out: `length`, the batch's assembled rows (whole lines; 0 for none). `folder::ASSEMBLE_END`
  (`0xFFFF_FFFE`) in place of a length says the capture ended; the answer is what the end owes (the actors still in view leaving). Two
  rules beside it: the assembly is a function of the rows in order, whatever the batching (OSRS: `the_assembly_is_a_function_of_the_rows`),
  so a moment and a live cast of the same rows are one chain; and a new capture is a new process (nothing is fed after the end). The
  decode, the law and a join all read the assembled rows; the wire carries them.
- **units: the contract's stage, optional.** A scene's unit (scene/0.1: a map square or any static piece a pack lays, named by its index
  in a frame) is laid where the game's files are, so a pack whose frames name units gives their files. In: `length`, a table part the
  decode answered; out (`folder::units_answer`, `folder::read_units`): `units`, each `key` (the pack's own number for the unit, the same
  unit always the same key: a ledger's), the index's name (32 bytes), `files`, each `length, bytes`, the index first, none for a unit the
  program gave before in its run. A host lays each file as an object and runs units off the casting thread (OSRS: a place is seconds).
- **open: the pack's fact, optional (`open`), default `at-once`.** Whether the law draws anything before its first part is the pack's
  knowledge, not the host's; a host cannot learn it without drawing.
- **partial: not the pack's.** The suffix of a recorder's growing file (`.harmony.partial`) is the recorder's, and a recorder writes
  for any game; the host takes it from the streamer's line or the recorder's own word, never from a pack folder.
- **slice: not the pack's; it leaves the folder.** A made moment is a WINDOW of the assembled rows [from, to] and a `reel.cut` row (the
  person's camera, a shared row), started from the contract's own join at the window's first instant: its start is the join's parts and
  snapshot (by the decode the folder already runs, fed the rows to `from`, any row boundary being a batch's end), its causes the window's
  rows, and the start's names are read from the law through the host, as the wire already reads them. What chooses the window is the
  person's job (its start, end, caption, camera), which knows no game; nothing pack-own is left. It holds for OSRS: the decode and the
  assembly are batching-independent and the join is proven at any batch's end (29 joins, 1,555 of 1,555 frames through the decode as a
  process). What it changes, measured on live/edge11j: today's moment's start bundle is 58.3 KB deflated at the median (the causes 20.8
  KB of it); a joined start adds the tables as they stand (27 to 42 KB deflated) and the snapshot (54 to 61 KB), about 100 to 125 KB in
  all, about twice, in the same round trips (one start bundle). Its frames equal the live stream's at the same instant, which today's need
  not: today's moment is a fresh law on the slice's rows alone, so every made moment's bytes and names change once (a new edge, the
  wire's), and equality with today's moments is not kept. What the record still owes, and is not a slice: the moment's atlas facts (its
  `reel.atlas` row, the pin's square, its name and ground), which the publisher's job reads from the game's files today and the cloud
  drafts' record does not carry yet: a pack's facts, a stage of their own if a reader asks for them, never the slice's program.

**The game's own files** are never in a folder: the folder names them (`needs`); the streamer's machine has them and says where.

**What a law carries, and how it is built.** A law is fetched by every viewer by its name, so the name is the sources' and the
compiler's, never the machine's. A law is built at one fixed place, made one cargo workspace over every local crate it declares, with
every spelling of that place (the path as given and its real path: on macOS `/tmp` is a link and the compiler writes `/private/tmp`),
cargo's home and the toolchain's folder remapped to fixed words (`src`, `cargo`, `rust`), so the same sources under the same named compiler
give the same bytes wherever they were checked out. One workspace, because cargo names a crate outside a workspace's root by its whole
path and that name orders the code: remapping alone left OSRS's law changing with the place's length. The recipe is the kit's, one for
every pack (`kit law`, `harmony_proof_kit::law_build`, lane/the-law-host cece85ceda). The only absolute paths a law may carry are the
public compiler's, `/rustc/<40 hex commit>/` (its standard library's sources) and `/rust/deps/` (its prebuilt standard library's vendored
crates): the same on every machine with that compiler, naming no one. `folder::machine_paths` returns every other absolute path in a law
(a `/` run of two folders or more after a byte that is no path character, or a drive's `X:\`), and a host refuses a law where it finds
any. The rule names what may stay, never a list of homes: a list missed the build place under `/private/tmp` the day it was met (Nov 17
2026), and the next place would be missed the same way. Measured: the recipe's laws, OSRS b099d82f15a2... 327,405 B and Blocks
4d3b41e9d7c9... 94,305 B, carry 13 and 9 of the compiler's paths and no other; OSRS's law built by the recipe from this lane's tree gives
the same name.

**A law's name is owed only under the compiler the pack names** (`rustc -vV`'s release and commit). The pack names it in its recipe, the
kit's `kit.json` under `law` (`law.toolchain`, beside the flags and each local crate's sources' sha256), and nowhere a host reads:
nothing that runs a law needs its compiler, since a host takes a law by its name and never rebuilds it; only who rebuilds it (the
pack's author, a verifier holding the sources) does, and the recipe is what they hold. So neither the manifest (whose bytes would change
for every viewer, for a fact no viewer reads) nor `folder.json` (a streamer's, who does not build) carries it, and every reader of
pack/0.1, pack/0.2 and pack-folder/0.1 stays valid. A rebuild under another compiler is a new law with a new name.

## Not decided here, or owed by another piece

  wire's builder carries `needs` on a live batch.
- **The sound's asset form** (kind 1's `asset`) is a later minor's.
- **A snapshot from a pack with no decode** (`decode: none`): a law that answered its own snapshot would need a door, and the law's doors do
  not change for a join; not proposed without a pack that needs it.
- **Fuel** is wasmi's meter; a second interpreter would need its own number in the manifest.
- **Apple's rule on a module an app fetches** has not been read by anyone.
