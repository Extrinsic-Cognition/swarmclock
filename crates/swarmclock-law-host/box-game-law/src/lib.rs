//! THE BOX GAME'S LAW: a tiny law written for the host's proof, for the golden manifest's invented "box-game". No real game in it.
//!
//! Rows (invented, in the recorder's form mccr-ndjson/1: `type`, `elapsed_s`, `user_id`, `payload`):
//!   box-game.at    payload {"id":<u32>,"body":<u32>,"x":<f32>,"z":<f32>}   a box is at (x, 0, z) at t
//!   box-game.say   payload {"id":<u32>,"text":"<words>"}                 words over a box for two seconds
//!   player.subject payload {"id":<u32>}                                  the box the cameras follow from t
//!   any other row (mccr.*, world.*, ...) is passed over
//! Tables: 0 `bodies` and 1 `clips`, each a stream of 36-byte records (body u32 LE, then a 32-byte name: the body's mesh, or its clip),
//! handed in parts cut anywhere; a later record of the same body wins.
//! The frame at t reads only rows at or before t + LOOKAHEAD_US, so a live host and a host of the finished moment make the same bytes.
use swarmclock_contract::frame::{Camera, Cut, Effect, Frame, Instance, Kind, Light, Pose, ALL_LEVELS, FIELD_VERTICAL, NONE, OWN_LEVEL};
use swarmclock_contract::Name;

#[cfg(not(target_arch = "wasm32"))]
pub mod sample;

/// the manifest's `lookahead_us`
pub const LOOKAHEAD_US: i64 = 600_000;
/// how long words stay over a box
pub const SAY_US: i64 = 2_000_000;
const RECORD: usize = 36;

#[derive(Clone, Copy)]
struct Key {
    t: i64,
    x: f32,
    z: f32,
}

struct Track {
    id: u32,
    body: u32,
    keys: Vec<Key>,
}

struct Say {
    n: u32,
    at: i64,
    id: u32,
    text: Vec<u8>,
}

#[derive(Default)]
pub struct Law {
    parts: [Vec<u8>; 2],
    /// (body, name) for each table, in the order the records came
    named: [Vec<(u32, Name)>; 2],
    carry: Vec<u8>,
    next_seq: i64,
    reach: i64,
    tracks: Vec<Track>,
    says: Vec<Say>,
    subjects: Vec<(i64, u32)>,
}

/// the text after `"key":` in a line
fn field<'a>(line: &'a [u8], key: &str) -> Option<&'a [u8]> {
    let k = key.as_bytes();
    let mut i = 0;
    while i + k.len() + 3 <= line.len() {
        if line[i] == b'"' && line[i + 1..].starts_with(k) && line[i + 1 + k.len()..].starts_with(b"\":") {
            return Some(&line[i + k.len() + 3..]);
        }
        i += 1;
    }
    None
}

fn number<T: core::str::FromStr>(line: &[u8], key: &str) -> Option<T> {
    let v = field(line, key)?;
    let end = v.iter().position(|&c| c == b',' || c == b'}').unwrap_or(v.len());
    core::str::from_utf8(&v[..end]).ok()?.trim().parse().ok()
}

fn string(line: &[u8], key: &str) -> Option<Vec<u8>> {
    let v = field(line, key)?.strip_prefix(b"\"")?;
    let end = v.iter().position(|&c| c == b'"')?;
    Some(v[..end].to_vec())
}

fn lookup(named: &[(u32, Name)], body: u32) -> Option<Name> {
    named.iter().rev().find(|(b, _)| *b == body).map(|(_, n)| *n)
}

impl Law {
    pub fn new() -> Law {
        Law::default()
    }

    /// one part of table `index`; 0, or -1 (no such table)
    pub fn table(&mut self, index: i32, part: &[u8]) -> i32 {
        let Some(buf) = usize::try_from(index).ok().and_then(|i| self.parts.get_mut(i)) else { return -1 };
        buf.extend_from_slice(part);
        let whole = buf.len() / RECORD * RECORD;
        for r in buf[..whole].chunks_exact(RECORD) {
            let body = u32::from_le_bytes(r[..4].try_into().unwrap());
            self.named[index as usize].push((body, r[4..].try_into().unwrap()));
        }
        buf.drain(..whole);
        0
    }

    fn line(&mut self, l: &[u8]) {
        // the row's time: `elapsed_s` seconds as microseconds, rounded half away from zero
        let (Some(t), Some(ty)) = (number::<f64>(l, "elapsed_s").filter(|s| s.is_finite() && s.abs() < 9e9).map(|s| libm::round(s * 1e6) as i64), string(l, "type")) else { return };
        self.reach = self.reach.max(t);
        match ty.as_slice() {
            b"box-game.at" => {
                let (Some(id), Some(body), Some(x), Some(z)) = (number(l, "id"), number(l, "body"), number::<f32>(l, "x"), number::<f32>(l, "z")) else { return };
                if !x.is_finite() || !z.is_finite() {
                    return;
                }
                let at = match self.tracks.binary_search_by_key(&id, |k| k.id) {
                    Ok(i) => i,
                    Err(i) => {
                        self.tracks.insert(i, Track { id, body, keys: Vec::new() });
                        i
                    }
                };
                let tr = &mut self.tracks[at];
                tr.body = body;
                let k = tr.keys.partition_point(|k| k.t <= t);
                tr.keys.insert(k, Key { t, x, z });
            }
            b"box-game.say" => {
                let (Some(id), Some(text)) = (number(l, "id"), string(l, "text")) else { return };
                let n = self.says.len() as u32;
                self.says.push(Say { n, at: t, id, text: text.into_iter().take(1024).collect() });
            }
            b"player.subject" => {
                let Some(id) = number(l, "id") else { return };
                let k = self.subjects.partition_point(|s| s.0 <= t);
                self.subjects.insert(k, (t, id));
            }
            _ => {}
        }
    }

    /// one batch, seq 0, 1, 2 ...; the reach, or -2 out of order
    pub fn rows(&mut self, seq: i64, batch: &[u8]) -> i64 {
        if seq != self.next_seq {
            return -2;
        }
        self.next_seq += 1;
        self.carry.extend_from_slice(batch);
        let mut carry = core::mem::take(&mut self.carry);
        let mut start = 0;
        while let Some(n) = carry[start..].iter().position(|&c| c == b'\n') {
            self.line(&carry[start..start + n]);
            start += n + 1;
        }
        carry.drain(..start);
        self.carry = carry;
        self.reach
    }

    /// where a track stands at t (and its yaw), reading keys up to t + lookahead; None before its first key
    fn at(tr: &Track, t: i64) -> Option<([f32; 3], f32)> {
        let limit = t + LOOKAHEAD_US;
        let ks: &[Key] = &tr.keys[..tr.keys.partition_point(|k| k.t <= limit)];
        let a = ks.partition_point(|k| k.t <= t).checked_sub(1)?;
        let ka = ks[a];
        let (x, z, dx, dz) = match ks.get(a + 1) {
            Some(kb) => {
                let u = (t - ka.t) as f32 / (kb.t - ka.t) as f32;
                (ka.x + (kb.x - ka.x) * u, ka.z + (kb.z - ka.z) * u, kb.x - ka.x, kb.z - ka.z)
            }
            None => match a.checked_sub(1).map(|p| ks[p]) {
                Some(kp) => (ka.x, ka.z, ka.x - kp.x, ka.z - kp.z),
                None => (ka.x, ka.z, 0.0, 0.0),
            },
        };
        let yaw = if dx == 0.0 && dz == 0.0 { 0.0 } else { libm::atan2f(dx, dz) };
        Some(([x, 0.0, z], yaw))
    }

    /// the frame at t, its bytes (one encoding); Err(-1) if the contract refuses it
    pub fn frame(&self, t: i64) -> Result<Vec<u8>, i32> {
        let mut f = Frame { t, ..Frame::default() };
        let mut places: Vec<(u32, [f32; 3])> = Vec::new();
        for tr in &self.tracks {
            let Some((p, yaw)) = Law::at(tr, t) else { continue };
            places.push((tr.id, p));
            let Some(mesh) = lookup(&self.named[0], tr.body) else { continue };
            let (s, c) = (libm::sinf(yaw), libm::cosf(yaw));
            let pose = match lookup(&self.named[1], tr.body) {
                Some(clip) => Pose::Clip { clip, time: (t - tr.keys[0].t) as f32 / 1e6 },
                None => Pose::Rest,
            };
            f.instances.push(Instance { id: tr.id, flags: 0, level: OWN_LEVEL, mesh, transform: [c, 0.0, s, p[0], 0.0, 1.0, 0.0, p[1], -s, 0.0, c, p[2]], pose });
        }
        f.light = Some(Light { sky: [0.55, 0.7, 0.9], ambient: [0.35, 0.35, 0.4], sun_dir: [0.0, 0.8, 0.6], sun: [1.0, 0.95, 0.85], fog: [0.6, 0.7, 0.85], fog_near: 40.0, fog_far: 120.0 });
        let subject = self.subjects[..self.subjects.partition_point(|s| s.0 <= t)].last().map(|s| s.1);
        let at = subject.and_then(|id| places.iter().find(|p| p.0 == id));
        if let Some((_, p)) = at {
            f.camera = Some(Camera { eye: [p[0], p[1] + 6.0, p[2] + 8.0], target: [p[0], p[1] + 0.5, p[2]], fov_y: 0.9, field: FIELD_VERTICAL });
        }
        f.cut = Some(Cut { levels: ALL_LEVELS, subject: at.map(|p| p.0).unwrap_or(NONE) });
        for s in &self.says {
            if s.at <= t && t < s.at + SAY_US {
                f.effects.push(Effect { id: s.n, kind: Kind::TEXT, at: s.at, until: s.at + SAY_US, on: s.id, pos: [0.0, 2.0, 0.0], asset: [0; 32], param: 0, text: s.text.clone() });
            }
        }
        f.sort();
        f.encode().map_err(|_| -1)
    }
}

/// the module's exports (law/0.1), on wasm32 only: the native build is the same law through [`Law`]
#[cfg(target_arch = "wasm32")]
mod exports {
    use super::Law;
    use core::ptr::addr_of_mut;

    static mut LAW: Option<Law> = None;
    static mut IN: Vec<u8> = Vec::new();
    static mut OUT: Vec<u8> = Vec::new();

    fn law() -> &'static mut Law {
        // one thread, one instance: the host calls one export at a time
        unsafe { (*addr_of_mut!(LAW)).get_or_insert_with(Law::new) }
    }
    unsafe fn bytes<'a>(ptr: i32, len: i32) -> &'a [u8] {
        core::slice::from_raw_parts(ptr as usize as *const u8, len as usize)
    }

    #[no_mangle]
    pub extern "C" fn law_abi() -> i32 {
        swarmclock_contract::law::ABI
    }
    #[no_mangle]
    pub extern "C" fn law_alloc(len: i32) -> i32 {
        if len < 0 {
            return -1;
        }
        unsafe {
            let b = &mut *addr_of_mut!(IN);
            b.clear();
            b.resize(len as usize, 0);
            b.as_mut_ptr() as usize as i32
        }
    }
    #[no_mangle]
    pub extern "C" fn law_table(index: i32, ptr: i32, len: i32) -> i32 {
        law().table(index, unsafe { bytes(ptr, len) })
    }
    #[no_mangle]
    pub extern "C" fn law_rows(seq: i64, ptr: i32, len: i32) -> i64 {
        law().rows(seq, unsafe { bytes(ptr, len) })
    }
    #[no_mangle]
    pub extern "C" fn law_frame(t: i64) -> i32 {
        match law().frame(t) {
            Ok(b) => unsafe {
                let n = b.len() as i32;
                *addr_of_mut!(OUT) = b;
                n
            },
            Err(e) => e,
        }
    }
    #[no_mangle]
    pub extern "C" fn law_out() -> i32 {
        unsafe { (*addr_of_mut!(OUT)).as_ptr() as usize as i32 }
    }
}
