//! The two laws a viewer applies to a frame, written once so every host gives the same bytes. Plain f32 arithmetic in the order written
//! (Rust never fuses a multiply and an add unless asked; neither does WebAssembly), so the same on every processor.
use crate::asset::{Between, Clip, Rows};
use crate::frame::Pose;

pub const IDENTITY: Rows = [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0];

/// a clip's joints at `time` seconds into it, into `out` (clip.joints rows). Before the first key: the first; at or after the last: the last.
/// Step: the last key at or before the time. Linear: between keys k and k + 1, u = (time - t_k) / (t_k+1 - t_k), and each value
/// a + (b - a) * u.
pub fn sample(clip: &Clip, time: f32, out: &mut Vec<Rows>) {
    let nj = clip.joints as usize;
    let n = clip.times.len();
    out.clear();
    let key = |k: usize| &clip.rows[k * nj..(k + 1) * nj];
    if time <= clip.times[0] || n == 1 {
        out.extend_from_slice(key(0));
        return;
    }
    if time >= clip.times[n - 1] {
        out.extend_from_slice(key(n - 1));
        return;
    }
    // the last key at or before the time (times strictly ascending)
    let k = clip.times.partition_point(|&t| t <= time) - 1;
    match clip.between {
        Between::Step => out.extend_from_slice(key(k)),
        Between::Linear => {
            let u = (time - clip.times[k]) / (clip.times[k + 1] - clip.times[k]);
            for (a, b) in key(k).iter().zip(key(k + 1)) {
                let mut r = [0f32; 12];
                for i in 0..12 {
                    r[i] = a[i] + (b[i] - a[i]) * u;
                }
                out.push(r);
            }
        }
    }
}

/// M . [p, 1], each row ((m0 x + m1 y) + m2 z) + m3
pub fn apply(m: &Rows, p: [f32; 3]) -> [f32; 3] {
    [0, 1, 2].map(|r| m[4 * r] * p[0] + m[4 * r + 1] * p[1] + m[4 * r + 2] * p[2] + m[4 * r + 3])
}

/// THE SKIN LAW: a vertex's place in the scene, world = T . (J[joint] . [p, 1]); a joint past the palette, or a rest pose, is the identity
pub fn skin(transform: &Rows, palette: &[Rows], joint: u8, p: [f32; 3]) -> [f32; 3] {
    let s = match palette.get(joint as usize) {
        Some(j) => apply(j, p),
        None => p,
    };
    apply(transform, s)
}

/// an instance's palette: none for a rest pose, the clip sampled, or the palette given (the clip is the caller's to find by its name)
pub fn palette<'a>(pose: &'a Pose, clip: Option<&Clip>, scratch: &'a mut Vec<Rows>) -> &'a [Rows] {
    match pose {
        Pose::Rest => &[],
        Pose::Palette(p) => p,
        Pose::Clip { time, .. } => match clip {
            Some(c) => {
                sample(c, *time, scratch);
                scratch
            }
            None => &[],
        },
    }
}
