//! Canon C-4: The clock is work — Solana-style SHA-256 Proof of History (`tick/1`) in Rust.
//!
//! Byte-for-byte compatible with `tools/harmony-mesh/lib/tick.mjs`:
//!   - `step`:    `h(n+1) = sha256(h(n))`
//!   - `mixin`:   `h(n+1) = sha256(h(n) || record_hash)`   (record_hash: 1..=64 raw bytes)
//!   - `seed_of`: `sha256("tick/1|" || what)`
//!
//! Zero idle cost at rest: no background threads, no polling timers.
//! The chain advances on explicit ticks or cause mixins; verification fans out
//! across OS threads via `std::thread::scope` only for the duration of the check.

use aws_lc_rs::digest::{digest, Context, SHA256};
use serde::{Deserialize, Serialize};
use std::time::Instant;

pub const TICK_LAW: &str = "tick/1";
pub const TICKS_PER_SLOT: u64 = 100;
pub const TICK_MS: u64 = 10;
pub const HASHES_PER_TICK: u64 = 2_000;
pub const MAX_SEGMENT: u64 = 1 << 26;
pub const MAX_MIXIN_BYTES: usize = 64;

pub type Hash32 = [u8; 32];

#[inline]
pub fn sha256_bytes(data: &[u8]) -> Hash32 {
    let d = digest(&SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

#[inline]
pub fn sha256_parts(parts: &[&[u8]]) -> Hash32 {
    let mut ctx = Context::new(&SHA256);
    for p in parts {
        ctx.update(p);
    }
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Exact parity with `tick.mjs` `seedOf(what) = sha256("tick/1|" + what)`.
pub fn seed_of(what: &str) -> Hash32 {
    sha256_parts(&[TICK_LAW.as_bytes(), b"|", what.as_bytes()])
}

/// One plain PoH step: `h(n+1) = sha256(h(n))`.
#[inline]
pub fn step(h: Hash32) -> Hash32 {
    sha256_bytes(&h)
}

/// `n` plain PoH steps from `h`.
pub fn run_steps(mut h: Hash32, n: u64) -> Hash32 {
    for _ in 0..n {
        h = step(h);
    }
    h
}

/// One mixin step: `h(n+1) = sha256(h(n) || record_bytes)`.
#[inline]
pub fn mix_step(h: Hash32, rec: &[u8]) -> Result<Hash32, PohError> {
    if rec.is_empty() || rec.len() > MAX_MIXIN_BYTES {
        return Err(PohError::BadMixinLen(rec.len()));
    }
    Ok(sha256_parts(&[&h, rec]))
}

#[inline]
pub fn tick_of(count: u64, hashes_per_tick: u64) -> u64 {
    count / hashes_per_tick
}

#[inline]
pub fn slot_of_tick(tick: u64, from_slot: u64, from_tick: u64, ticks_per_slot: u64) -> u64 {
    if tick >= from_tick {
        from_slot + (tick - from_tick) / ticks_per_slot
    } else {
        from_slot.saturating_sub((from_tick - tick).div_ceil(ticks_per_slot))
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode_32(s: &str) -> Result<Hash32, PohError> {
    if s.len() != 64 {
        return Err(PohError::BadHex);
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| PohError::BadHex)?;
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PohError {
    BadHashesPerTick,
    BadMixinLen(usize),
    BadHex,
    BackwardsSegment { from: u64, to: u64 },
    SegmentTooLarge { steps: u64, max: u64 },
    MixinOutOfOrder { count: u64, prev: u64, end: u64 },
    HashMismatch { at: u64, want: Hash32, got: Hash32 },
    DisconnectedSegments { index: usize },
}

impl std::fmt::Display for PohError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PohError {}

/// A checkpoint on the PoH chain at a specific step `count`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub tick: u64,
    pub count: u64,
    pub hash: Hash32,
}

/// One record mixed into the PoH chain at exact step `count`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mixin {
    pub count: u64,
    pub rec: Vec<u8>,
}

/// Receipt returned when a cause is mixed into the PoH chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MixinReceipt {
    pub count: u64,
    pub tick: u64,
    pub hash: Hash32,
    pub rec: Vec<u8>,
}

/// Two checkpoints and every mixin strictly in `(a.count, b.count]`.
/// Self-contained so any core or peer can verify segments in parallel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    pub a: Checkpoint,
    pub b: Checkpoint,
    pub mixins: Vec<Mixin>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    pub segments: usize,
    pub total_steps: u64,
    pub total_mixins: usize,
    pub elapsed_us: u128,
}

/// Pure deterministic extension from checkpoint `a` through `mixins` to `to_count`.
pub fn extend(a: Checkpoint, mixins: &[Mixin], to_count: u64) -> Result<Hash32, PohError> {
    if to_count < a.count {
        return Err(PohError::BackwardsSegment { from: a.count, to: to_count });
    }
    let mut h = a.hash;
    let mut n = a.count;
    for m in mixins {
        if m.count <= n || m.count > to_count {
            return Err(PohError::MixinOutOfOrder { count: m.count, prev: n, end: to_count });
        }
        let plain = m.count - 1 - n;
        h = run_steps(h, plain);
        h = mix_step(h, &m.rec)?;
        n = m.count;
    }
    h = run_steps(h, to_count - n);
    Ok(h)
}

/// Verify a single PoH segment independently.
pub fn verify_segment(seg: &Segment, max_steps: u64) -> Result<u64, PohError> {
    if seg.b.count < seg.a.count {
        return Err(PohError::BackwardsSegment { from: seg.a.count, to: seg.b.count });
    }
    let steps = seg.b.count - seg.a.count;
    if steps > max_steps {
        return Err(PohError::SegmentTooLarge { steps, max: max_steps });
    }
    let got = extend(seg.a, &seg.mixins, seg.b.count)?;
    if got != seg.b.hash {
        return Err(PohError::HashMismatch { at: seg.b.count, want: seg.b.hash, got });
    }
    Ok(steps)
}

/// Verify a contiguous sequence of segments in parallel across up to `threads` OS threads.
/// Ensures contiguous linkage (`segments[i].b == segments[i+1].a`) AND parallel re-hashing.
pub fn verify_segments_parallel(
    segments: &[Segment],
    threads: usize,
    max_steps: u64,
) -> Result<VerifyReport, PohError> {
    let t0 = Instant::now();
    if segments.is_empty() {
        return Ok(VerifyReport { segments: 0, total_steps: 0, total_mixins: 0, elapsed_us: 0 });
    }
    for i in 0..segments.len().saturating_sub(1) {
        if segments[i].b.count != segments[i + 1].a.count || segments[i].b.hash != segments[i + 1].a.hash {
            return Err(PohError::DisconnectedSegments { index: i + 1 });
        }
    }

    let worker_count = threads.max(1).min(segments.len());
    let chunk_size = segments.len().div_ceil(worker_count);
    let results: Vec<Result<(u64, usize), PohError>> = std::thread::scope(|s| {
        let handles: Vec<_> = segments
            .chunks(chunk_size)
            .map(|chunk| {
                s.spawn(move || {
                    let mut steps = 0u64;
                    let mut mixins = 0usize;
                    for seg in chunk {
                        steps += verify_segment(seg, max_steps)?;
                        mixins += seg.mixins.len();
                    }
                    Ok((steps, mixins))
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().expect("poh verify thread panicked")).collect()
    });

    let mut total_steps = 0u64;
    let mut total_mixins = 0usize;
    for r in results {
        let (st, mx) = r?;
        total_steps += st;
        total_mixins += mx;
    }

    Ok(VerifyReport {
        segments: segments.len(),
        total_steps,
        total_mixins,
        elapsed_us: t0.elapsed().as_micros(),
    })
}

/// How the PoH clock advances (TICK.md §7):
///   - `OnCause`: advances only on cause mixin or explicit tick (0% CPU at rest)
///   - `OnStationBeat`: advances on the house's shared music beat (Nov 1 clock doc, 0% idle)
///   - `Paced`: 10 ms ticks (~5% of a core, TICK.md §7)
///   - `Continuous`: flat-out VDF (1 whole core, microsecond proof of elapsed time)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClockDrive {
    OnCause,
    OnStationBeat,
    Paced { tick_ms: u64 },
    Continuous,
}

/// Shared music beat instant used for synchronized timing across peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MusicBeat {
    pub beat_count: u64,
    pub house_ms: u64,
    pub unc_ms_tenths: u32,
}

/// Solana's pulsating public clock anchor (Sept 8 & Nov 23 2026).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolanaSlotAnchor {
    pub slot: u64,
    pub blockhash: Hash32,
}

/// Demand-driven / zero-idle-cost C-4 Proof-of-History clock.
/// Holds no threads, timers, or sockets at rest; optionally anchored to both the house's
/// shared music beat (`MusicBeat`) and Solana's pulsating public clock (`SolanaSlotAnchor`).
#[derive(Clone, Debug)]
pub struct PohClock {
    hashes_per_tick: u64,
    drive: ClockDrive,
    count: u64,
    hash: Hash32,
    last_music: Option<MusicBeat>,
    last_solana: Option<SolanaSlotAnchor>,
    checkpoints: Vec<Checkpoint>,
    mixins: Vec<Mixin>,
}

impl PohClock {
    pub fn new(seed: Hash32, hashes_per_tick: u64) -> Result<Self, PohError> {
        if hashes_per_tick == 0 {
            return Err(PohError::BadHashesPerTick);
        }
        let origin = Checkpoint { tick: 0, count: 0, hash: seed };
        Ok(Self {
            hashes_per_tick,
            drive: ClockDrive::OnCause,
            count: 0,
            hash: seed,
            last_music: None,
            last_solana: None,
            checkpoints: vec![origin],
            mixins: Vec::new(),
        })
    }

    pub fn with_drive(mut self, drive: ClockDrive) -> Self {
        self.drive = drive;
        self
    }

    pub fn drive(&self) -> ClockDrive {
        self.drive
    }

    pub fn last_music(&self) -> Option<MusicBeat> {
        self.last_music
    }

    pub fn last_solana(&self) -> Option<SolanaSlotAnchor> {
        self.last_solana
    }

    /// Mix a cause bound to the house's shared music beat (Nov 1 clock law: music is shared time,
    /// PoH proves causal order inside the beat).
    pub fn mix_on_beat(&mut self, beat: MusicBeat, rec: &[u8]) -> Result<MixinReceipt, PohError> {
        let bound = sha256_parts(&[
            b"swarmclock/beat/v1",
            &beat.beat_count.to_le_bytes(),
            &beat.house_ms.to_le_bytes(),
            rec,
        ]);
        self.last_music = Some(beat);
        self.mix_record(&bound)
    }

    /// Anchor the private PoH chain to Solana's pulsating public clock (`slot`, `blockhash`).
    pub fn anchor_solana_slot(&mut self, anchor: SolanaSlotAnchor) -> Result<MixinReceipt, PohError> {
        let bound = sha256_parts(&[
            b"swarmclock/solana-slot/v1",
            &anchor.slot.to_le_bytes(),
            &anchor.blockhash,
        ]);
        self.last_solana = Some(anchor);
        let receipt = self.mix_record(&bound)?;
        self.checkpoint_now();
        Ok(receipt)
    }

    pub fn from_genesis(genesis_label: &str) -> Self {
        Self::new(seed_of(genesis_label), HASHES_PER_TICK).expect("HASHES_PER_TICK > 0")
    }

    pub fn hashes_per_tick(&self) -> u64 {
        self.hashes_per_tick
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn tick(&self) -> u64 {
        tick_of(self.count, self.hashes_per_tick)
    }

    pub fn hash(&self) -> Hash32 {
        self.hash
    }

    pub fn head(&self) -> Checkpoint {
        Checkpoint { tick: self.tick(), count: self.count, hash: self.hash }
    }

    pub fn checkpoints(&self) -> &[Checkpoint] {
        &self.checkpoints
    }

    pub fn mixins(&self) -> &[Mixin] {
        &self.mixins
    }

    /// Mix a cause/record hash into the PoH chain at the exact next step (`count + 1`).
    pub fn mix_record(&mut self, rec: &[u8]) -> Result<MixinReceipt, PohError> {
        let next_hash = mix_step(self.hash, rec)?;
        self.count += 1;
        self.hash = next_hash;
        let rec_vec = rec.to_vec();
        self.mixins.push(Mixin { count: self.count, rec: rec_vec.clone() });
        if self.count % self.hashes_per_tick == 0 {
            self.checkpoints.push(self.head());
        }
        Ok(MixinReceipt {
            count: self.count,
            tick: self.tick(),
            hash: self.hash,
            rec: rec_vec,
        })
    }

    /// Advance `n` plain PoH steps, emitting a checkpoint at every tick boundary crossed.
    pub fn advance_steps(&mut self, mut n: u64) -> Checkpoint {
        while n > 0 {
            let rem_to_tick = self.hashes_per_tick - (self.count % self.hashes_per_tick);
            let take = n.min(rem_to_tick);
            self.hash = run_steps(self.hash, take);
            self.count += take;
            n -= take;
            if self.count % self.hashes_per_tick == 0 {
                self.checkpoints.push(self.head());
            }
        }
        self.head()
    }

    /// Complete the current tick up to the next tick boundary (`count % hashes_per_tick == 0`).
    pub fn seal_tick(&mut self) -> Checkpoint {
        let rem = self.hashes_per_tick - (self.count % self.hashes_per_tick);
        self.advance_steps(rem)
    }

    /// Record an explicit checkpoint at the current count (if not already checkpointed).
    pub fn checkpoint_now(&mut self) -> Checkpoint {
        let cp = self.head();
        if self.checkpoints.last().map(|c| c.count) != Some(cp.count) {
            self.checkpoints.push(cp);
        }
        cp
    }

    /// Partition recorded checkpoints and mixins into parallel-verifiable segments.
    pub fn segments(&self) -> Vec<Segment> {
        let mut out = Vec::with_capacity(self.checkpoints.len().saturating_sub(1));
        let mut j = 0usize;
        for pair in self.checkpoints.windows(2) {
            let a = pair[0];
            let b = pair[1];
            while j < self.mixins.len() && self.mixins[j].count <= a.count {
                j += 1;
            }
            let mut seg_mixins = Vec::new();
            let mut k = j;
            while k < self.mixins.len() && self.mixins[k].count <= b.count {
                seg_mixins.push(self.mixins[k].clone());
                k += 1;
            }
            out.push(Segment { a, b, mixins: seg_mixins });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poh_matches_tick_mjs_vectors_and_verifies_in_parallel() {
        let seed = seed_of("genesis");
        // Exact byte-for-byte parity with tools/harmony-mesh/lib/tick.mjs:
        assert_eq!(
            hex_encode(&seed),
            "af21b8dfccf81f90b0dd8062c648204c9d8a21840824e9ec5e8fd57fa91c35fe"
        );
        assert_eq!(
            hex_encode(&run_steps(seed, 10)),
            "80ab06df38bc148d09323b5c1f8925d311def098c1674a3b344daff7cc6659f3"
        );
        let cp0 = Checkpoint { tick: 0, count: 0, hash: seed };
        let ext = extend(cp0, &[Mixin { count: 1, rec: sha256_bytes(b"cause-1").to_vec() }], 10).unwrap();
        assert_eq!(
            hex_encode(&ext),
            "a4e3715002f96419385d0cfe353e5e4ce41b97f15aad615c759e6873bb8c50e1"
        );

        let mut clock = PohClock::new(seed, 500).unwrap();
        let r1 = clock.mix_record(&sha256_bytes(b"cause-1")).unwrap();
        assert_eq!(r1.count, 1);
        clock.advance_steps(249);
        let r2 = clock.mix_record(&sha256_bytes(b"cause-2")).unwrap();
        assert_eq!(r2.count, 251);
        clock.seal_tick(); // completes count = 500 (tick 1)
        clock.advance_steps(100);
        let r3 = clock.mix_record(&sha256_bytes(b"cause-3")).unwrap();
        assert_eq!(r3.count, 601);
        for _ in 0..7 {
            clock.seal_tick();
        }
        assert_eq!(clock.tick(), 8);
        assert_eq!(clock.count(), 4_000);

        let segs = clock.segments();
        assert_eq!(segs.len(), 8);
        let rep = verify_segments_parallel(&segs, 4, MAX_SEGMENT).unwrap();
        assert_eq!(rep.segments, 8);
        assert_eq!(rep.total_steps, 4_000);
        assert_eq!(rep.total_mixins, 3);

        // Tampering with a single mixin byte fails verification
        let mut tampered = segs.clone();
        tampered[0].mixins[0].rec[0] ^= 0x01;
        assert!(matches!(
            verify_segments_parallel(&tampered, 4, MAX_SEGMENT),
            Err(PohError::HashMismatch { .. })
        ));
    }

    #[test]
    fn three_clocks_compose_music_beat_poh_and_solana_slot_anchor() {
        let mut clock = PohClock::new(seed_of("tri-clock"), 200)
            .unwrap()
            .with_drive(ClockDrive::OnStationBeat);
        assert_eq!(clock.drive(), ClockDrive::OnStationBeat);

        let beat = MusicBeat { beat_count: 1024, house_ms: 1_795_816_000_000, unc_ms_tenths: 18 };
        let r1 = clock.mix_on_beat(beat, &sha256_bytes(b"frame-a")).unwrap();
        assert_eq!(r1.count, 1);
        assert_eq!(clock.last_music(), Some(beat));

        let anchor = SolanaSlotAnchor { slot: 458_000_123, blockhash: sha256_bytes(b"sol-bh") };
        let r2 = clock.anchor_solana_slot(anchor).unwrap();
        assert_eq!(r2.count, 2);
        assert_eq!(clock.last_solana(), Some(anchor));

        clock.seal_tick();
        let rep = verify_segments_parallel(&clock.segments(), 2, MAX_SEGMENT).unwrap();
        assert_eq!(rep.total_mixins, 2);
    }
}
