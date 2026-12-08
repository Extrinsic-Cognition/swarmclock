//! Deterministic Causal Replicator Bridge (L5): feeds PoH-ordered, ML-DSA-87 verified
//! SwarmClock cause envelopes into `swarmclock-law-host` (`wasmi 1.1.0` fuel-metered WASM).
//!
//! Because every peer sorts incoming causes strictly by verified `(poh_count, digest)`
//! before applying batches to the same content-addressed WASM law, independent peers
//! receiving causes in any arrival order converge on byte-for-byte identical frames.

use crate::envelope::{Envelope, EnvelopeError, EnvelopeKind};
use crate::poh::Hash32;
use swarmclock_law_host::{Error as HostError, Framed, Host, Law, Pack};
use std::collections::BTreeMap;

#[derive(Debug)]
pub enum CausalError {
    Envelope(EnvelopeError),
    WrongKind(EnvelopeKind),
    Host(HostError),
}

impl From<EnvelopeError> for CausalError {
    fn from(e: EnvelopeError) -> Self {
        CausalError::Envelope(e)
    }
}
impl From<HostError> for CausalError {
    fn from(e: HostError) -> Self {
        CausalError::Host(e)
    }
}

/// Deterministic WASM causal replicator driven strictly by PoH-ordered SwarmClock envelopes.
pub struct CausalReplicator {
    host: Host,
    buffered: BTreeMap<(u64, Hash32), Vec<u8>>,
    next_seq: u64,
    applied: usize,
}

impl CausalReplicator {
    pub fn from_pack(pack: &Pack) -> Result<Self, CausalError> {
        let law = Law::compile(pack)?;
        let mut host = law.host()?;
        host.start(pack)?;
        Ok(Self {
            host,
            buffered: BTreeMap::new(),
            next_seq: 0,
            applied: 0,
        })
    }

    pub fn from_law(law: &Law, start_parts: &[(u32, &[u8])]) -> Result<Self, CausalError> {
        let mut host = law.host()?;
        for (idx, bytes) in start_parts {
            host.table(*idx, bytes)?;
        }
        Ok(Self {
            host,
            buffered: BTreeMap::new(),
            next_seq: 0,
            applied: 0,
        })
    }

    /// Verify and stage a SwarmClock `Cause` envelope keyed by its canonical PoH order `(poh_count, digest)`.
    pub fn ingest_envelope(&mut self, env: &Envelope) -> Result<(), CausalError> {
        env.verify()?;
        if env.kind != EnvelopeKind::Cause {
            return Err(CausalError::WrongKind(env.kind));
        }
        self.buffered
            .entry((env.poh_count, env.digest()))
            .or_insert_with(|| env.payload.clone());
        Ok(())
    }

    /// Flush all buffered PoH-ordered causes up to `max_poh_count` into the WASM law host
    /// in strict canonical `(poh_count, digest)` order.
    pub fn apply_through(&mut self, max_poh_count: u64) -> Result<usize, CausalError> {
        let ready_keys: Vec<(u64, Hash32)> = self
            .buffered
            .keys()
            .copied()
            .take_while(|(c, _)| *c <= max_poh_count)
            .collect();
        if ready_keys.is_empty() {
            return Ok(0);
        }
        let mut count = 0usize;
        for key in ready_keys {
            if let Some(batch) = self.buffered.remove(&key) {
                self.host.rows(self.next_seq, &batch, &[])?;
                self.next_seq += 1;
                self.applied += 1;
                count += 1;
            }
        }
        Ok(count)
    }

    /// Mark the stream ended so every instant can be queried deterministically.
    pub fn finish(&mut self) {
        self.host.end();
    }

    pub fn applied_batches(&self) -> usize {
        self.applied
    }

    pub fn frame(&mut self, t_us: i64) -> Result<Framed, CausalError> {
        Ok(self.host.frame(t_us)?)
    }
}
