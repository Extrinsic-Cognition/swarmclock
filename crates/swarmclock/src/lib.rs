//! `swarmclock`: the unified post-quantum SwarmClock protocol stack in Rust.
//!
//! Layers unified in this crate:
//!   - **L0 Crypto & Identity** ([`envelope`], [`epoch_keys`]): ML-DSA-87 envelopes (`swarmclock-sign`),
//!     ML-KEM-1024 key exchange (`swarmclock-keys`), forward-secret AES-256-GCM/HKDF epoch ratchets,
//!     and ML-DSA-87 <-> Solana BLS `MemberCredential` bindings.
//!   - **L1 Transport** ([`wire`]): ONE post-quantum iroh QUIC endpoint carrying `ec/swarmclock/v1`
//!     and `ec/ingress/v1` with c2c-v1 §4.2 framing and fail-closed admission.
//!   - **L2 Clock** ([`poh`]): Canon C-4 SHA-256 Proof of History (`tick/1`), zero idle cost at rest,
//!     multi-threaded parallel segment verification.
//!   - **L3 State Log** ([`book`]): Canonical `swarmclock/book-vector@v0` Merkle book with inclusion
//!     proofs, every leaf and epoch checkpoint mixed directly into C-4 PoH.
//!   - **L4 Containment** ([`membrane`]): Mandatory FIDES / `swarmclock-membrane` directional gates,
//!     compartments, and ML-DSA-87 signed audit/quarantine receipts.
//!   - **L5 Causal Execution** ([`causal`]): PoH-ordered cause stream driving `swarmclock-law-host`
//!     (`wasmi 1.1.0`) so independent peers compute byte-identical deterministic frames.
//!   - **L6 Consensus** ([`bft`]): Off-chain Byzantine-tolerant consensus (`n = 3f + 1`, quorum `> 2/3`),
//!     equivocation detection + cryptographic slashing proofs, dual ML-DSA-87 + BLS votes.
//!   - **L7 Solana Settlement** ([`aggregator`]): Off-chain BLS vote aggregator emitting ONE
//!     `swarmgov_treasury::ix::bls::attest_bls` instruction with automatic Solana v0 + ALT packing
//!     and SwarmClock checkpoint proposal sealing.

#[cfg(feature = "swarmgov-bridge")]
pub mod aggregator;
pub mod agora_word;
#[cfg(feature = "swarmgov-bridge")]
pub mod bft;
pub mod book;
pub mod causal;
pub mod claws;
#[cfg(feature = "swarmgov-bridge")]
pub mod driver;
pub mod envelope;
pub mod epoch_keys;
#[cfg(feature = "swarmgov-bridge")]
pub mod lineage;
pub mod membrane;
pub mod poh;
#[cfg(feature = "swarmgov-bridge")]
pub mod pq_stark;
#[cfg(feature = "swarmgov-bridge")]
pub mod votes;
pub mod winternitz;
pub mod wire;

/// Canonical ALPN registry table (SwarmClock c2c-v1 §11.1 + House doors).
pub const ALPN_REGISTRY: &[(&str, &str)] = &[
    ("ec/ingress/v1", "SwarmClock c2c-v1 signed envelope ingress"),
    ("ec/swarmclock/v1", "SwarmClock v2 PQ + PoH + Membrane envelope wire"),
    ("ec/nest/v1", "Nest read/write/stream/mesh replication door"),
    ("ec/trade/v1", "Signed exchange envelopes"),
    ("ec/body/v1", "Motioncapped entity datagrams with Reed-Solomon parity"),
    ("ec/canvas/v1", "Canvas MCP / cloud seat wire"),
    ("ec/live/v1", "Live causal stream wire"),
    ("ec/watch/v1", "Watch voice/command door"),
    ("ec/front/v1", "Unified glass front over QUIC"),
    ("ec/pipe/v1", "Generic authenticated pipe"),
    ("ec/radio/v1", "Station clock & record stream"),
    ("ec/join/v1", "Post-quantum peer join handshake"),
    ("ec/grant/v1", "Passkey/device grant door"),
];
