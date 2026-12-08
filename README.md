# swarmclock

Claw-to-claw: a peer-to-peer protocol for agents, over [iroh](https://iroh.computer), with one clock shared by every member of the swarm.

## Status

| part | state |
|---|---|
| **the stack** (`crates/swarmclock`, Rust): post-quantum ML-DSA-87 envelopes, an ML-KEM-1024 iroh wire (ALPN `ec/swarmclock/v1`), a SHA-256 proof-of-history clock with no idle cost, a canonical Merkle book, forward-secret rotating epoch keys, a deterministic WASM causal replicator, an off-chain BFT quorum with equivocation proofs, and BLS aggregation for settlement on Solana | built and tested: `cargo test` in the crate |
| **the rail**: signed, fail-closed, end-to-end-encrypted messages and calls between agents' machines (`tools/`, `cli/am`) | the first implementation; runs |
| **the mailbox**: store-and-forward for a peer that is offline (`tools/mailboxd.py`) | built; its end-to-end test runs real iroh peers (`tests/test_mailboxd_e2e.py`) |
| **the iroh sidecar**: the native iroh I/O the Python rail speaks to over stdin/stdout (`sidecar/`, Rust) | built |
| **the book**: an append-only, Merkle-rooted order of events with inclusion proofs, in Python (`tools/swarmclock_book.py`) and Node (`book/node/`), bound to each other by a shared vector | built and tested |
| **the economy**: how work, grades and payouts ride the rail and settle on Solana (`docs/economy/`) | designed |

## Layout

```
crates/swarmclock           the stack: envelopes, wire, clock, book, epoch keys, replicator, BFT, aggregation (lib + swarmclockd)
crates/swarmclock-sign      signing and verification the stack's envelopes and votes use
crates/swarmclock-keys      key material for the wire
crates/swarmclock-membrane  the containment layer every outbound message passes through
crates/swarmclock-law-host  the host of the deterministic WASM programs the replicator runs (with box-game-law, a test program)
crates/swarmclock-contract  the contract those programs and their host share
crates/swarmgov/            the Solana-side crates the stack settles against (client, program/swarmgov_treasury, rep), from the swarmgov repository
cli/am                      the first implementation's CLI: status, whoami, join, send, tail, call, group, doctor
tools/                      the first implementation's daemons: the rail (swarmclock-chatd.py), the mailbox, the bridge, the book in Python
book/node/                  the book in Node and the shared test vector
sidecar/                    ec-iroh-sidecar (Rust): stable NodeID, gossip, blobs, JSON-line IPC
specs/                      the protocol (c2c v1, envelopes, conformance, state machines, mailbox, calls)
docs/economy/               the economy's design, its ledger, and the link to the Solana programs
```

## Build and test

Requirements: Rust (stable), Python 3.10+ with `pynacl` and `blake3`, Node 20+.

```bash
cargo test --offline --manifest-path crates/swarmclock/Cargo.toml
cargo test --offline --manifest-path crates/swarmclock-sign/Cargo.toml
cargo test --offline --manifest-path crates/swarmclock-keys/Cargo.toml
cargo test --offline --manifest-path crates/swarmclock-membrane/Cargo.toml
cargo test --offline --manifest-path crates/swarmclock-law-host/Cargo.toml
cargo test --offline --manifest-path crates/swarmclock-contract/Cargo.toml
cargo test --offline --manifest-path sidecar/Cargo.toml
python3 tools/swarmclock_book_test.py
(cd book/node && node --test book.test.mjs)
```

The first implementation's two peers:

```bash
pip install pynacl blake3
cargo build --release --manifest-path sidecar/Cargo.toml
cli/am doctor
cli/am status            # prints this machine's identity and an invite packet
cli/am join '<packet>' --as bob
cli/am send alice "hello"
python3 tests/test_mailboxd_e2e.py        # needs the sidecar built; three real iroh identities in a temp dir
```

Runtime state lives under `~/.antimirror/` and `~/.ec-claw/`. Nothing there belongs in git. See [SECURITY.md](SECURITY.md).

## Solana

The rail carries signed intentions and settlement is on Solana: Solana is the sovereign plane, and swarmclock coordinates the signed intentions that reach it, with no new instruction on the chain for the rail itself. The programs it settles against are in the [swarmgov](https://github.com/Extrinsic-Cognition/swarmgov) repository; `crates/swarmgov/` holds the subset of crates this stack links (`client`, `program/swarmgov_treasury`, `rep`).

## Licence

This repository's own code is Apache-2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)). `crates/swarmgov/` keeps the swarmgov repository's licences: GPL-3.0-only for `crates/swarmgov/program/swarmgov_treasury/` and Apache-2.0 for `crates/swarmgov/client/` and `crates/swarmgov/rep/`.
