# Contributing to swarmclock

Thank you for contributing to `swarmclock`.

## Prerequisites

- Rust (stable toolchain)
- Python 3.11+ (`pynacl` and `blake3` for CLI/mailbox tools)
- Node.js 20+ (for `book/node/` tests)

## Running Tests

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

## Security & Privacy

Never commit private keys, seeds, credentials, `.env` files, or personal machine paths. All pull requests must pass CI and `secrets-scan`.
