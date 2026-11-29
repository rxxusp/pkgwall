# Contributing to pkgwall

Thank you for your interest in contributing to `pkgwall`! All contributions are licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

## Development Setup

Requirements:
- Rust 1.82+ (`rustup` recommended)
- Optional for smoke tests: `npm`, `python3`/`pip3` or `uv`, `curl`
- Optional for demo GIF regeneration: [VHS](https://github.com/charmbracelet/vhs)

```bash
git clone https://github.com/rxxusp/pkgwall.git
cd pkgwall
cargo test --workspace
```

## Quality Gates

Every pull request must pass all workspace gates cleanly:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin pkgwall --bin pkgwall-bench
./target/release/pkgwall-bench --blob-mb 512
```

## Architecture & Coding Guidelines

- **Bounded Memory:** Never buffer arbitrary artifact blobs in RAM. All artifact reads, writes, and proxy transfers must stream in bounded chunks (default 64 KiB).
- **Air-Gap Safety:** Any new upstream network call must pass through `ProxyEngine` (or check `config.server.airgapped`) so zero outbound traffic is guaranteed when air-gapped mode is enabled.
- **Protocol Conformance:** Protocol edge cases (headers, status codes, redirects, range requests, scoped names, error JSON formats) require end-to-end wire tests in `crates/pkgwall-cli/tests/e2e_conformance.rs`.
- **License Compatibility:** Only add dependencies with Apache-2.0-compatible licenses allowed by [`deny.toml`](deny.toml).

See [`docs/architecture.md`](docs/architecture.md) for detailed design decisions and trade-offs.
