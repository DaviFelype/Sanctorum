# CLAUDE.md

Rules for AI agents working in this repository. Keep this file under 100 lines.

## Before anything
- Read `docs/ROADMAP.md`. Decisions in section 7 are final unless the user reopens them.
- Talk to the user in Brazilian Portuguese. Code, comments, commits and this file are in English.
- Process docs (`docs/ROADMAP.md`, `docs/adr/`, `docs/test-strategy/`, `docs/problems/`, `CONTRIBUTING.md`) are in pt-BR.
- The user cares most about architecture and security: explain the reasoning behind those choices.

## Process (TDD, mandatory)
1. Write `docs/test-strategy/NNN-<topic>.md` from `docs/test-strategy/_template.md`.
2. Stop and wait for the user to approve it. Never write product code before that.
3. Commit failing tests: `test(scope): ...` (RED).
4. Commit the minimal implementation: `feat(scope): ...` or `fix(scope): ...` (GREEN).
5. Commit cleanups separately: `refactor(scope): ...`.
6. Open a PR; merge only with green CI, using rebase (linear history).

## Git
- Never commit to `main`. Branches: `feat/`, `fix/`, `chore/`, `docs/`, `test/`, `ci/`.
- Conventional Commits, checked by `cog verify`. Extra type: `security`.
- Never bypass hooks (`--no-verify`). Fix the cause instead.
- Commit only when the user asks or the approved plan says so.

## Architecture (ADR-0001, ADR-0002)
- Cargo workspace with three crates and strict trust boundaries:
  - `sanctorum-crypto`: pure cryptography only, zero I/O, `#![forbid(unsafe_code)]`.
  - `sanctorum-vault`: domain, versioned vault format, envelope encryption, TOTP, password health, audit log, behind storage traits.
  - `sanctorum-cli`: single static binary (`clap` + `ratatui`), atomic persistence, OSC 52 clipboard.
- Never allow `sanctorum-crypto` or `sanctorum-vault` to perform filesystem, clock, network, or terminal I/O directly.

## Rust style
- Edition 2024, toolchain pinned in `rust-toolchain.toml`.
- `#![forbid(unsafe_code)]` across the workspace. Pure Rust only: no C/FFI crypto or SQL bindings.
- `cargo fmt` and `cargo clippy --all-targets --all-features -- -D warnings` must pass.
- No `unwrap()`/`expect()`/`panic!` outside tests. Return `Result` with typed errors.
- Small modules with one job each; pure functions where possible.
- Name things for what they do. No abbreviations except well-known ones (`id`, `url`, `kdf`, `aead`, `aad`, `totp`, `vrk`, `dek`).

## Comments
- Explain *why*, not *what*. No commented-out code. No TODOs without an issue link.

## Tests
- Tests never touch the internet. Fixtures in `tests/fixtures/` are always synthetic.
- One behavior per test; the test name says the behavior.
- Every bug fix starts with a test that reproduces it.
- Coverage of `sanctorum-crypto` and `sanctorum-vault` stays at 90% or more (target >= 95% on crypto).
- Crypto invariants get RFC/NIST test vectors, property tests (`proptest`), and fuzz targets (`cargo-fuzz`).

## Dependencies
- Ask before adding a crate. Justify it in the PR.
- Pin exact versions (`=x.y.z`). Only use releases published at least 7 days ago.
- `cargo deny check` and `cargo audit` must pass.
- Run `cargo` commands that compile build scripts or proc macros through `scripts/sandbox.sh` on the host.

## Security (product rules, each one has tests)
- 100% offline: no HTTP server, no TCP/UDP sockets, container runs with `--network=none`.
- Full-vault encryption (Argon2id OWASP + HKDF-SHA512 + XChaCha20-Poly1305) with padding (zero metadata leakage on disk) plus per-entry envelope encryption with AAD.
- Every secret type wraps memory with `zeroize`/`secrecy`, compares MACs/keys in constant time (`subtle`), and redacts `Debug`/`Display`.
- CSPRNG only (`OsRng` / `getrandom`). Never derive randomness from time or non-crypto RNGs.
- Vault files are `0600`, directories `0700`, writes are atomic (`tmp` + `fsync` + `rename`).
- No secrets in stdout (unless explicit `--reveal`), stderr, logs, CLI args, env vars, or core dumps.
- No real passwords before crypto core, container hardening, backup/restore, and the 6-phase Cloudflare Security Audit Skill gate pass (`docs/security-audits/`).

## Problems
- When something breaks in a non-obvious way, record it in `docs/problems/` using `docs/problems/_template.md`, and link the commits or PRs.

## Environment
- Agents may run inside a sandbox with filtered network and no SSH. Push over HTTPS (`gh auth git-credential`).
- Tools come from `mise.toml`; if one is missing on the host, ask the user to run `scripts/bootstrap.sh`.
