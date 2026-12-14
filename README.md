# Sanctorum

Personal offline password manager written in pure Rust (`#![forbid(unsafe_code)]`), distributed as a hardened, signed OCI container image and operated via CLI + TUI with zero network access (`--network=none`).

## Security highlights

- **Zero network surface:** No HTTP server, no open ports, container runs ephemeral with `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --ulimit core=0`.
- **Two-layer Pure Rust encryption (ADR-0002):**
  1. Full-vault AEAD (`Argon2id` OWASP parameters -> `HKDF-SHA512` -> `XChaCha20-Poly1305`) with padding so no metadata (titles, URLs, timestamps, exact item count) leaks on disk.
  2. Per-entry envelope encryption (`DEK` + bound `AAD`) decrypted on demand in memory and wiped immediately with `zeroize`/`secrecy`.
- **Key Slots:** Random 256-bit Vault Root Key (`VRK`) wrapped independently by Master Password (+ optional local Keyfile) and optional 256-bit offline Recovery Key.
- **Safe desktop integration:** Alternate-screen TUI + OSC 52 + thin host wrapper (`scripts/sanctorum`) with `wl-copy` auto-clear TTL (no Wayland/X11 socket mounted into the container).
- **Supply chain & assurance:** Pinned dependencies with 7-day cooldown, `cargo-audit`, `cargo-deny`, `osv-scanner`, `Semgrep`, `CodeQL`, `gitleaks`, `cargo-fuzz`, adversarial container DAST, `Hadolint`, `Trivy`, `Grype`, `Syft` SBOM, keyless `cosign` signing, SLSA provenance, OpenSSF Scorecard, and a formal 6-phase audit following the Cloudflare Security Audit Skill (`docs/security-audits/`).

## Workspace layout

```text
crates/
  sanctorum-crypto/   Pure cryptography (zero I/O, #![forbid(unsafe_code)])
  sanctorum-vault/    Domain, vault format, envelope encryption, TOTP, health, audit log
  sanctorum-cli/      CLI (clap) + TUI (ratatui), atomic storage adapter, OSC 52
```

## Documentation

- [Roadmap & decisions](docs/ROADMAP.md)
- [Architecture Decision Records](docs/adr/)
- [Test strategies (TDD)](docs/test-strategy/)
- [Security policy](SECURITY.md)
- [Security audits (Cloudflare Security Audit Skill)](docs/security-audits/README.md)
- [Contributing](CONTRIBUTING.md)

## Quick start (development)

```sh
scripts/bootstrap.sh
scripts/sandbox.sh cargo test
```

## License

[MIT](LICENSE)
