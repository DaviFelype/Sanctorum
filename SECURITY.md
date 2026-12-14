# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue.

Report it privately through GitHub:
[Security → Report a vulnerability](https://github.com/DaviFelype/Sanctorum/security/advisories/new).

Include what you can: affected version or commit, steps to reproduce, cryptographic or trust-boundary impact, and a minimal proof of concept. You will get an answer within 7 days. Once a fix is released, the advisory is published with credit to you, unless you prefer to stay anonymous.

## Supported versions

Until `1.0.0`, only the latest release receives security fixes.

## Scope

Sanctorum is a single-user, offline password manager running inside an ephemeral hardened OCI container on the owner's workstation. In scope:

- **Cryptography (`sanctorum-crypto`):** Argon2id KDF parameters, HKDF-SHA512 domain separation, XChaCha20-Poly1305 AEAD, nonce uniqueness, AAD binding, key-slot wrapping, CSPRNG usage, constant-time comparisons, memory zeroization.
- **Vault format & domain (`sanctorum-vault`):** serialization/deserialization of untrusted vault files, padding, envelope encryption per entry, TOTP generation, password health checks, audit trail integrity, encrypted backup/restore and importers.
- **CLI, TUI & host wrapper (`sanctorum-cli`, `scripts/sanctorum`):** secret exposure via stdout/stderr/logs/args/env, clipboard TTL auto-clear, file permissions (`0600`/`0700`), atomic persistence, auto-lock timeout, terminal escape injection (OSC 52 / control characters).
- **Container & delivery pipeline:** `Containerfile`, runtime hardening flags, GitHub Actions workflows, SBOM, keyless `cosign` signing, SLSA provenance, and signature verification in `sanctorum update`.

Out of scope:
- Compromise of the host kernel or an active malicious process already running with full access to the owner's Linux user session while the vault is unlocked (defense against that is OS/sandbox hygiene outside Sanctorum).
- Hardware side-channel attacks (e.g., physical cold-boot attacks when the disk is unlocked).

## Security assurance & audit methodology

Sanctorum follows OWASP Cryptographic Storage, Password Storage, Secrets Management, and Container Security guidelines, enforces SAST/DAST/fuzzing/supply-chain gates in CI, and requires a formal 6-phase security audit following the [Cloudflare Security Audit Skill](https://github.com/cloudflare/security-audit-skill) methodology (`docs/security-audits/`) before storing real personal passwords.

## Data policy

This repository never holds real passwords, keys, TOTP seeds, or personal credentials. All fixtures are strictly synthetic. If you find anything that looks like real personal credential data in the repository or its git history, report it privately as above.
