# Fuzzing (`cargo-fuzz`)

Fuzz targets for untrusted inputs land incrementally alongside each phase:

- **Phase 1 (`sanctorum-crypto`):** KDF header parsing, Key Slot envelope decoding, AEAD unwrap.
- **Phase 2 (`sanctorum-vault`):** full vault container (`vault.sanc`) parser, padding removal, entry envelope decoding.
- **Phase 5 (`sanctorum-vault`):** `otpauth://` URI parser and Bitwarden/KeePass/CSV importers.

Run fuzzing locally inside the sandbox:

```sh
scripts/sandbox.sh cargo +nightly-2026-10-15 fuzz run --target x86_64-unknown-linux-gnu <target> -- -max_total_time=60
```

> Note: `cargo-fuzz` installed via `cargo-binstall` is a `musl` binary and defaults
> its target triple to `x86_64-unknown-linux-musl`, which is incompatible with
> AddressSanitizer (`-Zsanitizer=address`). Passing `--target x86_64-unknown-linux-gnu`
> selects the host GNU target with sanitizer support (see `docs/problems/001-cargo-fuzz-musl-default-target.md`).
