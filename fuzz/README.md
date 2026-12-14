# Fuzzing (`cargo-fuzz`)

Fuzz targets for untrusted inputs land incrementally alongside each phase:

- **Phase 1 (`sanctorum-crypto`):** KDF header parsing, Key Slot envelope decoding, AEAD unwrap.
- **Phase 2 (`sanctorum-vault`):** full vault container (`vault.sanc`) parser, padding removal, entry envelope decoding.
- **Phase 5 (`sanctorum-vault`):** `otpauth://` URI parser and Bitwarden/KeePass/CSV importers.

Run fuzzing locally inside the sandbox:

```sh
scripts/sandbox.sh cargo +nightly-2026-10-15 fuzz run <target> -- -max_total_time=60
```
