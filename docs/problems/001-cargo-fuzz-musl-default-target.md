# 2026-12-13 — `cargo-fuzz` via `cargo-binstall` tenta compilar com target `musl`

- **Status:** resolvido
- **Commits/PRs:** Fase 1 (`feat/crypto-core`)

## Sintoma

Ao executar `scripts/sandbox.sh cargo +nightly-2026-10-15 fuzz run fuzz_keyslot_decode`:

```text
error: sanitizer is incompatible with statically linked libc, disable it using `-C target-feature=-crt-static`
error[E0463]: can't find crate for `core`
  = note: the `x86_64-unknown-linux-musl` target may not be installed
```

## Causa raiz

O binário `cargo-fuzz` instalado pelo `mise` via `cargo-binstall` é pré-compilado
para `x86_64-unknown-linux-musl`. Por padrão, o `cargo-fuzz` usa seu próprio
target de compilação como target padrão dos harnesses de fuzzing, mas
AddressSanitizer (`-Zsanitizer=address`) requer ligação dinâmica (`gnu`) e o
toolchain `nightly` minimal não instala o target `musl`.

## Solução

Passar explicitamente `--target x86_64-unknown-linux-gnu` ao invocar `cargo fuzz`:

```sh
scripts/sandbox.sh cargo +nightly-2026-10-15 fuzz run --target x86_64-unknown-linux-gnu <target> -- -max_total_time=60
```

## Como evitar

O comando correto com `--target x86_64-unknown-linux-gnu` foi documentado em
[fuzz/README.md](../../fuzz/README.md).
