# ADR-0001 — Stack e arquitetura de workspace

- **Status:** aceita
- **Data:** 2026-12-09
- **Decisões relacionadas:** D1, D2, D3, D9

## Contexto

O Sanctorum é um gerenciador de senhas pessoal, offline, que precisa de máxima
garantia de segurança de memória, ausência de superfícies desnecessárias, facilidade
para fuzzing e auditoria de segurança independente, e entrega em um único binário
estático dentro de uma imagem OCI mínima.

## Decisão

### Linguagem e estilo

- **Rust edition 2024**, toolchain fixada em `rust-toolchain.toml` (`1.99.1`),
  alinhada com `TheDailyBugle`.
- **`#![forbid(unsafe_code)]`** em todos os crates do workspace.
- **100% Pure Rust** para criptografia e persistência: zero bibliotecas C/FFI
  (`openssl`, `sqlcipher`, `libsqlite3-sys` são bloqueados em `deny.toml`).
- Proibição de `unwrap()`, `expect()`, `panic!`, `todo!`, `unimplemented!` e
  `dbg!` fora de testes (enforced via `[workspace.lints.clippy]`).

### Cargo Workspace em 3 crates (fronteiras de confiança)

1. **`sanctorum-crypto`**: criptografia pura, zero I/O (sem `std::fs`, sem
   `std::net`, sem relógio, sem terminal). Expõe primitivos de alto nível com
   tipos seguros (KDF, HKDF, AEAD, Key Slots, CSPRNG, `SecretBytes`).
2. **`sanctorum-vault`**: regras de domínio, formato binário versionado do cofre,
   envelope encryption por entrada, tipos de entrada, TOTP, saúde de senhas,
   trilha de auditoria e backup/importação. Interage com disco e relógio apenas
   por *traits* (*ports*), permitindo testes 100% determinísticos em memória.
3. **`sanctorum-cli`**: binário estático único com CLI (`clap`), TUI (`ratatui`),
   adaptador de persistência atômica (`0600`/`0700`), auto-lock e saída OSC 52.

### Supply chain

- Ferramentas de desenvolvimento fixadas em `mise.toml` (e exclusivas de CI em
  `mise.ci.toml`), instaladas por `scripts/bootstrap.sh`.
- Crates pinadas com versão exata (`=x.y.z`).
- Regra de cooldown: somente versões (crates, ferramentas, imagens base e GitHub
  Actions) publicadas há pelo menos **7 dias**, com exceção registrada em PR
  apenas para correções de segurança urgentes.
- Build scripts e proc macros rodam localmente dentro de `scripts/sandbox.sh`
  (bubblewrap sem rede).

## Alternativas

- **Crate único com módulos (`src/crypto`, `src/vault`, `src/cli`):** menos arquivos
  `Cargo.toml`, mas dificulta garantir no compilador que a camada de criptografia
  nunca importe I/O ou dependências de UI/CLI. Rejeitada.
- **Servidor HTTP + interface web:** aumenta a superfície de ataque (XSS, CSRF,
  DNS rebinding, portas locais). Rejeitada em favor de CLI + TUI em `--network=none`.
- **SQLite + SQLCipher:** traz código C/FFI para dentro do binário e aumenta a
  superfície de memória insegura. Rejeitada (detalhes no ADR-0002).

## Consequências

- Fronteiras de confiança explícitas no grafo de dependências do Cargo, facilitando
  o mapeamento da Fase 1 da Cloudflare Security Audit Skill e cobertura >= 95% no
  núcleo criptográfico.
- Binário estático musl roda em `gcr.io/distroless/static-debian13:nonroot` sem
  glibc nem shell.
