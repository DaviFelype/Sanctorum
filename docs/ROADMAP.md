# Roadmap — Sanctorum

Gerenciador de senhas pessoal, 100% offline, escrito em **Rust puro**
(`#![forbid(unsafe_code)]`), executado localmente em contêiner OCI efêmero e
endurecido (`--network=none`), com interface **CLI + TUI** no terminal.

> Status: **aprovado em 2026-12-09** (decisões D1–D12 na seção 7).

---

## 1. Visão geral

| Item | Valor |
|---|---|
| Comando | `sanctorum` (abre a TUI) e `sanctorum init \| get \| add \| edit \| rm \| gen \| totp \| health \| backup \| restore \| import \| audit \| update` |
| Superfície de rede | **Nenhuma** — sem servidor HTTP, sem portas abertas, contêiner roda com `--network=none` |
| Armazenamento | Arquivo único de cofre criptografado em 100% Pure Rust no volume montado do usuário (`0600` em diretório `0700`, disco host com LUKS) |
| Desbloqueio | Arquitetura de **Key Slots**: Vault Root Key (`VRK`, 256 bits) embrulhada por Master Password (`Argon2id`) + Keyfile opcional + Recovery Key offline opcional |
| Contêiner | Imagem OCI padrão (`Containerfile` distroless/static, não-root), wrapper priorizando **Podman rootless** com suporte explícito a **Docker** |
| Usuários | Um só (pessoal). Nada de multiusuário, nuvem ou telemetria |

**Regra inegociável:** nenhuma senha pessoal real entra no Sanctorum antes de
existirem núcleo criptográfico verificado, endurecimento do contêiner, backup +
teste de restore e a aprovação no **gate de auditoria em 6 fases da Cloudflare
Security Audit Skill** (fase 6). Até lá, somente dados sintéticos.

---

## 2. Arquitetura

### 2.1 Visão de implantação (contêiner efêmero sem rede)

```text
 PC (Omarchy / Linux, disco LUKS)
 ┌───────────────────────────────────────────────────────────────────────────┐
 │                                                                           │
 │  Terminal (TTY + OSC 52)                                                  │
 │        │                                                                  │
 │        ▼                                                                  │
 │  `scripts/sanctorum` (wrapper fino no host)                               │
 │   ├─ padrão: Podman rootless (override: SANCTORUM_ENGINE=docker)          │
 │   ├─ opcional: recebe segredo via pipe/fd p/ `wl-copy` + TTL 20-30s       │
 │   └─ nunca monta socket Wayland/X11 nem envia segredo em args/env         │
 │        │                                                                  │
 │        ▼ TTY (-it) + volume restrito                                      │
 │  ┌─────────────────────────────────────────────────────────────────────┐  │
 │  │ Contêiner OCI efêmero (`--rm --network=none --read-only`)           │  │
 │  │ `--cap-drop=ALL --security-opt=no-new-privileges --ulimit core=0`   │  │
 │  │ `--pids-limit=64 --memory=256m` | `USER 65532:65532` (distroless)   │  │
 │  │                                                                     │  │
 │  │  /usr/local/bin/sanctorum (binário Rust estático musl, zero C/FFI)  │  │
 │  │   ├─ CLI (`clap`) + TUI (`ratatui` em alternate screen + auto-lock) │  │
 │  │   ├─ `sanctorum-vault` (domínio, formato v1, envelope, TOTP, audit) │  │
 │  │   └─ `sanctorum-crypto` (Argon2id, HKDF-SHA512, XChaCha20-Poly1305) │  │
 │  │                                                                     │  │
 │  │  mount rw: ~/.local/share/sanctorum (0700) -> vault.sanc (0600)     │  │
 │  │  mount ro (opcional): keyfile externo (0400/0600)                   │  │
 │  └─────────────────────────────────────────────────────────────────────┘  │
 └───────────────────────────────────────────────────────────────────────────┘
```

### 2.2 Visão lógica: Cargo Workspace com 3 crates (fronteiras rígidas)

Separar o workspace em 3 crates (ADR-0001) cria fronteiras de confiança claras,
facilita testes de propriedade/fuzzing e serve de mapa direto para a Fase 1
(*Reconnaissance*) da **Cloudflare Security Audit Skill**:

```text
crates/
  sanctorum-crypto/   Pura, zero I/O, #![forbid(unsafe_code)].
                      Argon2id (OWASP), HKDF-SHA512, XChaCha20-Poly1305,
                      Key Slots (VRK), CSPRNG (OsRng), zeroize/secrecy, subtle.
  sanctorum-vault/    Domínio puro, zero I/O direto (atrás de traits de storage/clock).
                      Formato binário/CBOR versionado, padding, envelope encryption
                      por entrada + AAD, tipos de entrada, histórico, TOTP RFC 6238,
                      saúde de senhas offline, log de auditoria, backup/import.
  sanctorum-cli/      Binário único estático. CLI (clap), TUI (ratatui),
                      persistência atômica (0600/0700, tmp+fsync+rename),
                      auto-lock, OSC 52 e protocolo seguro com o wrapper do host.
```

**Regra de dependência:** `sanctorum-crypto` não depende de nenhum outro crate do
workspace nem faz I/O. `sanctorum-vault` depende apenas de `sanctorum-crypto` e
define *ports* (traits) para armazenamento e relógio. `sanctorum-cli` conecta os
adaptadores concretos ao domínio.

---

## 3. Stack

| Camada | Escolha | Por quê |
|---|---|---|
| Linguagem | **Rust** (edition 2024, `1.99.1`) | Memória segura, binário estático único, `#![forbid(unsafe_code)]`, ecossistema maduro de auditoria. |
| Criptografia | Pure Rust (RustCrypto: `argon2`, `chacha20poly1305`, `hkdf`, `hmac`, `sha2`, `zeroize`, `secrecy`, `subtle`, `getrandom`) | Zero C/FFI (sem OpenSSL/SQLCipher), auditável, compatível com musl estático e `cargo-fuzz`. |
| Interface | `clap` (CLI) + `ratatui` (TUI em *alternate screen*) | Usabilidade diária no terminal sem superfície web e sem socket gráfico no contêiner. |
| Ferramentas dev | `mise.toml` + `mise.ci.toml` + `scripts/bootstrap.sh` | Versões fixas com cooldown mínimo de 7 dias. |
| Testes & Fuzzing | `cargo-nextest`, `cargo-llvm-cov`, `proptest`, `cargo-fuzz`, vetores RFC/NIST | Cobertura >= 90% (>= 95% em crypto), invariantes criptográficos e parsing resistente a entradas hostis. |
| SAST & Supply Chain | `clippy -D warnings`, `cargo-audit`, `cargo-deny`, `osv-scanner`, `Semgrep` (regras próprias + SARIF), `CodeQL`, `gitleaks`, `actionlint`, `zizmor`, OpenSSF `Scorecard` | Defesa em profundidade em toda PR e semanalmente. |
| DAST | `cargo-fuzz` + bateria adversarial no contêiner endurecido (`tests/dast/run.sh`) | DAST real para binário local sem HTTP: tampering, isolamento, vazamento de segredos e permissões. |
| Contêiner & CD | `Containerfile` multi-stage (`rust:alpine` -> `distroless/static:nonroot`), `Hadolint`, `Trivy`, `Grype`, `Syft` SBOM, `cosign` keyless, `SLSA` | Entrega verificável e reproduzível (ADR-0004). |
| Auditoria | **Cloudflare Security Audit Skill** (6 fases em `docs/security-audits/`) | Validação sistemática de vulnerabilidades exploráveis com verificador independente antes do uso real. |

---

## 4. Segurança

### 4.1 Modelo de ameaças

O que protegemos: todas as senhas pessoais, seeds TOTP, chaves SSH/API tokens,
notas seguras e metadados do cofre (quais serviços eu uso).

| # | Ameaça | Defesa principal |
|---|---|---|
| A1 | Roubo do arquivo do cofre (`vault.sanc`) no disco ou backup | 100% do arquivo cifrado com `XChaCha20-Poly1305` (chave derivada de `Argon2id` OWASP + `HKDF-SHA512`) + *padding* ocultando tamanho e contagem de itens; zero metadados em claro. |
| A2 | Força bruta offline contra a Master Password | `Argon2id` memory-hard (parâmetros OWASP no cabeçalho, atualizáveis) + suporte a **Keyfile** de 256 bits como 2º fator local. |
| A3 | Adulteração silenciosa, truncamento ou troca (*swap*) de registros no cofre | AEAD autenticando cabeçalho e payload + envelope encryption por entrada com **AAD** vinculado (versão, vault id, entry id, tipo). Qualquer bit alterado falha a verificação em tempo constante (`subtle`). |
| A4 | Vazamento de senhas em RAM / swap / core dumps | Envelope por entrada (só a entrada aberta é decifrada), `zeroize`/`secrecy` zerando buffers no `Drop`, `--ulimit core=0`, auto-lock por inatividade na TUI. |
| A5 | Exfiltração pela rede ou ataque de rede local | Zero código HTTP/socket (enforced por Semgrep), contêiner sempre em `--network=none` e zero portas expostas. |
| A6 | Senha vazando em scrollback, clipboard, logs, `ps` ou histórico do shell | TUI em *alternate screen*, `stdout` mascarado por padrão, segredos nunca em argumentos CLI ou env vars, limpeza automática do clipboard (`20–30s`), zero segredos em logs/erros. |
| A7 | Fuga de contêiner ou abuso de privilégios no host | Podman rootless padrão, `distroless/static:nonroot` (sem shell), `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, sem socket Wayland/X11. |
| A8 | Corrupção do cofre durante queda de energia ou crash na escrita | Escrita atômica em arquivo temporário `0600` + `fsync` do arquivo + `rename` + `fsync` do diretório; snapshot de backup antes de migrações. |
| A9 | Injeção de escape sequences no terminal (via título/nota importada) | Sanitização/remoção de caracteres de controle ANSI/OSC e bidi em todo texto exibido na TUI/CLI. |
| A10 | Dependência maliciosa ou comprometida (*supply chain*) | Crates mínimas e pinadas (`=x.y.z`), cooldown de 7 dias, `cargo-deny`, `cargo-audit`, `osv-scanner`, compilação local no `scripts/sandbox.sh` (bubblewrap), imagem base pinada por digest e release assinada com `cosign` keyless + SLSA. |
| A11 | Perda da senha mestra ou corrupção de disco | Arquitetura de **Key Slots** com Recovery Key offline opcional de 256 bits + `sanctorum backup` / `sanctorum restore` verificáveis. |
| A12 | Vulnerabilidade lógica/criptográfica despercebida por testes unitários | Vetores RFC/NIST, `proptest`, `cargo-fuzz` contínuo e gate formal de auditoria em 6 fases (**Cloudflare Security Audit Skill**) com agente verificador independente. |

---

## 5. Fases de desenvolvimento

Cada fase segue o ciclo obrigatório de TDD (`docs/test-strategy/NNN-*.md` -> aprovação -> RED -> GREEN -> refactor -> PR -> CI verde -> rebase merge).

- **Fase 0 — Fundação, ADRs e Pipeline CI/SAST/DAST/CD** *(atual)*
  Documentação (`CLAUDE.md`, `ROADMAP`, ADRs `0001`–`0004`, `SECURITY`, `CONTRIBUTING`, guia da Cloudflare Security Audit Skill), workspace Rust compilável, `Containerfile`, scripts (`bootstrap`, `sandbox`, `check-image`, `sanctorum`), regras Semgrep + testes, workflows `ci`, `security`, `dast`, `release`, `scorecard`, `dependabot`, `zizmor`, `protect-main`.
- **Fase 1 — Núcleo Criptográfico (`sanctorum-crypto`)**
  `Argon2id` (OWASP), `HKDF-SHA512`, `XChaCha20-Poly1305`, CSPRNG (`OsRng`), wrappers `zeroize`/`secrecy`, `subtle`, arquitetura de **Key Slots** (`VRK`, Master Password + Keyfile opcional, Recovery Key offline), vetores RFC/NIST, `proptest` e primeiros alvos `cargo-fuzz`.
- **Fase 2 — Formato do Cofre, Envelope Encryption e Domínio (`sanctorum-vault`)**
  Formato binário versionado v1 com header autenticado e padding, envelope encryption por entrada + AAD, CRUD de tipos de entrada (Login, Nota segura, Cartão, API Token/Chave SSH, campos customizados), histórico de senhas, gerador CSPRNG (senhas e passphrases), trilha de auditoria interna e *ports* de persistência.
- **Fase 3 — CLI, Persistência Atômica e Contêiner Endurecido (`sanctorum-cli`)**
  Comandos `init`, `unlock`/`get`, `add`, `edit`, `rm`, `list`, `gen`, `passwd`/`key-slot`, `audit`, escrita atômica `0600`/`0700`, wrapper `scripts/sanctorum` com `wl-copy` + TTL, bateria adversarial `tests/dast/run.sh` completa (tampering, zero-leak, isolamento).
- **Fase 4 — TUI Interativa (`ratatui`)**
  Navegação em *alternate screen*, busca instantânea, visualização mascarada + revelação temporária, cópia segura (OSC 52 + wrapper), sanitização anti-escape-injection, auto-lock por inatividade.
- **Fase 5 — TOTP (2FA), Saúde das Senhas, Backup/Restore e Importação**
  Gerador TOTP RFC 6238 (com contador ao vivo na TUI e parser seguro de `otpauth://`), auditoria offline de senhas fracas/reutilizadas/antigas, `backup`/`restore` verificáveis, importadores (Bitwarden/KeePass/CSV) com fuzz targets dedicados.
- **Fase 6 — Gate de Auditoria (Cloudflare Security Audit Skill) & Entrega Assinada**
  Execução completa das 6 fases da Cloudflare Security Audit Skill em `docs/security-audits/`, correção de todos os achados confirmados, `sanctorum update` com verificação `cosign` + SLSA e publicação da primeira tag `v0.1.0`. **Só após este marco entram senhas reais.**

---

## 6. Critério de pronto por fase

1. Estratégia `docs/test-strategy/NNN-<tema>.md` aprovada antes do código.
2. Commits RED (`test:`) e GREEN (`feat:`/`fix:`) preservados por rebase.
3. Cobertura >= 90% em `sanctorum-vault` e >= 95% em `sanctorum-crypto`.
4. Todos os workflows verdes (`ci`, `security`, `dast`, `release` em modo rehearsal).
5. Nenhum achado aberto em `cargo-audit`, `cargo-deny`, `osv-scanner`, `semgrep`, `gitleaks`, `Trivy`, `Grype`, `Hadolint`.

---

## 7. Decisões (finais salvo reabertura explícita)

| ID | Decisão | Referência |
|---|---|---|
| D1 | Aplicação desktop/CLI+TUI pura sem servidor HTTP (`clap` + `ratatui`), rodando em contêiner efêmero `--network=none`. | ADR-0001, ADR-0003 |
| D2 | Rust edition 2024, `#![forbid(unsafe_code)]`, 100% Pure Rust (zero C/FFI para criptografia ou banco). | ADR-0001, ADR-0002 |
| D3 | Cargo Workspace com 3 crates com fronteiras rígidas: `sanctorum-crypto`, `sanctorum-vault`, `sanctorum-cli`. | ADR-0001 |
| D4 | Cofre em arquivo único criptografado (100% do arquivo cifrado com `Argon2id` OWASP + `HKDF-SHA512` + `XChaCha20-Poly1305` + padding/zero metadados) + envelope encryption por entrada com AAD + `zeroize`/`secrecy`. | ADR-0002 |
| D5 | Arquitetura de Key Slots: `VRK` aleatória de 256 bits embrulhada por Master Password (+ Keyfile opcional) e Recovery Key offline opcional de 256 bits. | ADR-0002 |
| D6 | Cópia segura sem montar socket Wayland: TUI em *alternate screen* + OSC 52 + wrapper fino no host com `wl-copy` e auto-limpeza TTL (20–30s). | ADR-0003 |
| D7 | Imagem OCI padrão (`distroless/static:nonroot` fixada por digest), wrapper priorizando Podman rootless com suporte explícito a Docker. | ADR-0004 |
| D8 | Escopo funcional 100% offline: CRUD, gerador CSPRNG, busca, histórico, auditoria + TOTP RFC 6238, tipos extras (notas, cartões, API tokens/SSH, campos customizados), saúde de senhas offline e backup/restore verificável + importação. | Roadmap §5 |
| D9 | SAST + Supply Chain completo herdando `TheDailyBugle` + `morelife` com cooldown de 7 dias para dependências, tools e actions. | ADR-0001, ADR-0003 |
| D10 | DAST adaptado para binário sem HTTP: `cargo-fuzz` + bateria adversarial dinâmica rodando a imagem endurecida (`tests/dast/run.sh`). | ADR-0003 |
| D11 | Gate formal da **Cloudflare Security Audit Skill** (6 fases em `docs/security-audits/`) obrigatório antes de usar senhas reais. | ADR-0003 |
| D12 | Processo estrito fase a fase com TDD obrigatório (`docs/test-strategy/`), inglês em código/commits e pt-BR em docs de processo. | `CLAUDE.md`, `CONTRIBUTING.md` |
