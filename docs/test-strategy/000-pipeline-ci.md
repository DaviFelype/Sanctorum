# 000 — Pipeline CI, SAST, DAST, Contêiner e Isolamento Local

- **Status:** aprovada em 2026-12-09
- **Fase do roadmap:** 0
- **PR:** inicial (Fase 0)

## Objetivo

Estabelecer toda a infraestrutura de engenharia, segurança e entrega do Sanctorum
antes do primeiro código de criptografia: workspace Rust compilável com fronteiras
rígidas, `Containerfile` distroless, isolamento local via `bubblewrap`, regras
Semgrep testadas, CI/SAST/DAST/release/Scorecard e documentação fundacional.

## Escopo

- **Dentro:**
  - Documentação (`CLAUDE.md`, `ROADMAP.md`, ADRs `0001`–`0004`, `SECURITY.md`,
    `CONTRIBUTING.md`, guia da Cloudflare Security Audit Skill);
  - Cargo workspace mínimo compilável (`sanctorum-crypto`, `sanctorum-vault`,
    `sanctorum-cli` respondendo `--version`);
  - Configurações de ferramentas (`mise.toml`, `mise.ci.toml`, `rust-toolchain.toml`,
    `clippy.toml`, `deny.toml`, `cog.toml`, `lefthook.yml`, `.github/dependabot.yml`,
    `.github/zizmor.yml`, `.github/rulesets/protect-main.json`);
  - `Containerfile` multi-stage (`rust:1.99.1-alpine3.21` -> `distroless/static-debian13:nonroot`,
    ambas fixadas por digest);
  - Scripts (`scripts/bootstrap.sh`, `scripts/sandbox.sh`, `scripts/check-image.sh`,
    `scripts/sanctorum`) e bateria DAST inicial (`tests/dast/run.sh`);
  - Regras Semgrep customizadas com casos positivos/negativos (`semgrep/`);
  - Workflows `.github/workflows/{ci,security,dast,release,scorecard}.yml`.
- **Fora:**
  - Qualquer primitivo criptográfico real (Fase 1, após aprovação de `001-crypto-core.md`);
  - Persistência de cofre, CRUD, TUI, TOTP ou importadores (Fases 2–5).

## Regras de negócio da pipeline

1. **Supply chain:** todas as ferramentas, imagens base e GitHub Actions são fixadas
   por versão/digest exatos e respeitam cooldown mínimo de 7 dias.
2. **Isolamento local:** comandos `cargo` que compilam build scripts ou proc macros
   rodam via `scripts/sandbox.sh` (bubblewrap sem rede, projeto só leitura exceto
   `target/` e `fuzz/`).
3. **Sem caches na release:** `release.yml` nunca usa cache de ferramentas ou camadas
   Docker para impedir envenenamento da imagem publicada.
4. **Sem servidor HTTP nem rede:** `Containerfile` não expõe portas, `check-image.sh`
   e `tests/dast/run.sh` verificam `--network=none`, `--read-only`, não-root e
   ausência de shell.
5. **Regras Semgrep testadas:** toda regra em `semgrep/*.yml` possui arquivo `.rs`
   correspondente com casos `ruleid:` e `ok:`, validado por `semgrep --test`.

## Casos de teste

| ID | Cenário | Entrada | Resultado esperado | Tipo |
|---|---|---|---|---|
| T01 | Workspace compila sem warnings | `cargo clippy --all-targets --all-features -- -D warnings` | Exit 0 | integração |
| T02 | Formatação Rust válida | `cargo fmt --all -- --check` | Exit 0 | estático |
| T03 | Binário responde `--version` | `sanctorum --version` | Imprime `sanctorum 0.1.0` e exit 0 | unidade/CLI |
| T04 | Testes unitários e cobertura do esqueleto | `cargo llvm-cov nextest --locked --fail-under-lines 90` | Exit 0, cobertura >= 90% | unidade |
| T05 | Commits seguem Conventional Commits | `cog check` | Exit 0 (aceita tipo `security`) | CI |
| T06 | Regras Semgrep detectam padrões proibidos e aceitam código seguro | `semgrep --test semgrep/` | 100% dos testes passando | SAST |
| T07 | Workflows GitHub válidos e sem falhas de segurança | `actionlint` + `zizmor --offline .github/` | Exit 0 | SAST |
| T08 | Containerfile válido | `hadolint Containerfile` | Exit 0 | SAST |
| T09 | Imagem OCI passa nos gates de configuração | `scripts/check-image.sh <image>` | Não-root, 0 portas, sem `ADD` URL, sem `/bin/sh`, `--version` OK | DAST/imagem |
| T10 | Wrapper local executa contêiner endurecido | `scripts/sanctorum --version` | Executa em `--network=none --read-only` com sucesso | integração |

## Casos de segurança

| ID | Ataque ou falha | Entrada hostil | Resultado esperado |
|---|---|---|---|
| S01 | Uso de `unsafe` em qualquer crate | Bloco `unsafe {}` | Rejeitado por `#![forbid(unsafe_code)]` e Semgrep |
| S02 | Execução de shell no código Rust | `Command::new("sh").arg("-c")` | Bloqueado por `semgrep/rust-no-shell.yml` |
| S03 | Abertura de socket de rede no código Rust | `TcpListener::bind(...)` / `TcpStream::connect(...)` | Bloqueado por `semgrep/rust-no-network.yml` |
| S04 | Uso de RNG não criptográfico | `SmallRng::seed_from_u64(...)` | Bloqueado por `semgrep/rust-no-insecure-rng.yml` |
| S05 | Tentativa de escrita fora do volume no contêiner | `--read-only` no runtime | Escrita no rootfs bloqueada pelo kernel |
| S06 | Tentativa de abrir shell no contêiner | `--entrypoint /bin/sh` | Falha (imagem distroless sem shell) |
| S07 | Vazamento de segredo no git | Token/chave commitada | Bloqueado por `gitleaks` no hook e no CI |
| S08 | CVE alta/crítica ou segredo na imagem OCI | Camadas da imagem | Bloqueado por `Trivy` e `Grype` em `release.yml` |

## Dados de teste

Nenhum dado real. Apenas fixtures sintéticas em `semgrep/*.rs` para validação de
regras SAST.

## Critério de pronto

- [ ] Todos os arquivos da Fase 0 criados e revisados pelo usuário.
- [x] `scripts/bootstrap.sh` executado no host e `Cargo.lock` gerado.
- [ ] Todos os jobs de `ci.yml`, `security.yml`, `dast.yml` e `release.yml` (rehearsal) verdes na PR da Fase 0.

## Riscos

- **Rust/ferramentas ainda não instalados no diretório do projeto:** o usuário
  precisará rodar `scripts/bootstrap.sh` no host antes dos testes locais e para
  gerar o `Cargo.lock` inicial (ou via build no contêiner).
- **Escopo `workflow` do `gh`:** enviar arquivos em `.github/workflows/` exige
  o escopo `workflow` no token do GitHub CLI (já verificado pelo `bootstrap.sh`).
