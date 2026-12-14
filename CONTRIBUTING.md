# Como contribuir

## Ambiente

```sh
scripts/bootstrap.sh
```

Instala as versões fixadas em `mise.toml` e `rust-toolchain.toml` (Rust, cargo-nextest,
cargo-audit, cargo-deny, cargo-llvm-cov, cargo-fuzz, cargo-machete, cocogitto, lefthook,
gitleaks, actionlint, zizmor, hadolint) e ativa os hooks do git. Pode rodar de novo quando
quiser; ele só instala o que falta. Rode **no host**, fora do sandbox/ai-jail.

## Fluxo de trabalho (TDD obrigatório)

1. **Estratégia de teste:** copie `docs/test-strategy/_template.md` para
   `docs/test-strategy/NNN-<tema>.md` e preencha. Ela precisa ser aprovada antes de
   qualquer código de produto.
2. **RED:** commit com os testes falhando (`test(escopo): ...`).
3. **GREEN:** commit com a implementação mínima (`feat(...)` ou `fix(...)`).
4. **Refatoração:** commits separados (`refactor(...)`).
5. **PR** para `main`. O merge só acontece com o CI verde e por **rebase**, para
   preservar o histórico linear dos commits RED/GREEN.

## Branches

`feat/…`, `fix/…`, `chore/…`, `docs/…`, `test/…`, `ci/…`. Ninguém faz commit
direto em `main`.

## Commits

[Conventional Commits](https://www.conventionalcommits.org/), verificados pelo
`cog verify` no hook `commit-msg`:

```text
tipo(escopo opcional): descrição curta no imperativo, em inglês
```

Tipos: `feat`, `fix`, `test`, `refactor`, `docs`, `ci`, `chore`, `build`, `perf`,
`security`. Escopos comuns: `crypto`, `vault`, `cli`, `tui`, `totp`, `backup`,
`import`, `container`, `ci`, `audit`. Mudanças incompatíveis usam `!` (`feat!: ...`)
ou o rodapé `BREAKING CHANGE:`.

## Hooks locais

| Hook | Verificações |
|---|---|
| `pre-commit` | `gitleaks`, `cargo fmt --check`, `cargo clippy` (dentro do sandbox), `actionlint` e `zizmor` nos workflows, `hadolint` no `Containerfile` |
| `commit-msg` | `cog verify` |

Não use `--no-verify`. Se um hook falhar sem motivo claro, registre em `docs/problems/`.

## Isolamento da máquina

Build scripts (`build.rs`) e proc macros de crates executam código arbitrário na compilação.
Por isso, comandos `cargo` que compilam código de terceiros rodam no sandbox `bubblewrap`
(sem rede, `HOME` vazio, projeto só leitura exceto `target/` e `fuzz/`):

```sh
scripts/sandbox.sh cargo clippy --all-targets --all-features -- -D warnings
scripts/sandbox.sh cargo nextest run --locked
scripts/sandbox.sh cargo llvm-cov nextest --locked --fail-under-lines 90
```

Antes de entrar no sandbox, `scripts/sandbox.sh` roda `cargo fetch --locked` (baixa sem
executar código). Dentro de um contêiner ou ai-jail o sandbox não aninha; o script avisa
e roda direto, delegando o isolamento ao jail externo.

## Testes

- Cobertura em `sanctorum-crypto` e `sanctorum-vault`: **>= 90%** (meta >= 95% em crypto).
- Vetores de teste oficiais (RFC/NIST) + `proptest` + `cargo-fuzz` para criptografia e parsing.
- Fixtures em `tests/fixtures/` são **sempre sintéticas**. Nunca coloque senhas, seeds TOTP
  ou chaves reais no repositório.

## Dependências

Peça antes de adicionar uma crate e justifique no PR. Versões exatas (`=x.y.z`),
publicadas há pelo menos **7 dias** (exceção apenas para correção de segurança urgente,
registrada no PR). `cargo deny --locked check` e `cargo audit --deny warnings` precisam passar.

## Auditoria de segurança (Cloudflare Security Audit Skill)

Antes de qualquer uso com senhas reais e antes de releases maiores, executamos o gate de
auditoria em 6 fases descrito em [docs/security-audits/README.md](docs/security-audits/README.md).

## Registro de problemas

Problema não óbvio vira um arquivo em `docs/problems/`, a partir de `docs/problems/_template.md`.
