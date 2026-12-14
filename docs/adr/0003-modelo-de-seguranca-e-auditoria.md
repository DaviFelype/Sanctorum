# ADR-0003 — Modelo de segurança, clipboard, DAST e auditoria

- **Status:** aceita
- **Data:** 2026-12-09
- **Decisões relacionadas:** D1, D6, D9, D10, D11

## Contexto

Um gerenciador de senhas tem perfil de risco extremo: um único vazamento compromete
todas as contas pessoais. Além da criptografia (ADR-0002), precisamos proteger o
caminho entre o cofre e o uso diário no desktop, testar dinamicamente o binário
endurecido e submeter o código a uma auditoria sistemática antes de guardar senhas
reais.

## Decisão

### 1. Isolamento de rede e superfície mínima

- **Zero código de rede** no Sanctorum (sem servidor HTTP, sem clientes TCP/UDP).
  Regras customizadas do Semgrep (`semgrep/rust-no-network.yml` e
  `semgrep/rust-no-shell.yml`) bloqueiam a introdução acidental de sockets ou
  execução de shell.
- O contêiner sempre sobe com `--network=none` e não declara nenhuma porta `EXPOSE`.

### 2. Memória, sessão efêmera e auto-lock

- Contêiner efêmero (`--rm`): encerrou o uso, nenhum processo nem estado em memória
  permanece rodando em segundo plano.
- `--ulimit core=0`: impede gravação de core dumps pelo kernel.
- Na TUI, **auto-lock por inatividade** (padrão 5 minutos, configurável) zera a
  `VRK` e as DEKs em RAM e exige novo desbloqueio.
- Textos provenientes de entradas ou importações passam por sanitização contra
  caracteres de controle ANSI/OSC e caracteres bidi antes de ir ao terminal.

### 3. Clipboard seguro sem montar socket Wayland

- O contêiner **nunca** monta o socket Wayland/X11 do host.
- Dentro da TUI (*alternate screen*, que não deixa histórico no scrollback do
  terminal), copiar uma senha pode usar:
  1. **OSC 52** direto pelo TTY (suportado por terminais modernos), limpando ao
     vencer o TTL enquanto a TUI está ativa; e/ou
  2. O wrapper fino do host (`scripts/sanctorum`), que recebe o segredo por um
     descritor/canal dedicado (nunca via argumento de linha de comando nem variável
     de ambiente), envia ao `wl-copy` (Wayland) e agenda limpeza automática após
     **20–30 segundos** (somente se o hash atual do clipboard ainda corresponder).
- Por padrão, comandos CLI nunca imprimem senhas em claro em `stdout` (somente se
  o usuário passar explicitamente `--reveal`).

### 4. Conformidade OWASP, SAST e DAST adaptado

- Referências obrigatórias: **OWASP Cryptographic Storage Cheat Sheet**, **OWASP
  Password Storage Cheat Sheet**, **OWASP Secrets Management Cheat Sheet**,
  **OWASP Docker Security Cheat Sheet** e controles aplicáveis do **OWASP ASVS**.
- **SAST & Supply Chain (em toda PR e semanalmente):** `clippy -D warnings`,
  `cargo-audit`, `cargo-deny`, `osv-scanner`, `Semgrep` (regras próprias com
  testes automatizados + SARIF), `CodeQL` (`rust` + `actions`), `gitleaks`,
  `actionlint`, `zizmor`, OpenSSF `Scorecard`.
- **DAST para binário CLI/TUI sem HTTP:**
  - `cargo-fuzz` (libFuzzer) contínuo nos parsers do formato do cofre, Key Slots,
    `otpauth://` e importadores;
  - Bateria adversarial dinâmica (`tests/dast/run.sh`, workflow `dast.yml`)
    executada contra a imagem OCI endurecida real, testando: corrupção de
    ciphertext/header/AAD, bloqueio de escrita fora do volume, bloqueio de rede,
    ausência de segredos em `stdout`/`stderr`/disco e permissões `0600`/`0700`.

### 5. Gate da Cloudflare Security Audit Skill (6 fases)

Adotamos a metodologia oficial da **Cloudflare Security Audit Skill**
(`github.com/cloudflare/security-audit-skill`), documentada em
[docs/security-audits/README.md](../security-audits/README.md):

1. **Reconnaissance** (`architecture.md` + `coverage-ledger.json`)
2. **Coverage-Led Hunting** (caça sistemática por unidade do ledger + coverage critic)
3. **Candidate Validation** (agente verificador independente tentando refutar cada candidato)
4. **Structured Output** (`findings.json` validado: `confirmed`, `needs_validation`, `rejected`)
5. **Independent Record Verification** (rechecagem independente das evidências em código)
6. **Target-Neutral Reporting** (`REPORT.md`, `FINDINGS-DETAIL.md`)

**Regra de qualidade:** vulnerabilidades `confirmed` exigem caminho explorável
completo atravessando uma fronteira de confiança real até impacto concreto; itens
de boas práticas sem caminho de exploração são registrados como *hardening notes*.
O gate é obrigatório ao encerrar a implementação antes de inserir senhas reais.

## Alternativas

- **Rodar OWASP ZAP contra um endpoint dummy:** não testa a superfície real de um
  binário CLI/TUI sem rede e cria falsa sensação de segurança. Rejeitada em favor
  de fuzzing + DAST adversarial no contêiner.
- **Montar socket Wayland no contêiner:** dá acesso gráfico amplo ao desktop do
  host, enfraquecendo o isolamento do contêiner. Rejeitada.

## Consequências

- Cada regra acima possui testes automatizados nas estratégias das fases 1–5 e no
  workflow `dast.yml`.
- A auditoria formal da fase 6 consome tempo dedicado antes do uso em produção,
  mas reduz drasticamente a chance de falhas sutis de criptografia ou parsing.
