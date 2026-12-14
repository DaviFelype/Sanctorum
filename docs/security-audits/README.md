# Auditorias de Segurança — Cloudflare Security Audit Skill

Este diretório guarda os relatórios e artefatos das auditorias formais do Sanctorum
seguindo a metodologia oficial da **Cloudflare Security Audit Skill**
([cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill)).

## Quando executar

1. **Gate obrigatório da Fase 6:** antes de armazenar qualquer senha pessoal real no
   Sanctorum (após concluir criptografia, formato do cofre, CLI/TUI, TOTP, backup e
   importação).
2. **Antes de releases com mudança de formato criptográfico ou fronteira de confiança**
   (ex.: mudança em `sanctorum-crypto`, formato de `vault.sanc`, Key Slots ou wrapper
   de clipboard/contêiner).

## Como instalar a skill (se ainda não estiver disponível no agente)

```sh
npx skills add https://github.com/cloudflare/security-audit-skill --skill security-audit
```

## As 6 fases obrigatórias (Full Audit Mode)

Cada auditoria gera um subdiretório datado `docs/security-audits/AAAA-MM-DD-<escopo>/`:

1. **Reconnaissance:** mapear arquitetura, fronteiras de confiança (`sanctorum-crypto`
   vs `sanctorum-vault` vs `sanctorum-cli` vs `scripts/sanctorum` vs `Containerfile`),
   superfícies de entrada e criar `architecture.md` + `coverage-ledger.json`.
2. **Coverage-Led Hunting:** agentes isolados analisam cada unidade do ledger em
   busca de falhas criptográficas, parsing, vazamento de memória/clipboard, corrida
   em escrita atômica e escape injection; *coverage critics* procuram pontos cegos.
3. **Candidate Validation:** cada vulnerabilidade candidata é enviada a um agente
   **verificador independente** cujo único papel é tentar refutá-la ou provar a
   explorabilidade ponta a ponta.
4. **Structured Output:** registrar todos os candidatos em `findings.json` validado
   por schema (`confirmed`, `needs_validation`, `rejected`).
5. **Independent Record Verification:** agentes novos revalidam as citações de
   código, linhas e precondições de cada registro final.
6. **Target-Neutral Reporting:** gerar `REPORT.md` e `FINDINGS-DETAIL.md` a partir
   exclusivamente dos registros verificados.

## Critério de qualidade (sinal sobre ruído)

- Um achado só é marcado como **`confirmed`** quando existe caminho completo de um
  agente não confiável atravessando uma fronteira de confiança real até um impacto
  observável concreto.
- Ausência de defesa em profundidade sem caminho de abuso explorável entra apenas
  como **hardening note**, nunca como falso positivo de vulnerabilidade.
- **Bloqueio de release / uso real:** zero achados `confirmed` de severidade crítica,
  alta ou média abertos; todo achado corrigido recebe teste de regressão dedicado.
