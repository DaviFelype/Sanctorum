# NNN — <Tema>

- **Status:** rascunho | aprovada em AAAA-MM-DD
- **Fase do roadmap:** <ex.: 1>
- **PR:** <link quando existir>

## Objetivo

O que esta leva entrega, em uma ou duas frases.

## Escopo

- **Dentro:** …
- **Fora:** …

## Regras de negócio

1. …

## Casos de teste

| ID | Cenário | Entrada | Resultado esperado | Tipo |
|---|---|---|---|---|
| T01 | … | … | … | unidade / integração / propriedade / fuzz |

## Casos de segurança

| ID | Ataque ou falha | Entrada hostil | Resultado esperado |
|---|---|---|---|
| S01 | … | … | … |

## Dados de teste

Fixtures sintéticas (em `tests/fixtures/`) ou vetores de teste oficiais (RFC/NIST).
Nunca usar senhas, chaves ou seeds reais.

## Critério de pronto

- [ ] Todos os casos acima automatizados e passando.
- [ ] Cobertura das linhas novas >= 90% (meta >= 95% em `sanctorum-crypto`).
- [ ] CI verde (incluindo SAST, DAST e gates de imagem).

## Riscos

O que pode dar errado e como mitigar.
