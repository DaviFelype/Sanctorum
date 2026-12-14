# ADR-0004 — Contêiner endurecido e cadeia de entrega

- **Status:** aceita
- **Data:** 2026-12-09
- **Decisões relacionadas:** D1, D7, D9

## Contexto

O Sanctorum roda localmente no PC do dono dentro de um contêiner efêmero. Assim
como no `morelife` (ADR-0005), queremos uma cadeia de entrega SecOps onde a imagem
executada localmente seja comprovadamente construída pelo CI a partir deste
repositório, sem shells, sem pacotes extras e sem depender de um daemon `root`.
Docker e Podman estão instalados no PC.

## Decisão

### 1. Imagem OCI mínima (`Containerfile`)

- **Build multi-stage:**
  - Estágio de build: `docker.io/library/rust:1.99.1-alpine3.21` **fixada por
    digest**, compilando o binário estático (`cargo build --release --locked`)
    sem dependências C/FFI.
  - Estágio de runtime: `gcr.io/distroless/static-debian13:nonroot` **fixada por
    digest** — sem shell (`/bin/sh`), sem gerenciador de pacotes, sem glibc,
    rodando como `USER 65532:65532` (numérico).
- Nenhuma diretiva `EXPOSE`, nenhum `ADD` de URL, `ENTRYPOINT ["/usr/local/bin/sanctorum"]`.
- Atualizações de imagens base gerenciadas pelo Dependabot com cooldown de 7 dias.

### 2. Runtime no host: OCI compatível com ambos, Podman rootless padrão

| | Docker (padrão rootful) | Podman rootless |
|---|---|---|
| Arquitetura | daemon `dockerd` como `root` | sem daemon; processo do usuário sem privilégios |
| Fuga de contêiner | cai como `root` no host | cai como usuário comum sem `sudo` |
| Compatibilidade OCI | padrão OCI | padrão OCI |

O wrapper `scripts/sanctorum` usa **Podman rootless** por padrão e aceita
`SANCTORUM_ENGINE=docker` (ou `--engine docker`) quando o usuário quiser executar
via Docker. Em ambos os engines, aplica sempre as mesmas restrições:

- `--rm` (efêmero)
- `--network=none`
- `--read-only`
- `--cap-drop=ALL`
- `--security-opt=no-new-privileges`
- `--ulimit core=0`
- `--pids-limit=64`
- `--memory=256m`
- Somente o diretório de dados (`0700`) montado em `/vault` (e opcionalmente um
  keyfile montado `:ro`).

### 3. Pipeline de release (tag `v*`, ensaio em toda PR)

1. **Hadolint** no `Containerfile`.
2. **Build** com `--pull --no-cache` (sem cache para evitar contaminação de build).
3. **Gates bloqueantes:**
   - `scripts/check-image.sh`: usuário não-root, zero portas expostas, zero `ADD`
     de URL, ausência de `/bin/sh`, execução bem-sucedida de `--version` em
     `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges`;
   - **Trivy** e **Grype**: falham em CVE `HIGH`/`CRITICAL` com correção disponível;
   - **Trivy secret scan** nas camadas da imagem.
4. **Proveniência e assinatura (nas tags `v*`):**
   - SBOM CycloneDX com **Syft**, anexado via `actions/attest-sbom`;
   - Publicação no **GHCR** (`ghcr.io/davifelype/sanctorum`);
   - Assinatura **keyless com `cosign`** (OIDC + Rekor, sem chave privada);
   - Attestation **SLSA** via `actions/attest-build-provenance`.

### 4. Atualização local verificada (`sanctorum update`, Fase 6)

1. Baixa a imagem pelo digest.
2. Verifica assinatura `cosign` e proveniência SLSA contra este repositório, workflow
   `release.yml` e tag `v*`. Se falhar, aborta sem executar nada.
3. Cria backup verificado do cofre antes de trocar a imagem.
4. Sem atualização automática em segundo plano: atualizar é sempre decisão explícita.

## Alternativas

- **Docker rootful como padrão:** requer daemon `root` e grupo `docker` equivalente
  a `root`. Mantido apenas como alternativa explícita via flag/env.
- **Imagem Alpine no runtime:** inclui shell e gerenciador de pacotes (`apk`),
  aumentando desnecessariamente a superfície de ataque. Rejeitada em favor de
  `distroless/static:nonroot`.

## Consequências

- Depurar dentro da imagem de produção não permite `exec sh` (sem shell); o debug
  acontece pelos testes locais em `scripts/sandbox.sh` e pela bateria DAST.
- `sanctorum update` depende do `cosign` instalado no host e do Sigstore acessível
  no momento da atualização (o uso diário do cofre continua 100% offline).
