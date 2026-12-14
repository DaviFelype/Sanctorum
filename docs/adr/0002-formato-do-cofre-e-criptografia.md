# ADR-0002 — Formato do cofre e arquitetura criptográfica

- **Status:** aceita
- **Data:** 2026-12-09
- **Decisões relacionadas:** D2, D4, D5

## Contexto

O requisito central do Sanctorum é cifrar todas as senhas (e metadados) da melhor
maneira possível em repouso e reduzir ao mínimo a janela de exposição em memória,
sem depender de bibliotecas C/FFI e suportando rotação de senha mestra e
recuperação controlada.

## Decisão

### 1. Cofre em arquivo único criptografado em 2 camadas (Pure Rust)

Em vez de um banco SQL com metadados visíveis ou FFI em C, o cofre é um **arquivo
único versionado** (`vault.sanc`, permissão `0600`) com duas camadas criptográficas:

#### Camada externa (proteção integral em repouso — zero metadados em disco)
- **Cabeçalho autenticado (não cifrado, mas íntegro):** magic bytes (`SANC`),
  versão do formato (`u16`), `vault_id` aleatório (16 bytes), parâmetros de KDF e
  lista de **Key Slots** + nonce de 24 bytes (192 bits). Todo o cabeçalho entra
  como **AAD** (*Additional Authenticated Data*) da cifra externa: alterar um único
  bit do cabeçalho (inclusive parâmetros de KDF ou versão) invalida a autenticação.
- **Payload cifrado:** `XChaCha20-Poly1305` usando subchave derivada da `VRK` via
  `HKDF-SHA512` (com separação de domínio explícita, ex.: `sanctorum:v1:outer`).
  O corpo serializado (formato determinístico e com limites rígidos de alocação)
  recebe **padding** em blocos (ex.: múltiplos de 4 KiB) para ocultar o tamanho
  exato e a quantidade de entradas no arquivo em disco.

#### Camada interna (envelope encryption por entrada — menor exposição em RAM)
- Ao abrir o cofre, somente o índice mínimo necessário para navegação (título,
  tags, tipo, id, timestamps) é decifrado em memória.
- O conteúdo sensível de cada entrada (senha, histórico de senhas, seed TOTP,
  notas secretas, número de cartão, chave SSH) fica cifrado individualmente com
  uma **DEK** (*Data Encryption Key*) própria de 256 bits e `XChaCha20-Poly1305`,
  tendo como **AAD** o conjunto `(format_version || vault_id || entry_id || field_domain)`.
- Isso impede ataques de *ciphertext swap* entre entradas ou entre cofres e garante
  que uma senha só exista em claro na RAM durante o instante exato de uso, sendo
  zerada logo após via `zeroize` / `secrecy`.

### 2. Derivação de chave e Key Slots

- O cofre gera uma **Vault Root Key (`VRK`)** aleatória de 256 bits via CSPRNG
  do sistema operacional (`OsRng` / `getrandom`).
- A `VRK` nunca é gravada em claro: ela é embrulhada (*key-wrapped* com
  `XChaCha20-Poly1305` e AAD do slot) em **Key Slots** independentes:
  1. **Slot Primário (Master Password + Keyfile opcional):**
     - `Argon2id` seguindo a OWASP Password Storage Cheat Sheet (mínimo `m=64 MiB`,
       `t=3`, `p=4`, configurável para perfis mais fortes no PC local e registrado
       no cabeçalho com limites máximos de segurança anti-DoS).
     - Quando um **Keyfile** está habilitado, seu hash criptográfico (`SHA-512` /
       `BLAKE2b` com separação de domínio) é combinado à saída do `Argon2id` via
       `HKDF-SHA512` antes de desembrulhar a `VRK`.
  2. **Slot de Recuperação (opcional na criação do cofre):**
     - **Recovery Key** aleatória de 256 bits exibida uma única vez (formato legível
       com checksum para guarda física offline) e combinada via `HKDF-SHA512` para
       embrulhar a mesma `VRK`.
- Benefício adicional: trocar a Master Password ou adicionar/remover Keyfile
  re-embrulha apenas o slot correspondente sem precisar re-cifrar o cofre inteiro
  (e permite rotação explícita da `VRK` quando desejado).

### 3. Higiene criptográfica e escrita atômica

- Nonces de 192 bits (`XChaCha20-Poly1305`) sempre gerados por `OsRng` a cada
  cifragem — margem de segurança negligenciável para colisão mesmo sem estado
  persistente de contador.
- Comparação em tempo constante (`subtle`) para tags/chaves/verificadores.
- Todo tipo secreto implementa `Zeroize` + `ZeroizeOnDrop` e omite/redige `Debug`
  e `Display`.
- Persistência atômica: grava em arquivo temporário no mesmo diretório (`0600`),
  chama `sync_all()`, faz `rename` atômico sobre `vault.sanc` e sincroniza o
  diretório pai.

## Alternativas

- **AES-256-GCM:** excelente, mas nonce de 96 bits é frágil caso haja reutilização
  em backups/clones e depende de AES-NI para tempo constante em software.
  `XChaCha20-Poly1305` tem nonce de 192 bits seguro para geração aleatória e
  implementação em tempo constante em software puro.
- **SQLite + SQLCipher:** oferece consultas SQL, mas depende de C/FFI e aumenta
  a superfície auditável. Um cofre pessoal tem dezenas a milhares de entradas;
  arquivo único em Pure Rust é instantâneo e mais seguro.
- **`redb` com valores cifrados:** Pure Rust, mas a árvore B-tree no arquivo expõe
  estrutura e contagem aproximada de registros.

## Consequências

- Zero vazamento de metadados em disco e zero código C/FFI no binário.
- O formato versionado exige testes rigorosos de compatibilidade retroativa,
  vetores RFC/NIST, `proptest` e `cargo-fuzz` em todos os parsers do cabeçalho e
  do payload.
