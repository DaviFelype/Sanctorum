# 001 — Núcleo Criptográfico (`sanctorum-crypto`)

- **Status:** aprovada em 2026-12-13
- **Fase do roadmap:** 1
- **PR:** (a abrir após aprovação e ciclo RED -> GREEN)

## Objetivo

Implementar a camada criptográfica 100% Pure Rust em `crates/sanctorum-crypto`
(zero I/O, `#![forbid(unsafe_code)]`, zero proc-macros em produção) conforme
[ADR-0001](../adr/0001-stack-e-workspace.md) e
[ADR-0002](../adr/0002-formato-do-cofre-e-criptografia.md): tipos secretos com
`zeroize`/`secrecy` e `subtle`, CSPRNG (`getrandom`), `Argon2id` (OWASP com
limites anti-DoS), `HKDF-SHA512`, `XChaCha20-Poly1305`, Recovery Key offline
com checksum e arquitetura de **Key Slots** para a Vault Root Key (`VRK`),
validados por vetores RFC/NIST, `proptest` e alvos `cargo-fuzz`.

## Escopo

- **Dentro:**
  - `error.rs`: `CryptoError` tipado (sem `unwrap`/`expect`/`panic!`, sem vazamento de segredos em `Display`/`Debug`, erro opaco `AuthenticationFailed`).
  - `secret.rs`: wrappers de segredos (`SecretKey`, `SecretBytes`, `VaultRootKey`, `DataEncryptionKey`, `MasterPassword`, `KeyfileMaterial`) com `Zeroize` + `ZeroizeOnDrop`, redação em `Debug` (sem `Display`) e comparação em tempo constante (`subtle::ConstantTimeEq`).
  - `rng.rs`: geração criptográfica exclusiva via SO (`getrandom::fill`) para `VRK`/`DEK` (32 bytes), salts (32 bytes), nonces de 192 bits (24 bytes) e `vault_id` (16 bytes).
  - `kdf.rs`:
    - `Argon2id` com parâmetros OWASP mínimos (`m >= 64 MiB`, `t >= 3`, `p >= 4`) e limites máximos anti-DoS compatíveis com o contêiner de 256 MiB (`m <= 192 MiB`, `t <= 20`, `p <= 16`).
    - `HKDF-SHA512` com separação explícita de domínio (`sanctorum:v1:outer-aead`, `sanctorum:v1:entry-wrap`, `sanctorum:v1:keyfile-hash`, `sanctorum:v1:slot-kek:password`, `sanctorum:v1:slot-kek:password+keyfile`, `sanctorum:v1:slot-kek:recovery`).
  - `aead.rs`: `XChaCha20-Poly1305` com `SealedBox` (nonce 24 bytes + ciphertext + tag 16 bytes), geração obrigatória de nonce aleatório na API pública (`seal`) e abertura autenticada retornando `SecretBytes` (`open`).
  - `recovery.rs`: **Recovery Key** aleatória de 256 bits, codificação legível em Base32 sem ambiguidade (agrupada com hífens) + checksum truncado de `SHA-256` com separação de domínio (`sanctorum:v1:recovery-checksum`), verificada em tempo constante.
  - `keyslot.rs`: `KeySlot` (`Password`, `PasswordWithKeyfile`, `RecoveryKey`) embrulhando a `VRK` com `XChaCha20-Poly1305` e AAD vinculando `(format_version || vault_id || slot_id || kind || argon2_params || salt)`, codec binário determinístico com limites estritos de alocação e suporte a rotação/adição de slots sem re-cifrar o cofre.
  - `fuzz/`: primeiros alvos `cargo-fuzz` (`fuzz_keyslot_decode`, `fuzz_recovery_parse`, `fuzz_aead_open`) + exceção de licença NCSA para `libfuzzer-sys` se necessário fora do workspace principal.
- **Fora:**
  - Formato completo do arquivo `vault.sanc`, padding de blocos, envelope encryption por entrada e CRUD de domínio (Fase 2 — `sanctorum-vault`).
  - Leitura de keyfile do disco, prompt de senha, persistência atômica e CLI/TUI (Fases 3–4 — `sanctorum-cli`).
  - TOTP RFC 6238 e saúde de senhas (Fase 5).

## Dependências propostas (aprovação obrigatória — `CLAUDE.md`)

Todas as versões abaixo foram verificadas no `crates.io` em **2026-12-13** com
**cooldown >= 7 dias** (cutoff `2026-12-06`), 100% Pure Rust, sem proc-macros
em produção e compatíveis com `deny.toml` (`MIT`, `Apache-2.0`, `BSD-3-Clause`):

| Crate | Versão pinada | Publicação | Licença | Escopo | Justificativa |
|---|---|---|---|---|---|
| `argon2` | `=0.6.0` | 2026-08-27 | `MIT OR Apache-2.0` | runtime (`zeroize`) | KDF memory-hard Argon2id (ADR-0002, OWASP) |
| `chacha20poly1305` | `=0.11.0` | 2026-06-28 | `Apache-2.0 OR MIT` | runtime (`zeroize`) | AEAD `XChaCha20-Poly1305` com nonce 192 bits (ADR-0002) |
| `hkdf` | `=0.13.0` | 2026-03-30 | `MIT OR Apache-2.0` | runtime | Derivação de subchaves com separação de domínio (RFC 5869) |
| `sha2` | `=0.11.3` | 2026-11-30 | `MIT OR Apache-2.0` | runtime | Hash `SHA-512` (HKDF + keyfile) e `SHA-256` (checksum recovery) |
| `zeroize` | `=1.9.2` | 2026-11-17 | `Apache-2.0 OR MIT` | runtime (`alloc`) | Zeragem determinística de segredos em RAM no `Drop` |
| `secrecy` | `=0.10.3` | 2024-10-09 | `Apache-2.0 OR MIT` | runtime | Encapsulamento `SecretBox`/`ExposeSecret` com `Debug` redigido |
| `subtle` | `=2.6.1` | 2024-06-24 | `BSD-3-Clause` | runtime | Comparação em tempo constante (`ConstantTimeEq`) |
| `getrandom` | `=0.4.3` | 2026-06-17 | `MIT OR Apache-2.0` | runtime | CSPRNG direto do SO (`0.4.4` é de 2026-12-07 — rejeitada pelo cooldown) |
| `proptest` | `=1.12.0` | 2026-10-10 | `MIT OR Apache-2.0` | `dev-dependencies` | Testes baseados em propriedades dos invariantes criptográficos |
| `libfuzzer-sys` | `=0.4.13` | 2026-06-04 | `(MIT OR Apache-2.0) AND NCSA` | `fuzz/` (workspace isolado) | Harness `cargo-fuzz` para parsers e decifragem |

> **Observação de arquitetura:** toda a família RustCrypto escolhida (`argon2 0.6`,
> `chacha20poly1305 0.11`, `hkdf 0.13`, `sha2 0.11`) compartilha `digest 0.11` e
> `zeroize 1.x`, evitando duplicação de versões transitivas em `cargo-deny`.

## Regras de negócio

1. **Zero I/O em `sanctorum-crypto`:** nenhuma chamada de disco, rede, relógio ou terminal; keyfiles entram como bytes em memória (`KeyfileMaterial`), nunca como `Path`.
2. **Parâmetros Argon2id obrigatórios (OWASP + orçamento de memória do contêiner):**
   - Padrão: `m = 65_536 KiB` (64 MiB), `t = 3`, `p = 4`.
   - Mínimo aceito em produção e na decodificação de Key Slots: `m >= 65_536 KiB`, `t >= 3`, `p >= 4`.
   - Máximo aceito na decodificação de cabeçalhos não confiáveis: `m <= 196_608 KiB` (192 MiB, mantendo margem dentro do limite `--memory=256m` do ADR-0004), `t <= 20`, `p <= 16`.
3. **Separação explícita de domínios (HKDF):** toda subchave derivada usa string de domínio única com versão (`sanctorum:v1:...`), impedindo reutilização acidental de chave entre camadas (camada externa vs envelope interno vs slots com/sem keyfile vs recovery).
4. **Nonces sempre aleatórios:** a API pública `aead::seal` sempre gera nonce de 192 bits via `getrandom`; não aceita nonce escolhido pelo chamador (helper determinístico existe apenas sob `#[cfg(test)]` para vetores RFC).
5. **Key Slots independentes e vinculados ao cofre:** a `VRK` aleatória de 256 bits é embrulhada independentemente em cada `KeySlot`. Trocar Master Password ou adicionar/remover Keyfile gera um novo `KeySlot` para a mesma `VRK` sem alterar as chaves do payload do cofre.
6. **Recovery Key à prova de erro humano:** 256 bits de entropia formatados em Crockford Base32 (excluindo `I`, `L`, `O` e `U`, evitando coexistência dos pares `0`/`O` e `1`/`I`/`L`), agrupados em blocos de 4 caracteres, com checksum truncado de 32 bits (`SHA-256`) verificado em tempo constante antes do `unwrap`.
7. **Sem vazamento de segredos em tipos ou erros:** todo tipo secreto redige `Debug` (`[REDACTED]`), não implementa `Display` e zera memória no `Drop`. Qualquer falha de senha, keyfile, recovery key, tag Poly1305 ou AAD retorna `CryptoError::AuthenticationFailed` sem distinguir a causa interna.

## Casos de teste

| ID | Cenário | Entrada | Resultado esperado | Tipo |
|---|---|---|---|---|
| T01 | Vetor oficial RFC 9106 (Argon2id) | Vetor da seção 5.3 da RFC 9106 (`p=4, m=32 KiB, t=3, tag=32B`) | Saída byte-a-byte idêntica ao vetor RFC | unidade (vetor RFC) |
| T02 | Vetor oficial RFC 5869 (HKDF) + SHA-512 | Vetores HKDF-SHA512 / casos conhecidos `extract` + `expand` | PRK e OKM idênticos ao esperado | unidade (vetor RFC) |
| T03 | Vetor oficial `draft-irtf-cfrg-xchacha` §A.3.1 | Key, nonce 24B, AAD e plaintext do draft IETF | Ciphertext e tag Poly1305 idênticos ao vetor | unidade (vetor RFC) |
| T04 | Round-trip AEAD com tamanhos variados | Plaintext vazio, 1B, 64B, 64 KiB + AAD | `open(seal(pt)) == pt`; `SealedBox` tem `24 + len + 16` bytes | unidade + propriedade (`proptest`) |
| T05 | Derivação de subchaves da `VRK` com separação de domínio | Mesma `VRK` e `vault_id` para `outer` vs `entry_wrap`, e `vault_id` distintos | Subchaves determinísticas para mesma entrada e todas distintas entre domínios/cofres | unidade |
| T06 | `KeySlot` com Master Password (sem keyfile) | `VRK`, senha sintética, `Argon2Params` OWASP | `wrap_password` -> `encode` -> `decode` -> `unwrap_password` recupera exatamente a `VRK` | integração |
| T07 | `KeySlot` com Master Password + Keyfile | `VRK`, senha sintética + keyfile sintético (vários tamanhos, ex.: 32B e 4 KiB) | `unwrap_password` com senha+keyfile corretos recupera a `VRK` | integração |
| T08 | `KeySlot` com Recovery Key offline | `VRK` + `RecoveryKey::generate()` formatada em texto e re-parseada | `format` -> `parse` (maiúscula/minúscula/espaços) -> `unwrap_recovery` recupera a `VRK` | integração + propriedade (`proptest`) |
| T09 | Rotação de Master Password preservando `VRK` | Mesmo `VRK` embrulhado em slot v1 (senha antiga) e re-embrulhado em slot v2 (senha nova) | Slot v2 abre a mesma `VRK`; senha antiga falha no slot v2 | integração |
| T10 | Codec binário de `KeySlot` round-trip | Slots de todos os `KeySlotKind` gerados aleatoriamente | `decode(encode(slot)) == slot` preservando todos os campos | propriedade (`proptest`) |
| T11 | Comparação em tempo constante (`constant_time_eq`) | Fatias iguais, diferentes no 1º byte, último byte e tamanhos diferentes | Retorna `true` apenas quando tamanho e todos os bytes coincidem | unidade + propriedade |
| T12 | Fuzzing contínuo dos parsers e AEAD | Entradas arbitrárias em `fuzz_keyslot_decode`, `fuzz_recovery_parse`, `fuzz_aead_open` | Zero panics, zero OOM e zero crashes em execução de smoke (`-max_total_time=15`) | fuzz (`cargo-fuzz`) |

## Casos de segurança

| ID | Ataque ou falha | Entrada hostil | Resultado esperado |
|---|---|---|---|
| S01 | Bit-flip no ciphertext, nonce ou tag Poly1305 | Inverter 1 bit em qualquer posição do `SealedBox` | `aead::open` falha com `CryptoError::AuthenticationFailed` |
| S02 | Adulteração de AAD ou troca (*swap*) entre cofres/slots | Abrir `SealedBox` ou `KeySlot` com outro `vault_id`, `slot_id` ou `AAD` | Rejeitado com `CryptoError::AuthenticationFailed` |
| S03 | Downgrade de parâmetros Argon2id no cabeçalho do `KeySlot` | Alterar `memory_kib`, `iterations` ou `parallelism` nos bytes codificados do slot | Rejeitado na validação de mínimos OWASP **e** na verificação de AAD do `KeySlot` |
| S04 | DoS de memória/CPU via cabeçalho malicioso | `KeySlot` codificado com `memory_kib > 196_608`, `iterations > 20` ou `parallelism > 16` | Rejeitado imediatamente em `KeySlot::decode` (`CryptoError::InvalidKdfParams`) antes de alocar Argon2 |
| S05 | Falha de autenticação com keyfile ausente, errado ou trocado | Abrir slot `PasswordWithKeyfile` sem keyfile, com 1 bit alterado no keyfile, ou abrir slot `Password` passando keyfile | Rejeitado com `CryptoError::AuthenticationFailed` (sem oráculo distinguindo senha vs keyfile) |
| S06 | Erro de digitação na Recovery Key | Alterar 1 caractere, trocar dois caracteres adjacentes ou truncar a string | Rejeitado imediatamente com `CryptoError::InvalidRecoveryKey` (checksum inválido) |
| S07 | Colisão ou reutilização de nonce | 1.000 chamadas consecutivas de `aead::seal` com mesma chave e plaintext | Todos os 1.000 nonces de 192 bits são únicos e todos os ciphertexts diferem |
| S08 | Vazamento de segredos em `Debug` ou mensagens de erro | `format!("{secret:?}")` em `VaultRootKey`, `DataEncryptionKey`, `SecretKey`, `SecretBytes`, `MasterPassword`, `KeyfileMaterial`, `RecoveryKey` e `CryptoError` | Nenhum byte em claro (hex, UTF-8 ou Base32) aparece na saída; apenas `[REDACTED]` |
| S09 | Payload truncado, corrompido ou com bytes extras (*trailing garbage*) | Bytes menores que o mínimo, tipo desconhecido ou bytes extras no final de `KeySlot::decode` / `SealedBox::from_bytes` | Rejeitado com erro tipado (`CryptoError::InvalidEncoding`), sem panic |
| S10 | Fronteira de confiança da crate | `cargo deny`, `clippy -D warnings`, `semgrep` e `#![forbid(unsafe_code)]` | Zero `unsafe`, zero I/O, zero rede, zero `unwrap`/`expect`/`panic!` fora de testes |

## Dados de teste

- Vetores oficiais da **RFC 9106** (Argon2id), **RFC 5869** (HKDF) e **draft-irtf-cfrg-xchacha** §A.3.1 (XChaCha20-Poly1305).
- Senhas, keyfiles e chaves 100% sintéticos (ex.: `"synthetic-test-passphrase-not-real"` e sequências determinísticas/aleatórias geradas em tempo de teste).
- **Nota de desempenho em testes:** testes de integração que exercitam `Argon2Params::owasp_default()` (`64 MiB, t=3, p=4`) validam o caminho real de produção; `proptest` de propriedades estruturais (codec de `KeySlot`, AEAD, `RecoveryKey`) evita invocar Argon2id 256× para manter o CI rápido (< 1 min).

## Critério de pronto

- [x] Estratégia `001-crypto-core.md` e tabela de dependências aprovadas pelo usuário.
- [x] Commits separados preservados por rebase: `test(crypto): ...` (RED) -> `feat(crypto): ...` (GREEN) -> `refactor(crypto): ...` (se houver).
- [x] Todos os casos `T01`–`T12` e `S01`–`S10` automatizados e passando.
- [x] Cobertura de linhas em `sanctorum-crypto` **>= 95%** (`cargo llvm-cov nextest` — **99,70%**).
- [x] Alvos `cargo-fuzz` compilando e passando smoke run no `scripts/sandbox.sh`.
- [ ] Todos os checks do CI verdes na PR (`ci`, `security`, `dast`, `release` rehearsal), incluindo `cargo-deny`, `cargo-audit`, `osv-scanner`, `semgrep` e `codeql`.

## Riscos

- **Tempo de execução do `Argon2id` em modo debug no CI:** `Argon2id` com `m=64 MiB, t=3, p=4` sem otimizações pode levar alguns segundos por chamada em `debug`. *Mitigação:* limitar testes com parâmetros OWASP completos aos cenários de integração essenciais (`T06`, `T07`, `T09`, `S03`, `S05`) e habilitar `[profile.dev.package.argon2] opt-level = 2` (se necessário, mantendo o resto em debug para cobertura fiel).
- **Licença NCSA do `libfuzzer-sys`:** o workspace `fuzz/` é separado do workspace principal (`Cargo.toml` raiz) justamente para não contaminar `Cargo.lock` de produção nem `cargo-deny` do binário.
- **Compatibilidade de versão futura do formato:** o `KeySlot` inclui `format_version` no AAD e no cabeçalho; mudanças futuras no formato exigirão versão `v2` e testes de retrocompatibilidade.
