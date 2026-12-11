# Síntese transversal — decisões extraídas das referências

Este ficheiro cruza os recortes (`01-bitwarden.md`, `02-keepass-pass.md`, `03-2fa.md`, `04-crypto-e-armazenamento.md`) e traduz o que foi lido em decisões para o ArcaMea. As citações de código estão nos ficheiros de recorte; aqui não se repetem afirmações novas sobre código.

## 1. Leitura geral

- Nenhum dos projetos analisados é zero-knowledge com **servidor hostil**. Bitwarden e Vaultwarden confiam no servidor para autenticação e lookup de utilizador; KeePass e `pass` são locais ou confiam em Git/GPG; privacyIDEA é um servidor MFA central. O ArcaMea é mais exigente: servidor é apenas um *blob store* opaco.
- O padrão mais valioso encontrado é **parâmetros e suítes versionados no cabeçalho + migração no unlock** (KeePassXC, age, Cryptomator, sops). É isso que viabiliza 10–20 anos sem quebrar cofres antigos.
- O antipadrão mais repetido é **integridade separada da cifra** (KDBX4 HMAC sobre bloco com cifra não-AEAD; sops com metadata fora do MAC). O ArcaMea deve usar AEAD em cada campo **e** corrente MAC sobre o registo inteiro.
- Browser e mobile são as superfícies onde os projetos mais flexibilizam: matching por sufixo/PSL, bearer token por chave pública, biometria sem MAC. São exatamente os pontos a não copiar.
- O SDK Rust do Bitwarden confirma que o nosso desenho de hierarquia é realista: KEK→CEK com namespaces no AAD e tipos sensíveis com `Zeroizing`. O crate, porém, não é reutilizável pelo ArcaMea por licença.

## 2. Matriz de decisões

| Tema | O que as referências fazem | Risco identificado | Decisão para o ArcaMea |
|---|---|---|---|
| KDF | KeePassXC mede e escala iterações (`Argon2Kdf::benchmark`); KeePassDX valida limites antes de derivar; Cryptomator usa scrypt com teto; sops usa scrypt com rótulos | Defaults fracos (KeePassDX 3 iterações/16 MiB) e parâmetros controláveis pelo ficheiro | Argon2id com parâmetros no `VaultHeader`, validação de limites mínimos no cliente e re-derivação/re-embrulho no unlock |
| Cifra de campos | KDBX4 cifra com ChaCha20 e MAC por bloco; age usa ChaCha20-Poly1305 com nonce fixo para chaves de uso único; sops usa AES-GCM com AAD por caminho | Nonce reutilizado em age é seguro apenas porque a chave é efémera; HMAC-fora-da-cifra permite confusão de contexto | XChaCha20-Poly1305, nonce aleatório por escrita, AAD = `vault_id\|record_id\|field\|versão\|suite` |
| Envelope e cabeçalho | age autentica o cabeçalho (`Header.Marshal` com MAC) e usa stanzas por recipient; Cryptomator guarda masterkey embrulhada + recovery key; sops guarda metadata separada | Metadata fora do MAC em sops; `vault.cryptomator` lido sem verificação no cache | `Envelope` protobuf com `version`/`kind`/`pad`; `suite_id` autenticado; MAC sobre o envelope inteiro; wraps versionados por senha/backup/dispositivo |
| Hierarquia de chaves | Bitwarden: MasterKey → UserKey → OrgKey → chave de item; SDK V2: KEK→CEK com namespaces no AAD; sops: data key com múltiplos wraps e Shamir | Complexidade de organizações não é necessária para 1–10 utilizadores; o crate do SDK tem licença restritiva | VMK por cofre → RK por registo → campos; wraps múltiplos apenas para senha, backup e dispositivo; copiar o padrão KEK→CEK com AAD namespaced, não o crate |
| Sync e rollback | Bitwarden usa `clear()`+`replace()` com notificações por ID; `pass` sincroniza por Git | Git não protege contra rollback; substituição integral pode esconder forks | Corrente `prev_mac`/`rev` por registo, cópias de conflito preservadas, checkpoint assinado opcional fora do servidor |
| 2FA (TOTP) | pquerna e pi-authenticator usam `floor(tempo/período)` com janela ±1; privacyIDEA usa `UPDATE ... WHERE count < novo` para HOTP | Relógio do servidor é hostil; contador HOTP com corrida | Gerar no cliente com relógio local + desvio corrigível; segredos cifrados sob RK; comparar em tempo constante; contador atómico se HOTP |
| 2FA (FIDO2) | libfido2 e webauthn-go cobrem `uv`/`rk`, RP ID e origin; webauthn-go está deprecado | Attestation e sign counter mal tratados podem virar vetor de downgrade | Fator opcional no desktop via `libfido2`, exigindo `uv` e `rk`; verificar RP ID/origin; sign counter como bloqueante |
| Browser | keepassxc-browser usa `crypto_box` com chaves efémeras mas associa por chave pública gravada; Bitwarden usa `opid` e MV3 | Bearer token efémero; matching por sufixo e heurística de PSL via cookies | NativeMessaging com ID da extensão verificado; matching por origem **exata**; user gesture para fill; nenhuma heurística de domínio |
| Mobile | KeePassDX limita KDF mas usa biometria AES-CBC sem MAC; APS faz pinning de assinatura da app e associação explícita entry↔origem; Bitwarden mobile enrollment | Biometria sem MAC é authenticated-encryption ausente; heap C# gerida não dá `zeroize` | Keystore/StrongBox com ACL biométrica; assinatura de app verificada; wrap de VMK assinado por dispositivo enrolado |
| Recuperação | Cryptomator: frase de 44 palavras com CRC + verificação de que abre um `.c9r`; sops: Shamir sobre a data key | CRC válido não garante chave certa; COSE XChaCha20-Poly1305 do SDK Bitwarden não é key-committing | Senha de backup com ≥80 bits + verificação de que abre o cabeçalho; Shamir 2-de-3 opcional; tratar "a chave abre o cofre" como prova explícita |
| Memória | KeePassXC tem manejo explícito de memória segura; Bitwarden desktop tem provider Rust (`secure_memory`); SDK usa `Pin<Box<>>`/`ZeroizingAllocator`/`Sensitive<T>` | JS/WebView mantém plaintext no heap e não permite `zeroize` | Core Rust com `zeroize`/`mlock`; UIs nativas; Capacitor/PWA descartado |
| Offline | KeePass e `pass` funcionam sempre offline; privacyIDEA depende de online | Sessão indefinida aumenta janela de roubo | Cache cifrada local; fill/leitura offline; escritas em fila; reautenticação periódica |

## 3. O que não copiar

1. **Matching de domínio por sufixo/PSL** do keepassxc-browser: phishing por subdomínio.
2. **Associação browser por chave pública gravada** sem prova de posse fresca: é bearer token.
3. **Biometria AES-CBC sem MAC** do KeePassDX: integridade ausente.
4. **Metadados fora do MAC** do sops e do `vault.cryptomator` sem verificação no cache.
5. **Nonce fixo** do age fora do contexto estrito de chave de uso único.
6. **Verificador de senha no servidor** do Bitwarden: com OPAQUE o servidor não precisa de verifier.
7. **Git como sync** do `pass`: não há proteção de rollback nem autenticidade por registo.
8. **Contadores mergeados por relógio local** do KeePassDX: usar contador de Lamport.
9. **O crate `bitwarden-sdk-internal`**: licença dual GPL-3.0 / Bitwarden SDK License v2.0; a segunda restringe uso com implementações incompatíveis. Reutilizar o desenho, nunca a dependência.
10. **UserKey/MasterKey em heap C# gerida** no mobile legado: sem `zeroize`/`mlock`, inaceitável para o Core do ArcaMea.
11. **COSE sem key commitment** no SDK: um ciphertext válido não prova que a chave certa foi usada; exigir verificação do cabeçalho do cofre.

## 4. Implicações concretas no desenho do ArcaMea

- `vault.proto` (em `snippets/`) já reflete `Envelope` com padding, `repeated Field` ordenado (sem `map`), `prev_mac` e campos `reserved`.
- `key_wrapping.rs` reflete os três wraps (senha, backup, dispositivo) com AAD por dispositivo; a distinção entre trocar senha e rekey completo está explícita.
- `kdf_params.rs` reflete limites mínimos e calibração inspirada no benchmark do KeePassXC; o HKDF de domínio fica assinalado como passo a implementar.
- `otp.rs` reflete truncamento RFC 4226 e janela ±1 com comparação em tempo constante; o contador HOTP atómico e o relógio local são tratados no dossiê 03.

## 5. Limites deste dossiê

- O clone de `cryptomator` não contém `cryptolib`/`cryptofs`: afirmações sobre HKDF/chunks não são feitas como evidência local.
- `webauthn-go` está deprecado upstream; serve apenas de sinalização de API, não de dependência.
- `bitwarden-mobile` é a app legada .NET MAUI; os repos Android/iOS atuais estão fora deste dossiê.
- `bitwarden-sdk-internal` tem licença dual (GPL-3.0 ou Bitwarden SDK License v2.0); a análise recomenda inspiração de desenho, não reutilização do crate.
- 1Password, LastPass, Dashlane e Proton Pass são código fechado: entram como contexto de mercado, nunca como evidência.
- Os excertos em `snippets/` são esqueletos originais de inspiração, não código copiado, e não foram compilados nem testados.
