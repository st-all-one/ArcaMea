# Dossiê técnico — família KeePass e password-store

Escopo: cinco repositórios já clonados em `_ref/`. Todas as afirmações abaixo foram lidas no código dos clones (shallow). Os números de linha referem-se ao estado atual desses clones. Não houve acesso à rede, builds nem execução de suítes de teste.

Sumário de licenças lidas nos ficheiros `LICENSE`/`COPYING`:

| Repositório | Licença lida | Ficheiro |
|---|---|---|
| KeePassXC | GPL v2 **ou** v3, à opção do utilizador | `_ref/keepassxc/COPYING:1-9` |
| keepassxc-browser | GPL v3 | `_ref/keepassxc-browser/LICENSE:1-3` |
| KeePassDX | GPL v3 | `_ref/keepassdx/LICENSE:1-3` |
| Android Password Store | GPL v3 only | `_ref/android-password-store/LICENSE.txt:1-3`, SPDX nos fontes (ex.: `.../PGPainlessCryptoHandler.kt:1-5`) |
| password-store | GPL v2 ou posterior | `_ref/password-store/COPYING:1-8`, `_ref/password-store/src/password-store.sh:3-4` |

---

## 1. KeePassXC (`_ref/keepassxc`)

### 1.1 O que é, linguagem, licença

Gestor de senhas desktop self-hosted, written in C++/Qt, com núcleo Botan para cripto. Versão declarada 2.8.0 em `_ref/keepassxc/CMakeLists.txt:20-23`. GPL-2.0-or-later / GPL-3.0-or-later conforme `_ref/keepassxc/COPYING:1-9`. Superfícies em `_ref/keepassxc/src/`: `gui/`, `cli/`, `browser/`, `sshagent/`, `keeshare/`, `fdosecrets/`, `autotype/`, `quickunlock/`.

### 1.2 Superfícies e funcionalidades implementadas

- Base de dados KDBX 2/3/3.1/4/4.1: constantes e máscaras em `_ref/keepassxc/src/format/KeePass2.h:29-39`; leitura genérica do cabeçalho em `_ref/keepassxc/src/format/KdbxReader.cpp:38-105`.
- Entradas com atributos protegidos, anexos no *inner header*, histórico, grupos, etiquetas: `_ref/keepassxc/src/core/EntryAttributes.cpp:111-135`, `_ref/keepassxc/src/format/Kdbx4Reader.cpp:252-304`, `_ref/keepassxc/src/core/Entry.cpp:578-651`.
- Cifras: AES-256-CBC, Twofish-CBC e ChaCha20 (`_ref/keepassxc/src/crypto/SymmetricCipher.cpp:158-169`); UUIDs em `_ref/keepassxc/src/format/KeePass2.cpp:25-28`.
- KDFs: Argon2d, Argon2id, AES-KDF (KDBX3 e KDBX4) em `_ref/keepassxc/src/format/KeePass2.cpp:30-33` e `:50-53`.
- Gerador de palavras-passe e passfrases: `_ref/keepassxc/src/core/PasswordGenerator.cpp:24-34`, `:125-169`, `_ref/keepassxc/src/core/PassphraseGenerator.cpp:65`.
- TOTP por entrada: `_ref/keepassxc/src/core/Entry.cpp:598-601`, `:635-645`; passkeys em `_ref/keepassxc/src/browser/BrowserPasskeys.cpp`.
- Chaves compostas: palavra-passe (`PasswordKey.cpp:63-66`), ficheiro arbitrário com SHA-256 (`FileKey.cpp:39-53`, `:98-104`), desafio-resposta YubiKey (`CompositeKey.cpp:135-159`, `drivers/YubiKey.cpp:149-174`).
- Integração nativa com browser (secção 1.6), SSH agent, KeeShare, Auto-Type.

### 1.3 Arquitetura de segurança e gestão de chaves

**Composição da chave.** `CompositeKey::rawKey()` faz SHA-256 da concatenação das chaves estáticas e, opcionalmente, do resultado do desafio-resposta usando o *seed* do KDF como desafio (`_ref/keepassxc/src/keys/CompositeKey.cpp:85-107`). A transformação usa o KDF sobre essa chave bruta; no KDBX3 AES-KDF o desafio-resposta era acrescentado *depois* da transformação, por compatibilidade (`CompositeKey.cpp:109-133`). A senha é reduzida a SHA-256 do UTF-8 antes de entrar na composição (`PasswordKey.cpp:63-66`).

**KDF.** Argon2 usa Botan, versão 1.3 por omissão, salt de 256 bits gerado a cada gravação, sem `secret`/`associated data` (`_ref/keepassxc/src/crypto/kdf/Argon2Kdf.cpp:27-33`, `:164-186`). Valores por omissão: `V=0x13`, 10 iterações, 64 MiB (`1<<16` KiB), paralelismo 4 (`_ref/keepassxc/src/crypto/kdf/Argon2Kdf.h:23-26`); o paralelismo é limitado por `QThread::idealThreadCount()` na construção (`Argon2Kdf.cpp:34-41`). Limites aceites: versão `0x10..0x13`, memória 8 KiB..<2^32 KiB, paralelismo 1..<2^24 (`Argon2Kdf.cpp:48-94`). Parâmetros gravados no cabeçalho como variant map com chaves `$UUID,S,P,M,I,V` (`KeePass2.cpp:37-48`, `Argon2Kdf.cpp:140-161`). AES-KDF repete AES-256-ECB sobre a chave com o seed e faz SHA-256 final (`AesKdf.cpp:69-86`); por compatibilidade grava sempre o UUID AES-KDBX3 (`AesKdf.cpp:51-60`).

**Formato do envelope KDBX4.** Cabeçalho não cifrado com assinaturas `0x9AA2D903 / 0xB54BFB67` e versão little-endian (`KdbxReader.cpp:38-54`), seguido de campos TLV (id de 1 byte + comprimento `uint32`) `CipherID, CompressionFlags, MasterSeed, EncryptionIV, KdfParameters, PublicCustomData, EndOfHeader` (`KeePass2.h:73-88`, `Kdbx4Reader.cpp:157-244`). O *writer* gera `masterSeed` (32 B), IV e chave do fluxo interno (64 B) com o RNG seguro e escreve os campos nessa ordem (`Kdbx4Writer.cpp:46-100`).

A chave final da cifragem é `SHA256(masterSeed || transformedKey)`; a chave HMAC é `SHA512(masterSeed || transformedKey || 0x01)` (`KeePass2.cpp:55-62`). A leitura exige presença de `masterSeed`, IV e cifra, verifica SHA-256 do cabeçalho e HMAC do cabeçalho, e só depois abre o fluxo HMAC e o fluxo cifrado (`Kdbx4Reader.cpp:47-101`). Este duplo controlo é a diferença essencial face ao KDBX3, onde o "stream start bytes" e o hash do cabeçalho dentro do XML não autenticam o cabeçalho alterável pelo atacante (`Kdbx3Reader.cpp:61-84`, `:123-131`).

Excerto 1 — derivação da chave final e verificação do cabeçalho:

```cpp
    CryptoHash hash(CryptoHash::Sha256);
    hash.addData(m_masterSeed);
    hash.addData(db->transformedDatabaseKey());
    QByteArray finalKey = hash.result();

    QByteArray headerSha256 = device->read(32);
    QByteArray headerHmac = device->read(32);
    if (headerSha256.size() != 32 || headerHmac.size() != 32) {
        raiseError(tr("Invalid header checksum size"));
        return false;
    }
    if (headerSha256 != CryptoHash::hash(headerData, CryptoHash::Sha256)) {
        raiseError(tr("Header SHA256 mismatch"));
        return false;
    }

    // clang-format off
    QByteArray hmacKey = KeePass2::hmacKey(m_masterSeed, db->transformedDatabaseKey());
    if (headerHmac != CryptoHash::hmac(headerData, HmacBlockStream::getHmacKey(UINT64_MAX, hmacKey), CryptoHash::Sha256)) {
        raiseError(tr("Invalid credentials were provided, please try again.\n"
                      "If this reoccurs, then your database file may be corrupt.") + " " + tr("(HMAC mismatch)"));
        return false;
    }
```

Fonte: `_ref/keepassxc/src/format/Kdbx4Reader.cpp:59-82` — GPL-2.0-or-later (`_ref/keepassxc/COPYING:4-9`).

**Autenticidade do corpo.** O fluxo HMAC tem blocos de 1 MiB; cada bloco leva `HMAC-SHA256` de `índice(8 bytes) || comprimento(4 bytes) || dados`, com chave derivada por bloco `SHA512(index || hmacKey)` e bloco final vazio (`HmacBlockStream.cpp:25-31`, `:124-176`, `:248-255`). A autenticidade é portanto externa à cifra: o KDBX usa CBC/ChaCha20 **não-AEAD**, com HMAC por bloco e HMAC do cabeçalho (`Kdbx4Reader.cpp:75-101`). O *inner header* (`InnerRandomStreamID/Key/Binary`) fica dentro do ciphertext (`Kdbx4Reader.cpp:119-120`, `:252-304`; escrita em `Kdbx4Writer.cpp:151-166`). Os campos protegidos do XML são cifrados por XOR com ChaCha20: `SHA512(protectedStreamKey)` dá chave de 32 B + IV de 12 B (`KeePass2RandomStream.cpp:32-35`) e `process()` é um XOR simples, sem MAC próprio (`KeePass2RandomStream.cpp:67-85`). A integridade desses bytes vem apenas do HMAC exterior.

**Versionamento.** O escritor promove automaticamente a versão do ficheiro quando uma funcionalidade o exige (KDF não-AES, custom data → 4.0; tags, `previousParentGroup`, `excludeFromReports` → 4.1) e nunca a rebaixa (`KeePass2Writer.cpp:52-87`). A leitura detecta versão menor desconhecida mas não a rejeita só por isso: `hasMinorVersionMismatch()` compara com `FILE_VERSION_MAX` (`Database.cpp:206-217`).

**Higiene de memória.** Material sensível usa `Botan::secure_vector<char>` (`PasswordKey.h:47`, `FileKey.h:66`, `ChallengeResponseKey.h:50`) e respostas YubiKey também (`drivers/YubiKey.cpp:149-174`). Não há chamadas explícitas a `mlock`/`munlock` em `src/`; a proteção depende do alocador seguro do Botan e do zeroização na destruição. A chave transformada fica em memória enquanto a DB está aberta (`Database.cpp:891-898`, `:953-996`).

**Clipboard e bloqueio.** Defaults: limpar clipboard após 10 s, bloquear por inatividade após 900 s, bloquear ao bloquear ecrã e ao trocar de utilizador, não bloquear ao minimizar (`Config.cpp:145-166`). O clipboard marca o conteúdo como secreto (`x-kde-passwordManagerHint`, `application/x-nspasteboard-concealed-type`, metadados Windows) e só limpa se o valor atual ainda for o que a app copiou (`Clipboard.cpp:47-120`).

### 1.4 Sync, conflitos e offline

O modelo é **ficheiro único**, totalmente offline; não há servidor, log nem resolução de conflitos no core. A gravação é atómica via ficheiro temporário, com cópia de segurança opcional antes de guardar (`Database.cpp:237-247`, `:269-358`, `:358-431`, `:589-626`; default `BackupBeforeSave=false`, padrão `{DB_FILENAME}.old.kdbx` em `Config.cpp:65-66`). Conflitos são resolvidos fora da app (Sincronização de ficheiros, Git etc.) e, quando dois clientes divergem, a última gravação vence no armazenamento subjacente — o ArcaMea não deve herdar essa propriedade.

### 1.5 2FA e recuperação

- Segundo fator de *abertura*: YubiKey HMAC-SHA1 challenge-response em slot USB/PCSC; o desafio é o seed do KDF, a resposta entra na chave composta (`CompositeKey.cpp:97-104`, `:135-159`; `drivers/YubiKey.cpp:149-174`).
- 2FA de contas: TOTP/HOTP armazenado em atributos protegidos da entrada, com vários formatos legados (`Entry.cpp:598-601`, `:635-645`) e pedido via browser `get-totp`.
- Passkeys: implementedas em `BrowserPasskeys.cpp` e diálogo de confirmação (`BrowserService.cpp:666-740`).
- Recuperação: palavra-passe + ficheiro-chave + hardware key; **não há código de recuperação nem escrow** — perder qualquer componente necessário bloqueia o cofre. O ficheiro de chave aceita ficheiros arbitrários por SHA-256, o que facilita "emergency sheet" com ficheiro impresso (`FileKey.cpp:39-53`).

### 1.6 Integração com browser, mobile e desktop

A integração é **native messaging**, não WebView: o extension regista um host `org.keepassxc.keepassxc_browser` com lista explícita de IDs de extensões e origens permitidas (`NativeMessageInstaller.cpp:40-75`), e o desktop escuta num socket local (`BrowserHost.cpp:47-68`). O canal usa NaCl `crypto_box` (Curve25519 + XSalsa20-Poly1305) com par de chaves efémero por sessão em ambos os lados (`BrowserMessageBuilder.cpp:38-47`, `:205-259`, `:261-321`; `keepassxc-protocol.md:1-23`). A associação guarda uma chave **pública** de identificação no `customData` da base de dados (`BrowserService.cpp:601-653`) e `test-associate` compara essa string (`BrowserAction.cpp:197-219`).

Correspondência de origem — a parte mais relevante para o ArcaMea:

- A pesquisa começa pelo host exato do `siteUrl` e, se não houver resultados, remove sucessivamente o primeiro rótulo do domínio (`BrowserService.cpp:1121-1169`, `:1410-1425`).
- A prioridade de correspondência é: URL exata 100, sem query 90, diretório-pai 85, host exato 80/70, sufixo de subdomínio 60/50, inválido 0; exige esquema igual e host com ponto ou `localhost` (`BrowserService.cpp:1339-1408`).
- Em `handleURL`, há comparação exata entre aspas, wildcards com regex ancorada `^...$`, rejeição de caracteres ilícitos, checagem de porta e esquema, e finalmente base-domain + subdomínio limitado (`BrowserService.cpp:1532-1660`).

Excerto 2 — última etapa da correspondência de host:

```cpp
    // Match the base domain
    const auto siteUrlHost = siteQUrl.host();
    if (UrlTools::getBaseDomainFromUrl(siteUrlHost) != UrlTools::getBaseDomainFromUrl(entryUrlHost)) {
        return false;
    }

    // Match the subdomains with the limited wildcard
    if (siteUrlHost == entryUrlHost || siteUrlHost.endsWith(QString(".%1").arg(entryUrlHost))) {
        return true;
    }

    return false;
```

Fonte: `_ref/keepassxc/src/browser/BrowserService.cpp:1609-1620` — GPL-2.0-or-later.

- Antes de devolver credenciais, `checkAccess` nega entradas expiradas, aplica allow/deny por host e verifica `realm` (`BrowserService.cpp:1289-1309`); decisões ambíguas abrem o diálogo de controlo de acesso (`BrowserService.cpp:483-555`). A integração vem desativada por omissão (`Config.cpp:169-170`).
- O extension rejeita iframes de origem diferente (`page.js:349-364`) e calcula o domínio-base tentando gravar cookies temporários para descobrir o suffixo público (`page.js:372-436`).
- Desktop: Linux/macOS/Windows com Qt; mobile é servido pelo KeePassDX (projeto separado), que lê o mesmo KDBX.

### 1.7 Decisões notáveis (com citações)

1. **HMAC do cabeçalho + HMAC por bloco em camadas sobre CBC/ChaCha20**, em vez de adotar AEAD: autenticidade incremental e atualizações parciais, ao custo de mais complexidade (`Kdbx4Reader.cpp:64-101`, `HmacBlockStream.cpp:124-176`).
2. **Parâmetros KDF negociados dentro do cabeçalho** (variant map) permitem upgrade sem mudar o formato: `Kdbx4Reader.cpp:205-219`, `Argon2Kdf.cpp:140-161`.
3. **Chave de associação do browser é pública e gravada na DB**; a posse dessa string basta para `test-associate` (`BrowserAction.cpp:204-215`) — o protocolo assume que o canal NaCl e o registo nativo protegem o handshake.
4. **Compatibilidade condiciona a cripto**: AES-KDF continua a ser escrito com UUID antigo (`AesKdf.cpp:51-56`) e o KDBX3 mantém comportamento legado de challenge-response (`CompositeKey.cpp:109-133`).

### 1.8 Lacunas face ao modelo de ameaças do ArcaMea

- Não garante AEAD por registo: um atacante com a chave de decorated ciphertext e o inner stream pode alterar um campo protegido isolado, embora o HMAC exterior detete a alteração ao nível do bloco.
- Sem `mlock` explícito, segredos em `QByteArray` e `QString` (senha copiada, `m_lastCopied`) podem passar por *swap/core dumps*.
- Ficheiro único sem histórico verificável nem proteção contra *rollback* (restaurar uma versão antiga válida do ficheiro).
- Cabeçalho KDBX3 não autenticado; se o ArcaMea precisar de compatibilidade KDBX3, herda essa fraqueza.
- Associação de browser por chave pública gravada na DB é um *bearer token* — qualquer código que a leia pode reutilizá-la.
- Confiança no SO para native messaging: qualquer extensão instalada com o ID allowlistado pode falar com o host (a decisão final é o diálogo de acesso).

### 1.9 Ideias para o ArcaMea

| Decisão | Ideia | Justificação |
|---|---|---|
| **Adotar** | Separar "chave de abertura do cofre" de "chave de sessão do cliente", com associação por **par de chaves** e assinatura do challenge, não por public key gravada | Corrige o bearer token de `BrowserAction.cpp:204-215`; o ArcaMea já tem OPAQUE e pode derivar uma chave de provisão de cliente. |
| **Adotar** | Versionamento explícito do envelope com máscara crítica e promoção automática (`KeePass2.h:32-39`, `KeePass2Writer.cpp:52-87`) | Permite evoluir protobuf determinístico com padding sem quebrar leitores antigos. |
| **Adotar** | HMAC por bloco com chave derivada do índice (`HmacBlockStream.cpp:248-255`) se o cofre precisar de escrita incremental | Mantém autenticidade mesmo com cifra não-AEAD; no ArcaMea, porém, XChaCha20-Poly1305 por registo já resolve isto com menos código — **rejeitar** a camada extra. |
| **Adotar** | Markers de clipboard sensível por plataforma + limpeza condicional (`Clipboard.cpp:56-66`, `:109-119`) | Barato e aplicável ao cliente Firefox/WebApp. |
| **Rejeitar** | Argon2d como KDF por omissão (`kdfToString` chega a sugerir "recomendado" em `KeePass2.cpp:143-153`) | Argon2d é vulnerável a side-channel; o ArcaMea já escolheu Argon2id corretamente. |
| **Rejeitar** | Ficheiro único com backup opcional desativado (`Config.cpp:65-66`) | Incompatível com 10–20 anos de vida e host/DB hostis; o ArcaMea precisa de log append-only e proteção de rollback. |

---

## 2. keepassxc-browser (`_ref/keepassxc-browser`)

### 2.1 O que é, linguagem, licença

Extensão WebExtension (JavaScript) para Chrome/Firefox/Edge/Brave/Vivaldi/Tor, versão `1.10.4.1` em `_ref/keepassxc-browser/keepassxc-browser/manifest.json`. GPL v3 (`_ref/keepassxc-browser/LICENSE:1-3`). Não guarda base de dados: é um cliente de native messaging do KeePassXC (com fallback WebSocket para proxy, `client.js:1-8`).

### 2.2 Superfícies e funcionalidades implementadas

- Preenchimento de formulários, submissão, criação de credenciais, TOTP, geração de senha no desktop, passkeys/WebAuthn, HTTP auth, Auto-Type global, bloqueio remoto da DB: lista de ações em `keepassxc-protocol.md:31-52` e despacho em `BrowserAction.cpp:79-119`.
- Permissões pedidas: `activeTab, clipboardWrite, contextMenus, cookies, nativeMessaging, notifications, offscreen, storage, tabs, webNavigation, webRequest, webRequestAuthProvider`, com `<all_urls>`, `https://*/*`, `http://*/*` (`manifest.json`).
- Ficheiros principais: `background/client.js` (canal e criptografia), `background/keepass.js` (estado/associação), `background/page.js` (origem/iframes/suffixo), `content/fill.js`, `content/passkeys-inject.js`, `background/httpauth.js`.

### 2.3 Arquitetura de segurança e gestão de chaves

Não há KDF nem envelope próprio: o segredo trafega cifrado apenas no canal NaCl. O extension gera `keyPair` temporário por lançamento e uma `identification key` persistente usada apenas para associar (`keepassxc-protocol.md:5-23`). Mensagens usam `nacl.box` com nonce aleatório de 24 B; a resposta usa nonce incrementado por libsodium-style carry (`client.js:266-295`, `:368-387`). O host valida comprimento de nonce/chave e usa `crypto_box_easy/open_easy` (`BrowserMessageBuilder.cpp:213-255`, `:281-320`). O `clientID` de 24 B identifica sessões quando há proxy (`keepassxc-protocol.md:24-29`). O `requestId` usa `Math.random()` (`client.js:270-273`), apenas para correlacionar erros.

A associação é verificada no desktop por comparação de chave pública (`BrowserAction.cpp:197-219`); o protocolo admite explicitamente que "only the public key part is ever used which might be a tiny flaw" (`keepassxc-protocol.md:14-23`).

### 2.4 Modelo de sync/conflitos e offline

Não há sincronização de dados: o extension é stateless além de `storage` para associações/config; a DB vive no desktop. Sem desktop, as ações falham com `TIMEOUT_OR_NOT_CONNECTED` (`client.js:9-20`, `keepass.js:600-622`). Não existe modo offline com cache de segredos — propriedade a copiar.

### 2.5 2FA e recuperação

Pedido `get-totp` devolve o código calculado pelo desktop (`keepass.js:570-598`), sem guardar o seed no browser. Passkeys usam `window.isSecureContext` e verificam `/.well-known/webauthn` para *related origins* (`content/passkeys-inject.js:128`, `keepass.js:928-940`). Recuperação de associação: nova associação exige confirmação na app e nome único (`BrowserService.cpp:601-653`).

### 2.6 Integração com browser/mobile/desktop

Native messaging com nomes de host por browser e allowlist deIDs de extensão (`NativeMessageInstaller.cpp:40-75`). Domínio base é inferido por tentativa de escrita de cookie com `sameSite=strict`, removido a seguir (`page.js:372-412`); iframes só são autorizados se `origin` igual ao da aba (`page.js:349-364`); exceções por site ficam em `tabs.updateTabValues` (`page.js:340-347`). O bloqueio de domínios de autofill tem preferência própria em KeePassDX, não aqui.

### 2.7 Decisões notáveis (com citações)

1. **Criptografia ponta a ponta até ao host nativo**, mesmo passando por proxy WebSocket: `client.js:368-387` e `BrowserMessageBuilder.cpp:242-320`.
2. **Chaves de sessão efémeras + chave de identificação persistente** separadas (`keepassxc-protocol.md:14-23`), limitando o valor de um nonce/canal capturado.
3. **Origem determinada no cliente e revalidada no host**: o extension envia `siteUrl`/`formUrl`, o desktop aplica a prioridade e o diálogo de acesso (`BrowserService.cpp:1339-1408`, `:1289-1309`).
4. **Iframe policy estrita por `origin`** (`page.js:349-364`) — bem mais segura que correspondência por sufixo de hostname.

### 2.8 Lacunas face ao modelo de ameaças do ArcaMea

- O `getBaseDomainFromUrl` usa escrita de cookie como oráculo de PSL (`page.js:388-409`); é engenhoso mas depende de permissão `cookies` e de comportamento do browser — um site que consiga influenciar cookies/host pode afetar a inferência.
- A associação é "algo que se sabe" (chave pública gravada na DB); não há prova de posse da chave privada de identificação no desktop (`BrowserAction.cpp:210-213`).
- `Math.random()` para `requestId` é fraco, embora não seja usado como segurança (`client.js:270-273`).
- `<all_urls>` + content scripts em todas as páginas ampliam superfície de injeção; o modelo do ArcaMea deve pedir permissões por origem explicitamente associada.
- Confia no browser para validar origem Web e no SO para registar o host nativo; se a postura for "browser hostil", é insuficiente.

### 2.9 Ideias para o ArcaMea

| Decisão | Ideia | Justificação |
|---|---|---|
| **Adotar** | Separar identidade de sessão efémera de identidade de longo prazo e cifrar cada mensagem com chave de sessão; assinar o challenge da associação com a privada | Corrige a lacuna explicitamente admitida em `keepassxc-protocol.md:14-23`. |
| **Adotar** | Rejeitar iframes por `origin` exato, com opt-in explícito por site (`page.js:349-364`) | Protege contra phishing de frame, sem depender de sufixos. |
| **Adotar** | Enviar ao core tanto a origem da página como a origem do formulário e exigir que ambas correspondam (`BrowserService.cpp:1299-1307`) | DetetaFormulários hospedados noutro domínio. |
| **Rejeitar** | Inferir domínio-base via cookies (`page.js:372-412`) | O ArcaMea já tem cliente nativo e pode usar lista de sufixos públicos estática/compilada, sem permissão `cookies`. |
| **Rejeitar** | Correspondência por sufixo de host com prioridade (`BrowserService.cpp:1391-1397`, `:1615-1617`) como regra geral | `evil-example.com` pode satisfazer sufixo de `example.com` se a validação de base domain falhar; exigir hostname exato por omissão, com wildcard explícito e ancorado. |

---

## 3. KeePassDX (`_ref/keepassdx`)

### 3.1 O que é, linguagem, licença

Cliente Android Kotlin/Java/JNI para KDB/KDBX 1–4, versão `4.6.0` (`_ref/keepassdx/app/build.gradle.kts:23-24`). GPL v3 (`_ref/keepassdx/LICENSE:1-3`); componentes de terceiros listados em `_ref/keepassdx/LICENSES/`. Suporta também passkeys, OTP, autofill e Magikeyboard (`_ref/keepassdx/README.md:5-22`).

### 3.2 Superfícies e funcionalidades implementadas

- Leitura KDBX 3/4 com verificação de hash/HMAC do cabeçalho e fluxo HMAC (`DatabaseInputKDBX.kt:123-208`), inner header e XML streamed (`:206-222`).
- Cifras AES/Twofish/ChaCha20 e KDFs AES/Argon2d/Argon2id em `database/.../crypto/`.
- Proteção de memória configurável por campo (`MemoryProtectionConfig.kt:22-53`), valores em `CharArray` com `clear()` (`ProtectedString.kt:30-78`).
- Biometria/desbloqueio por credencial do dispositivo (`biometric/DeviceUnlockManager.kt:48-150`), timeout (`timeout/TimeoutHelper.kt:31-147`), clipboard com limpeza (`timeout/ClipboardHelper.kt:62-163`).
- Autofill Android 8+, passkeys, Magikeyboard, blocklist por app e domínio (`credentialprovider/`).
- Merge de bases KDBX por `lastModificationTime` e objetos eliminados (`merge/DatabaseKDBXMerger.kt:232-312`, `:463-591`).

### 3.3 Arquitetura de segurança e gestão de chaves

Argon2 usa valores próprios: 3 iterações, 16 MiB, paralelismo 4, versão 1.3, salt 32 B gerado em `randomize()` (`Argon2Kdf.kt:39-50`, `:122-125`, `:234-259`). Limites validados antes de derivar (`:55-64`, `:106-120`). UUIDs Argon2d/Argon2id são os mesmo do KeePass (`Argon2Kdf.kt:193-227`).

A verificação KDBX4 segue a especificação: compara SHA-256 do cabeçalho, calcula `blockKey = SHA512(hmacKey)` com `MAX_BYTES`, HMAC-SHA256 do cabeçalho e abre `HmacBlockInputStream` antes do `CipherInputStream` (`DatabaseInputKDBX.kt:175-199`). KDBX3 usa `streamStartBytes` e `HashedBlockInputStream` (`:156-174`). O *inner random stream* é escolhido de `CrsAlgorithm` (`:210-214`).

Memória: `ProtectedString` guarda `CharArray` e expõe `clear()` que preenche com NUL (`ProtectedString.kt:34-35`, `:75-78`; `ArrayUtil.kt:27-29`). Não há `mlock`: oarmazenamento é heap JVM/ART. A proteção por campo por omissão cobre password e notes, mas **não** título, usuário, URL (`MemoryProtectionConfig.kt:48-53`).

Biometria: chave AES no Android KeyStore com `setUserAuthenticationRequired(true)`, invalidação ao registar novo biológico e StrongBox quando disponível (`DeviceUnlockManager.kt:91-143`); o algoritmo é AES/CBC/PKCS7 (`DeviceUnlockManager.kt:342-346`) e o valor cifrado é a credencial mestra por DB. Não há MAC sobre esse blob — a integridade depende do Keystore e do bloqueio da chave.

### 3.4 Modelo de sync/conflitos e offline

Totalmente offline, ficheiro único via SAF/provedor de armazenamento. O merge é manual ("merge from database") e usa relógios locais: se `lastModificationTime` da entrada/grupo a merger for posterior, substitui; se for anterior, mantém; se igual, compara títulos e histórico (`DatabaseKDBXMerger.kt:463-525`, `:557-591`); eliminações aplicam-se apenas se `deletionTime > lastModificationTime` (`:317-321`, `:361-365`). Isto é vulnerável a relógios locais divergentes e a *rollback* — o ArcaMea não deve copiar este critério.

### 3.5 2FA e recuperação

- OTP local HOTP/TOTP: parsing de `otpauth://` e cálculo em `database/.../otp/` (`OtpEntryFields.kt`, `TokenCalculator.kt`).
- Passkeys com chaves privadas guardadas localmente (README:5-7) e serviço `PasskeyProviderService.kt`; verificação de/apps privilegiadas em `credentialprovider/passkey/util/PrivilegedAllowLists.kt:181-190`.
- Desbloqueio rápido via biometria não substitui a credencial mestra: esta fica cifrada no Keystore; se o keystore for invalidado, as entradas são apagadas e o utilizador reintroduz a credencial (`DeviceUnlockManager.kt:191-205`).

### 3.6 Integração com browser/mobile/desktop

Autofill: `KeeAutofillService.kt:130-155` extrai `applicationId` e `webDomain` via `StructureParser.kt:94-132`; `SearchHelper.kt:91-130` converte `SearchInfo` em parâmetros de pesquisa (domínio, app-id, relying party, OTP). A correspondência de domínio usa `inTheSameDomainAs` com comparação case-insensitive e sufixo `.host` opcional (`UriHelper.kt:70-98`); por omissão o domínio é reduzido a "public suffix + 1" salvo se `searchSubDomains` estiver ativo (`app/.../SearchHelper.kt:60-84`, `PreferencesUtil.kt:128-132`). Blocklist por app e domínio em `KeeAutofillService.kt:514-535`. Clipboard com marcação `IS_SENSITIVE` e limpeza condicional (`ClipboardHelper.kt:112-133`, `:79-89`). Timeout padrão 5 min com alarme exato e verificação de tempo persistido (`TimeoutHelper.kt:33-34`, `:60-85`, `:117-147`).

Lado desktop: lê os mesmos ficheiros KDBX do KeePassXC; não há integração de browser própria.

### 3.7 Decisões notáveis (com citações)

1. **Verificação rigorosa do cabeçalho KDBX4 antes de qualquer decrypt** (`DatabaseInputKDBX.kt:175-199`) — falha cedo e distingue credenciais erradas de ficheiro corrompido.
2. **Validação explícita de limites KDF** para evitar OOM/DoS a partir de parâmetros hostis do cabeçalho (`Argon2Kdf.kt:55-64`, `:106-120`).
3. **Chave biométrica ligada ao conjunto de biológicos atual** (`setInvalidatedByBiometricEnrollment(true)` em `DeviceUnlockManager.kt:112-114`) — revogação automática quando o atacante regista nova impressão digital.
4. **Clipboard limpo apenas se o valor não tiver sido substituído** (`ClipboardHelper.kt:82-88`), evitando apagar dados de outra app.

### 3.8 Lacunas face ao modelo de ameaças do ArcaMea

- Defaults Argon2 (3 iterações / 16 MiB) muito abaixo dos do desktop (10 / 64 MiB) — um cofre criado no telemóvel é mais fraco por omissão.
- AES/CBC/PKCS7 sem MAC no blob biométrico (`DeviceUnlockManager.kt:344-346`, `:213-233`).
- Correspondência de domínio por sufixo (`UriHelper.kt:84-87`) e redução a "public suffix + 1" (`app/.../SearchHelper.kt:72-79`) podem expor credenciais a subdomínios partilhados.
- Merge baseado em relógio local e sem assinatura/cronologia do servidor (`DatabaseKDBXMerger.kt:509-520`) não resolve conflitos num modelo com servidor não-confiável.
- Sem `mlock`; `ProtectedString.toString()` materializa `String` imutável (`ProtectedString.kt:71-73`).

### 3.9 Ideias para o ArcaMea

| Decisão | Ideia | Justificação |
|---|---|---|
| **Adotar** | Validar limites de KDF lidos do envelope antes de alocar memória (`Argon2Kdf.kt:55-64`) | Essencial com DB/host hostil: parâmetros podem ser armazenados pelo atacante para forçar OOM. |
| **Adotar** | Biometria como *desbloqueio de chave em Keystore* com invalidação no enrollment e StrongBox (`DeviceUnlockManager.kt:100-137`), nunca como substituto da senha-mestre | Mantém o modelo zero-knowledge e dá revogação prática. |
| **Adotar** | Limpar clipboard só se o valor for ainda o nosso (`ClipboardHelper.kt:82-88`) e marcar `IS_SENSITIVE` (`:119-123`) | Evita destruir dados alheios e avisa o SO. |
| **Rejeitar** | Correspondência por `endsWith(".$host")` (`UriHelper.kt:84-87`) | Adotar hostname exato por omissão; sufixo só com consentimento explícito por entrada. |
| **Rejeitar** | Merge por `lastModificationTime` local (`DatabaseKDBXMerger.kt:509-520`) | Num sistema multiutilizador com relógios hostis, usar sequência monotónica assinada pelo core, não relógio. |
| **Rejeitar** | Argon2 3 iterações / 16 MiB por omissão (`Argon2Kdf.kt:248-252`) | Fixar os parâmetros do ArcaMea no servidor/core e não os deixar negociar pelo cliente. |

---

## 4. Android Password Store (`_ref/android-password-store`)

### 4.1 O que é, linguagem, licença

Cliente Android do `pass`: Kotlin/Compose, usa PGPainless/BouncyCastle para OpenPGP e JGit para Git. GPL-3.0-only (`_ref/android-password-store/LICENSE.txt:1-3`; SPDX `GPL-3.0-only` nos fontes, ex. `.../PGPainlessCryptoHandler.kt:1-5`). **O projeto está anunciado como sem desenvolvimento ativo** (`_ref/android-password-store/README.md:1-3`).

### 4.2 Superfícies e funcionalidades implementadas

- CRUD de ficheiros `.gpg` num diretório que é um repositório Git: `data/repo/`, `ui/crypto/`.
- Cifragem OpenPGP para destinatários, com ascii armor opcional (`crypto/pgpainless/.../PGPainlessCryptoHandler.kt:92-136`); decrypt com chave secreta e/ou passphrase simétrica (`:44-84`).
- Gestão de chaves PGP importadas/merged (`crypto/.../PGPKeyManager.kt:40-75`).
- Sync Git: `SyncOperation.kt` (add → status → commit → pull --rebase → push --all) e `GitCommandExecutor.kt:45-127`.
- Autofill com mapeamentos explícitos entry↔origem (`util/autofill/AutofillMatcher.kt:49-164`); biometria (`util/auth/BiometricAuthenticator.kt:20-79`); TOTP em `otpauth://` na 2ª linha do ficheiro (`ui/crypto/EditPasswordScreen.kt:99`, `util/totp/`); geração de senhas em `passgen/`.

### 4.3 Arquitetura de segurança e gestão de chaves

Não há KDF próprio nem AEAD próprio: a cifra é OpenPGP (híbrida, com MDC/integridade). O decrypt exige pelo menos uma chave, usa `SecretKeyRingProtector.unlockAnyKeyWith(passphrase)` e `ConsumerOptions.addDecryptionKeys/addDecryptionPassphrase`; `MessageNotIntegrityProtectedException` é tratado explicitamente (`PGPainlessCryptoHandler.kt:44-84`). O encrypt usa `EncryptionOptions.addRecipients()` e verifica que o resultado foi cifrado para todos os anéis de chaves (`:92-130`). **Não há assinatura nem verificação de assinatura**: `ProducerOptions.encrypt(...)` não chama `sign`, e `ConsumerOptions` não regista chaves de verificação nem exige `mustBeSigned` — a autenticidade do ficheiro não é verificada na app, apenas a posse da chave de decrypt.

Chaves: `PGPKeyManager` grava chaves em ficheiros no `filesDir/keys`, aceita substituição de pública por secreta e faz merge de certificados (`PGPKeyManager.kt:40-75`). A confiança é, portanto, **delegada ao utilizador e ao anel de chaves local**, sem validação de fingerprints.

Cache de passphrase: `SharedPreferences` encriptadas com `AES256_SIV` (chaves) / `AES256_GCM` (valores), master key no Android Keystore com StrongBox e `setUserAuthenticationRequired(true, 60s)` (`PGPPassphraseCache.kt:21-64`). Isto guarda a passphrase em claro dentro do envelope encriptado por 60 s.

`canHandle()` decide pelo sufixo `.gpg` — nome do ficheiro é metadado não autenticado (`PGPainlessCryptoHandler.kt:138-141`).

### 4.4 Modelo de sync/conflitos e offline

Offline-first com Git: `SyncOperation.kt` faz `add .`, `status`, `commit -a`, `pull --rebase origin`, `push --all origin`. O executor trata falhas de rebase/merge e `non-fast-forward` como erros explícitos (`GitCommandExecutor.kt:73-119`). Não há resolução semântica de conflitos: são ficheiros `.gpg` opacos, logo um conflito do Git é um conflito binário. O histórico Git é a única defesa contra *rollback*, e um atacante com acesso ao remote pode reescrever/refazer commits.

### 4.5 2FA e recuperação

- TOTP lido de URI `otpauth://` no conteúdo descriptografado e renderizado com contagem decrescente (`ui/crypto/DecryptActivity.kt:294-310`, `ui/adapters/FieldItemAdapter.kt:41-47`).
- Autofill inclui OTP quando presente (`util/autofill/AutofillPreferences.kt:33-34`).
- Biometria: `BiometricPrompt` com `DEVICE_CREDENTIAL or BIOMETRIC_WEAK` — **não** exige `BIOMETRIC_STRONG` (`BiometricAuthenticator.kt:20-22`, `:52-79`).
- Recuperação: chave secreta PGP + passphrase; perder ambos é perda total. Sem código de recuperação.

### 4.6 Integração com browser/mobile/desktop

Apenas Android. Autofill usa associações explícitas guardadas em `SharedPreferences`: `matches;<origin> → caminhos de ficheiro` (`AutofillMatcher.kt:26-35`, `:61-64`, `:103-121`). Para apps, guarda hash dos certificados e levanta `AutofillPublisherChangedException` se mudar (`AutofillMatcher.kt:66-93`, `:103-109`). Para web, **não guarda hash**: comenta que "it can only originate from browsers we trust to verify the origin" (`:91-93`) — confiança direta no browser. Máximo de 10 matches por origem (`:54`, `:150-158`).

### 4.7 Decisões notáveis (com citações)

1. **Associação explícita entry↔origem em vez de correspondência heurística por URL** (`AutofillMatcher.kt:49-64`) — reduz drasticamente falsos positivos.
2. **Pinning do assinante da app** via hash de certificados (`AutofillMatcher.kt:66-93`) — boa defesa contra app repackaged.
3. **Sync com pull --rebase obrigatório** (`SyncOperation.kt`) e erro explícito em non-fast-forward (`GitCommandExecutor.kt:91-104`).
4. **Cache de passphrase com StrongBox e exigência de auth recente** (`PGPPassphraseCache.kt:54-64`).

### 4.8 Lacunas face ao modelo de ameaças do ArcaMea

- **Nenhuma verificação de assinatura OpenPGP dos ficheiros de senha** (`PGPainlessCryptoHandler.kt:60-68`, `:118-129`): um atacante com a chave pública de destinatário pode produzir conteúdo cifrado e o cliente aceita-o.
- Confiança externa em GPG/OpenPGP: o ArcaMea não pode depender de chaveiros, Web of Trust ou implementação OpenPGP do cliente.
- Git não impede rollback; remote hostil pode reescrever história.
- Autofill web confia no browser sem verificação criptográfica da origem (`AutofillMatcher.kt:91-93`).
- `BIOMETRIC_WEAK` é insuficiente para o nosso modelo de ameaças.
- Projeto sem manutenção ativa (`README.md:1-3`); não é base viável para 10–20 anos.

### 4.9 Ideias para o ArcaMea

| Decisão | Ideia | Justificação |
|---|---|---|
| **Adotar** | Associação explícita e persistente entre credencial e origem, com pinning do assinante da app (`AutofillMatcher.kt:103-121`, `:66-93`) | Substitui correspondência por sufixo; combina bem com OPAQUE por origem. |
| **Adotar** | Sync com rebase e rejeição de non-fast-forward (`SyncOperation.kt`, `GitCommandExecutor.kt:91-104`) | Como inspiração de UX de conflito; no ArcaMea, rebase deve ser substituído por resolução semântica no core. |
| **Adotar** | Cache de segredo curto atrás de auth do SO e StrongBox (`PGPPassphraseCache.kt:54-64`) | Aplicável à senha-mestre de backup, com janela ainda menor. |
| **Rejeitar** | OpenPGP externo como camada de confiança (`PGPainlessCryptoHandler.kt:44-136`) | Sem assinatura verificada, é só confidencialidade; o ArcaMea assina cada registo com a sua RK. |
| **Rejeitar** | `BIOMETRIC_WEAK`/device credential como única porta (`BiometricAuthenticator.kt:20-22`) | Usar `BIOMETRIC_STRONG` e manter a senha-mestre como fallback. |
| **Rejeitar** | Confiar no browser para origem web (`AutofillMatcher.kt:91-93`) | O ArcaMea assume browser hostil; exigir origem verificada pelo core/native messaging. |

---

## 5. password-store (`_ref/password-store`)

### 5.1 O que é, linguagem, licença

Script Bash de ~711 linhas que implementa `pass`, the standard unix password manager, versão 1.7.4 (`_ref/password-store/src/password-store.sh:250-263`). GPL-2.0-or-later (`_ref/password-store/COPYING:1-8`, cabeçalho do script `:3-4`). Depende de `gpg`, `git`, `xclip`/`wl-copy`, `tree`, `qrencode`.

### 5.2 Superfícies e funcionalidades implementadas

Comandos em `cmd_usage()` (`password-store.sh:265-320`) e despacho em `:695-710`: `init`, `ls`, `find`, `show`, `grep`, `insert`, `edit`, `generate`, `rm`, `mv`, `cp`, `git`, extensões. Cada segredo é um ficheiro `<nome>.gpg` em `$PASSWORD_STORE_DIR`; o primeiro linha é a senha, as restantes metadados (implicitamente em `cmd_show -c`, `:377-387`, e em `generate --in-place`, `:531-540`). Um ficheiro `.gpg-id` por diretório lista os destinatários (`set_gpg_recipients`, `:70-108`).

### 5.3 Arquitetura de segurança e gestão de chaves

Toda a cripto é delegada ao executável `gpg` com opções `"--quiet --yes --compress-algo=none --no-encrypt-to"` e agente quando disponível (`:9-13`). Os destinatários vêm do `.gpg-id` mais próximo, com verificação opcional de assinatura desse ficheiro (`:83-108`). Não há KDF, AEAD ou envelope implementados no `pass` — GPG/OppenPGP fornece cifragem híbrida e MDC.

`verify_file()` só atua se `PASSWORD_STORE_SIGNING_KEY` estiver definida; exige assinatura detatchada e compara fingerprints de 40 hex (`password-store.sh:59-69`). É chamada apenas para `.gpg-id` (`:100`) e extensões do utilizador (`:676`) — **nunca para ficheiros `.gpg` de senhas**. A documentação confirma o âmbito: "all `.gpg-id` files and non-system extension files must be signed" (`man/pass.1:459-464`). A opção `pass.signcommits` permite assinar commits Git com `-S` (`:43-48`), não os segredos.

Excerto 3 — verificação de assinatura:

```bash
verify_file() {
	[[ -n $PASSWORD_STORE_SIGNING_KEY ]] || return 0
	[[ -f $1.sig ]] || die "Signature for $1 does not exist."
	local fingerprints="$($GPG $PASSWORD_STORE_GPG_OPTS --verify --status-fd=1 "$1.sig" "$1" 2>/dev/null | sed -n 's/^\[GNUPG:\] VALIDSIG \([A-F0-9]\{40\}\) .* \([A-F0-9]\{40\}\)$/\1\n\2/p')"
	local fingerprint found=0
	for fingerprint in $PASSWORD_STORE_SIGNING_KEY; do
		[[ $fingerprint =~ ^[A-F0-9]{40}$ ]] || continue
		[[ $fingerprints == *$fingerprint* ]] && { found=1; break; }
	done
	[[ $found -eq 1 ]] || die "Signature for $1 is invalid."
}
```

Fonte: `_ref/password-store/src/password-store.sh:59-69` — GPL-2.0-or-later (`_ref/password-store/COPYING:3-8`).

Geração: `read -r -n $length pass < <(LC_ALL=C tr -dc "$characters" < /dev/urandom)`, com comprimento por omissão 25 e charset `[:punct:][:alnum:]` (`:19-21`, `:529-530`). Edição usa diretório temporário seguro em `/dev/shm` com `umask 077` e `shred` quando `/dev/shm` não existe (`:6`, `:206-234`). Clipboard: `CLIP_TIME=45`, `wl-copy --sensitive --foreground` ou `xclip` com restauro do conteúdo anterior (`:16-21`, `:157-183`).

### 5.4 Modelo de sync/conflitos e offline

Totalmente offline; sincronização é **delegada ao Git** através de `pass git <comandos>` (`:642-660`), com examples `pass git push -u --all` no manual (`man/pass.1:302-380`). O init cria `.gitattributes` com `*.gpg diff=gpg` e configura um `textconv` que descriptografa para diff (`:649-652`), o que é uma decisão discutível: torna diffs legíveis mas exige executar o `gpg` a partir de config do repositório. Reescrita de destinatários (`reencrypt_path`, `:110-141`) reencripta todos os `.gpg` quando a lista de chaves muda.

Conflitos Git em ficheiros `.gpg` são binários; não há merge semântico. Um `git reset --hard` para uma versão antiga é indetetável pelo `pass`.

### 5.5 2FA e recuperação

O core não implementa 2FA; a geração TOTP é feita por extensões (o repositório não inclui `pass-otp`; `contrib/` não contém implementação OTP). Recuperação depende inteiramente do anel de chaves GPG e da sua passphrase; perda da chave secreta = perda de todos os segredos (a menos que exista outro destinatário no `.gpg-id`). Não há senha-mestre de backup independente.

### 5.6 Integração com browser/mobile/desktop

Unix-like com X11/Wayland (clipboard/QR, `:157-204`); extensões em `$PREFIX/.extensions` carregadas por `source` (`:669-686`); `Android Password Store` e `passff` são clientes externos. Não há browser nativo nem WebView neste repositório.

### 5.7 Decisões notáveis (com citações)

1. **`umask 077` global + `/dev/shm` para plaintext temporário** (`:6`, `:206-234`) — higiene explícita e simples de copiar.
2. **Assinatura opcional da config (`.gpg-id`) e de extensões executáveis**, não dos segredos (`:59-69`, `:100`, `:676`; `man/pass.1:459-464`) — protege o vetor de code execution, não os dados.
3. **Clipboard com restauro do valor anterior**, não apenas limpeza (`:170-178`) — evita destruir conteúdo alheio.
4. **Senhas lidas diretamente de `/dev/urandom`** (`:529-530`), sem RNG próprio.

### 5.8 Lacunas face ao modelo de ameaças do ArcaMea

- Confiança total em `gpg`, na sua config (`PASSWORD_STORE_GPG_OPTS`) e no anel de chaves do utilizador.
- Nenhuma assinatura/autenticidade dos ficheiros de senha; a integridade depende do MDC do OpenPGP e da boa vontade de quem encriptou.
- Nenhuma proteção contra rollback; Git é armazenamento, não registro de confiança.
- Segredo em variável Bash (`pass`), em pipes e no editor temporário; sem `mlock` e com `shred` apenas no fallback.
- Metadados (nomes de ficheiro, hierarquia de diretórios) em claro no repositório — inaceitável se o adversário lê a DB.
- Um único `.gpg-id` por diretório define destinatários; não há chaves por registo nem rotação granular.

### 5.9 Ideias para o ArcaMea

| Decisão | Ideia | Justificação |
|---|---|---|
| **Adotar** | `umask` restritivo, tmpdir em memória com `shred` no fallback (`password-store.sh:6`, `:206-234`) | Regra simples para qualquer ferramenta CLI do ArcaMea que materialize plaintext. |
| **Adotar** | Restaurar clipboard anterior, não apenas limpar (`:170-178`) | Evita dano colateral em cliente desktop. |
| **Adotar** | Exigir assinatura de qualquer código/config extensível (`man/pass.1:459-464`) | O ArcaMea recusa WebView/Capacitor; o princípio de "config assinada" aplica-se a plugins e política. |
| **Rejeitar** | `gpg` externo e anel de chaves como raiz de confiança (`:9-13`, `:70-108`) | Viola zero-knowledge com servidor não-confiável e impossibilita verificação por registo. |
| **Rejeitar** | Nomes de entrada em claro como metadados do repositório (`cmd_find`, `:403-407`) | O ArcaMea deve cifrar e paddingar também os nomes/índices. |
| **Rejeitar** | Git como único mecanismo de histórico/rollback (`:642-659`) | Substituir por log append-only com cabeçalho encadeado e sequência monotónica verificada pelo core. |

---

## Tabela comparativa final

| Repositório | Formato / chave | KDF | Cifragem e autenticidade | Sync / conflitos | Origem e autofill | 2FA / biometria | Lição principal para o ArcaMea |
|---|---|---|---|---|---|---|---|
| **KeePassXC** | KDBX 3/4.1; `SHA256(masterSeed‖transformedKey)`, HMAC key `SHA512(masterSeed‖transformed‖01)` (`Kdbx4Reader.cpp:59-82`) | Argon2d/id padrão 10/64 MiB/4, ou AES-KDF (`Argon2Kdf.h:23-26`) | AES-256-CBC/Twofish/ChaCha20 + HMAC de cabeçalho e por bloco; inner XOR ChaCha20 (`HmacBlockStream.cpp:124-176`) | Ficheiro único, backup local opcional; última escrita vence (`Database.cpp:358-431`) | Native messaging NaCl box; allow/deny por host, prioridade URL exata→subdomínio (`BrowserService.cpp:1339-1408`) | YubiKey CR, TOTP, passkeys; sem recuperação | Copiar versionamento e rigor do cabeçalho; rejeitar associação por chave pública e ficheiro único |
| **keepassxc-browser** | Sem DB; pares NaCl efémeros + chave de identificação gravada na DB | N/A | `crypto_box` com nonce aleatório/incrementado, assinatura da associação **ausente** (`client.js:266-387`) | Stateless, sem cache offline | Cookie-PSL heurístico, iframe por `origin` exato, validação no desktop (`page.js:349-436`) | TOTP/get, passkeys com `isSecureContext`; sem biometria | Copiar separação chave de sessão/identidade e rejeição de iframes; rejeitar PSL por cookie e sufixo de host |
| **KeePassDX** | KDB/KDBX 1–4, verificação SHA/HMAC antes do decrypt (`DatabaseInputKDBX.kt:175-199`) | Argon2 3/16 MiB/4 ou AES; limites validados (`Argon2Kdf.kt:39-64`) | Mesmas cifras KDBX; `CharArray` com `clear()`, sem mlock | Ficheiro único, merge manual por `lastModificationTime` (`DatabaseKDBXMerger.kt:509-520`) | Autofill por domínio com sufixo opcional e app-id; blocklist | TOTP/HOTP, passkeys; AES-CBC/PKCS7 no Keystore biométrico | Copiar validação de limites KDF e biometria com invalidação; rejeitar merge por relógio e sufixo de domínio |
| **Android Password Store** | Ficheiro `.gpg` por segredo, `.gpg-id` por diretório | OpenPGP (delegado) | OpenPGP híbrido com MDC; **sem assinatura verificada** (`PGPainlessCryptoHandler.kt:44-129`) | Git add/commit/pull --rebase/push; conflitos binários (`SyncOperation.kt`) | Associação explícita + pin de certificado de app; web confia no browser (`AutofillMatcher.kt:66-93`) | TOTP em URI, biometria `BIOMETRIC_WEAK`, cache de passphrase 60 s | Copiar associação explícita e pinning; rejeitar GPG externo, biometria fraca e projeto sem manutenção |
| **password-store** | `<nome>.gpg`, `.gpg-id`; GPG externo | OpenPGP (delegado) | `--compress-algo=none --no-encrypt-to`; assinatura apenas de `.gpg-id`/extensões (`password-store.sh:59-69`, `:676`) | `pass git`; `.gitattributes` com textconv; sem merge semântico (`:642-659`) | Nenhuma origem; extensões carregadas com `source` | Sem 2FA no core; extensões externas | Copiar higiene de tmpdir/umask e restauro de clipboard; rejeitar metadados em claro e Git como raiz de confiança |

**Síntese para o ArcaMea:** o que vale da família KeePass é o desenho do envelope versionado, a validação de parâmetros hostis antes da derivação, a separação entre chave de sessão e identidade de cliente, e as regras de higiene de clipboard/memória. O que não vale é a raiz de confiança: ficheiro único sem log encadeado, GPG/browser/SO tratados como confiáveis, correspondência por sufixo de host, merge por relógio local e recuperação sem código de backup. O ArcaMea deve manter RK por registo, Argon2id fixo, XChaCha20-Poly1305 por registo com padding protobuf, OPAQUE para autenticação e um registro append-only que detecte rollback — usando o KDBX apenas como referência de compatibilidade de leitura, nunca como modelo de estado.
