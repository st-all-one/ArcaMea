# Dossiê técnico — ecossistema Bitwarden (ArcaMea)

Escopo: cinco clones — `_ref/bitwarden-clients`, `_ref/bitwarden-server`, `_ref/vaultwarden`, e, por follow-up, `_ref/bitwarden-mobile` e `_ref/bitwarden-sdk-internal`. Todas as afirmações abaixo foram lidas nesses clones; as citações usam caminhos relativos à raiz do ArcaMea e números de linha verificáveis.

**Nota de cobertura e limitações:**
- O diretório `apps/mobile` continua ausente do commit de `bitwarden-clients`; a cobertura mobile passou a assentar no repositório independente `_ref/bitwarden-mobile` (secção 4). Esse repositório é a app **legada** .NET MAUI: o próprio `README.md:7-8` remete para os repositórios novos `bitwarden/android` e `bitwarden/ios`, que **não** estão disponíveis. Não descrevo, portanto, as apps nativas atuais.
- O núcleo cripto Rust está agora disponível em `_ref/bitwarden-sdk-internal` (secção 5). Ainda assim não estão neste dossiê os repositórios separados `bitwarden/android`, `bitwarden/ios`, `sdk-sm` ou o código gerado de bindings publicados — todas as afirmações sobre o SDK são do workspace clonado.
- Licenças lidas dos ficheiros: clients = GPL-3.0 por omissão, com módulos comerciais sob Bitwarden License v1.0 apenas em `/bitwarden_license` (`LICENSE.txt:1-10`, `LICENSE_GPL.txt:1-6`, `LICENSE_BITWARDEN.txt:1-6`); server = AGPL-3.0 por omissão, com a mesma ressalva (`LICENSE.txt:1-12`, `LICENSE_AGPL.txt:1-6`); Vaultwarden = AGPL-3.0-only (`LICENSE.txt:1-6`, `Cargo.toml:1-5`); mobile = GPL-3.0 (`LICENSE.txt:1-6`); SDK = escolha do utilizador entre GPL-3.0 **ou** Bitwarden SDK License v2.0, com `bitwarden_license/` apenas sob esta última (`LICENSE:1-8`, `LICENSE_SDK.txt:1-2`).

---

## 1. `_ref/bitwarden-clients`

### 1.1 O que é, linguagem, licença
Monorepo TypeScript/Angular (Nx) dos clientes oficiais: extensão de browser, desktop Electron, WebApp, bibliotecas partilhadas e um crescente conjunto de módulos Rust nativos (`desktop_native`) ligados por NAPI/UniFFI. O manifesto da extensão reporta versão `2026.11.1` e `manifest_version: 3` (`apps/browser/src/manifest.v3.json:1-7`). `@bitwarden/sdk-internal` é uma dependência de trabalho (`package.json:188-190`). Licença GPL-3.0 por omissão, conforme `LICENSE.txt:1-10`.

### 1.2 Superfícies e funcionalidades implementadas
- Cofre com itens de login, nota segura, cartão, identidade, SSH key, conta bancária, carta de condução e passaporte (`libs/common/src/vault/models/domain/cipher.ts:140-155`; filtro de tipos em `src/Api/Vault/Controllers/SyncController.cs:202-209`, no servidor).
- Sends (texto/ficheiro/item) com chave própria e proteção opcional por palavra-passe (`libs/common/src/tools/send/services/send.service.ts:85-110`).
- Organizações/coleções, políticas, passkeys/FIDO2, SSH agent e integração nativa de autofill no desktop (`apps/desktop/desktop_native/autofill_provider/README.md:1-26`).
- Gerador de palavras-passes e frases com conjuntos de caracteres, EFF long wordlist, mínimos por classe e SDK (`libs/tools/generator/core/src/engine/password-randomizer.ts:42-78`, `sdk-password-randomizer.ts:41-69`).
- Autofill de browser com menu inline, overlay, notificações, preenchimento por opid, auto-submit, campo TOTP, cartões, identidades e SSH (`apps/browser/src/autofill/services/autofill.service.ts:481-571`, `:1370`, `:1831`, `:1949`).

### 1.3 Arquitetura de segurança e gestão de chaves

**Formato cripto (`EncString`).** Um valor serializado é `"<tipo>.<peça1>|<peça2>|..."`, em Base64; sem prefixo, assume-se o tipo 0 (`AES-CBC-256`, `iv|data`). O tipo 2 é `AES-CBC-256-HMAC-SHA256` (`iv|data|mac`); os tipos 3–6 são RSA-OAEP (SHA-1/SHA-256, opcionalmente com HMAC); o tipo 7 é `CoseEncrypt0`, cuja descrição no código diz explicitamente que o conteúdo pode ser `XChaCha20Poly1305` (`libs/legacy-crypto/src/enums/encryption-type.enum.ts:3-18`, `:28-49`). A descriptografia dos tipos 0 (sem MAC) está **desativada** no adaptador (`libs/legacy-crypto/src/services/encrypt.service.implementation.ts:52-64`). A cripto simétrica atual passa por `PureCrypto.symmetric_encrypt_string/bytes` no SDK, não por AES no TypeScript (`encrypt.service.implementation.ts:25-47`).

```ts
// Fonte: _ref/bitwarden-clients/libs/legacy-crypto/src/models/enc-string.ts:140-158 — licença GPL-3.0
if (headerPieces.length === 2) {
  try {
    encType = parseInt(headerPieces[0], null);
    encPieces = headerPieces[1].split("|");
  } catch (e) {
    return { encType: NaN, encPieces: [] };
  }
} else {
  encPieces = encryptedString.split("|");
  encType = EncryptionType.AesCbc256_B64;
}
```

O módulo é explicitamente temporário: «Deprecated crypto primitives being retired in favour of the SDK», com importação proibida por regra de lint para código novo (`libs/legacy-crypto/README.md:1-16`).

**KDF.** `PBKDF2_SHA256 = 0`, `Argon2id = 1` (`libs/legacy-crypto/src/enums/kdf-type.enum.ts:3-6`). Valores por omissão: PBKDF2 600 000 iterações (intervalo 600k–2M); Argon2id 6 iterações / 32 MiB / paralelismo 4 (intervalos 2–10 / 16–1024 MiB / 1–16) (`libs/legacy-crypto/src/models/kdf-config.ts:17-19`, `:70-77`). O cliente valida a configuração recebida no pré-login contra mínimos e nomeia o erro «possible pre-login downgrade attack detected» (`kdf-config.ts:46-51`, `:126-144`).

```ts
// Fonte: _ref/bitwarden-clients/libs/legacy-crypto/src/models/kdf-config.ts:70-77 — licença GPL-3.0
export class Argon2KdfConfig {
  static MEMORY = new RangeWithDefault(16, 1024, 32);
  static PARALLELISM = new RangeWithDefault(1, 16, 4);
  static ITERATIONS = new RangeWithDefault(2, 10, 6);

  kdfType: KdfType.Argon2id = KdfType.Argon2id;
```

**Hierarquia de chaves.**
- `MasterKey`: KDF da palavra-passe com **salt = email normalizado** (`trim().toLowerCase()`), feito no cliente (`libs/legacy-crypto/src/services/legacy-compat-key.service.ts:56-74`, `:86-104`; caminho moderno em `libs/common/src/key-management/master-password/services/master-password.service.ts:154-184`).
- `UserKey`: chave simétrica aleatória de 256 bits (`PureCrypto.make_aes256_cbc_hmac_key()`), embrulhada pela MasterKey e enviada ao servidor como `MasterKeyEncryptedUserKey` (`legacy-compat-key.service.ts:41-49`; `master-password.service.ts:193-217`). Isto permite mudar a palavra-passe sem reencriptar o cofre.
- Verificador enviado ao servidor: `PBKDF2(masterKey, password, SHA-256, 1 iteração)` em Base64 (`legacy-compat-key.service.ts:128-145`; `master-password.service.ts:169-184`). **Diferença estrutural face ao OPAQUE do ArcaMea: o servidor guarda um verificador derivado da palavra-passe.**
- Chave assimétrica do utilizador: par gerado a partir da UserKey; a chave privada é guardada no servidor cifrada com a UserKey e a pública em claro (`legacy-compat-key.service.ts:196-209`, `src/Core/Entities/User.cs:51-59`).
- `OrgKey`: uma chave por organização, partilhada por todos os membros confirmados; é descriptada com a chave privada do utilizador (`decapsulateKeyUnsigned`) ou, no caso de provider, desembrulhada com a chave do provider (`libs/common/src/admin-console/models/domain/encrypted-organization-key.ts:30-67`). O servidor guarda `OrganizationUser.Key` por membro (`src/Core/AdminConsole/Entities/OrganizationUser.cs:44`, `:49`).
- Chave por item/anexo: `Cipher.Key` existe e é cifrada com a chave do utilizador/organização (`libs/common/src/vault/models/domain/cipher.ts:201-202`), e os anexos usam `makeDataEncKey` sobre essa chave (`libs/common/src/vault/services/cipher.service.ts:1083-1090`). É o análogo mais próximo da RK por registo do ArcaMea, mas é uma camada opcional, não uma política universal de chave por registo.
- Derivações HKDF internas usam `info = "enc"` / `"mac"` para esticar 32 bytes em 64 (`libs/legacy-crypto/src/services/default-key-generation.service.ts:68-94`); a PRF de WebAuthn reutiliza exatamente este esticamento (`libs/common/src/auth/services/webauthn-login/webauthn-login-prf-key.service.ts:7-28`).

```ts
// Fonte: _ref/bitwarden-clients/libs/legacy-crypto/src/services/default-key-generation.service.ts:49-65 — licença GPL-3.0
async deriveKeyFromPassword(password, salt, kdfConfig): Promise<SymmetricCryptoKey> {
  if (typeof password === "string") password = new TextEncoder().encode(password);
  if (typeof salt === "string") salt = new TextEncoder().encode(salt);
  await SdkLoadService.Ready;
  return new SymmetricCryptoKey(
    PureCrypto.derive_kdf_material(password, salt, kdfConfig.toSdkConfig()),
  );
}
```

**CSPRNG e geração.** Material de chave, salts e índices de geração vêm de `SdkRandomNumberClient().gen_bytes/gen_range` — a implementação Rust não está neste clone (`default-key-generation.service.ts:23-35`; `libs/tools/generator/core/src/engine/sdk-randomizer.ts:17-74`). O gerador legado em TS usa esses índices para construir passwords com pelo menos um caractere de cada conjunto ativo e Fisher–Yates (`password-randomizer.ts:42-78`). Nota de divergência: o auxiliar da extensão `generateRandomChars` usa `crypto.getRandomValues` mas aplica `% 26`, com viés de modulo — é usado para identificadores de UI, não para segredos (`apps/browser/src/autofill/utils/index.ts:14-26`).

**Rotação.** Existe um fluxo de rotação de conta (V1→V2) que reembrulha o estado cripto da conta, acessos de emergência, chaves de organização, passkeys, dispositivos, ciphers, folders e sends; o cliente envia os dados já reencriptados e o servidor valida que todos os conjuntos foram enviados (`src/Api/KeyManagement/Controllers/AccountsKeyManagementController.cs:119-145`, `:289-313`; `src/Core/KeyManagement/UserKey/Implementations/RotateUserAccountKeysCommand.cs:79-125`). A rotação força logout das outras sessões via push (`RotateUserAccountKeysCommand.cs:124`).

**Memória.** Os segredos no browser/desktop são `Uint8Array` em heap gerida por JS/WASM: não há `zeroize`/`mlock` nestes módulos. A exceção é o crate Rust nativo do desktop: um store que mantém valores cifrados com AES-256-GCM sob uma chave por processo protegida por DPAPI (Windows), keyctl/memfd_secret (Linux) ou mlock como fallback, com aviso explícito de que é defesa em profundidade contra dumps de userspace, não contra kernel/admin (`apps/desktop/desktop_native/secure_memory/README.md:1-21`, `src/encrypted_memory_store.rs:10-16`, `:76-105`, `src/secure_key/keyctl.rs:25-54`).

### 1.4 Sincronização, conflitos e offline

- O servidor devolve um **snapshot completo** em `GET /sync`: profile (com chaves), folders, collections, ciphers, domains, policies, sends e `userDecryption` (`libs/common/src/platform/sync/sync.response.ts:11-20`; servidor em `src/Api/Vault/Controllers/SyncController.cs:95-161`).
- `needsSyncing()` compara `AccountRevisionDate` com `lastSync`; se o cliente se considera atualizado, não descarrega (`libs/common/src/platform/sync/default-sync.service.ts:255-280`). Pedidos concorrentes são deduplicados por utilizador (`default-sync.service.ts:226-253`).
- O handler cripto corre **primeiro** e pode rejeitar um sync inteiro se os dados estiverem inconsistentes (`default-sync.service.ts:134-141`, `:471-484`).
- `syncCiphers` faz `clear()` seguido de `replace()` — o servidor é autoridade, não há merge de campo nem fila de escrita offline persistente:

```ts
// Fonte: _ref/bitwarden-clients/libs/common/src/platform/sync/default-sync.service.ts:416-424 — licença GPL-3.0
private async syncCiphers(response: CipherResponse[], userId: UserId) {
  await this.cipherService.clear(userId);
  const ciphers: { [id: string]: CipherData } = {};
  response.forEach((c) => { ciphers[c.id] = new CipherData(c); });
  return await this.cipherService.replace(ciphers, userId);
}
```

- Offline: os ciphers cifrados ficam em estado local com `clearOn: ["logout"]` (`libs/common/src/vault/services/key-state/ciphers.state.ts:17-20`). Resolução de conflito é, na prática, «última escrita no servidor ganha», com `RevisionDate` atualizada no servidor a cada gravação (`src/Core/Vault/Services/Implementations/CipherService.cs:139`, `:263`).
- Notificações WebSocket/push transportam **apenas identificadores e revisões**: `Id`, `UserId`, `OrganizationId`, `CollectionIds`, `RevisionDate` (`_ref/vaultwarden/src/api/notifications.rs:471-501`). O cliente compara `localCipher.revisionDate` e só então faz GET do item (`libs/common/src/platform/sync/core-sync.service.ts:142-212`).

### 1.5 2FA e recuperação
O cliente apresenta TOTP/Authenticator, Email, Duo, Organização-Duo, YubiKey, WebAuthn e RecoveryCode; U2F está marcado como obsoleto (`src/Core/Auth/Enums/TwoFactorProviderType.cs:3-15`; painel em `libs/auth/src/angular/two-factor-auth/two-factor-auth.component.ts:116-117`, `:401-436`). No TOTP o cliente só recolhe o código e trata o paste (`child-components/two-factor-auth-authenticator/two-factor-auth-authenticator.component.ts:36-58`) — o segredo TOTP fica no servidor e é enviado ao registar (`src/Core/Auth/Identity/TokenProviders/AuthenticatorTokenProvider.cs:55-57`). Recuperação: códigos de recuperação, emergency access e recuperação de conta por organização; o servidor pode forçar palavra-passe inicial quando um utilizador TDE perde a mestra (`libs/common/src/platform/sync/default-sync.service.ts:340-375`).

Novidade relevante: **passkey como opção de descrição de desbloqueio** — o servidor envia `webAuthnPrfOptions` com chave privada cifrada, user key cifrada e credential id (`src/Api/Vault/Models/Response/SyncResponseModel.cs:69-96`); o cliente deriva salt `SHA256("passwordless-login")` e HKDF-Expand `enc`/`mac` da PRF (`webauthn-login-prf-key.service.ts:7-28`).

### 1.6 Integração com browser / mobile / desktop
- **Firefox/Chromium:** manifest MV3 com `content_scripts` em `document_start`, um no frame principal e outro `all_frames: true`, `host_permissions` amplas e CSP `wasm-unsafe-eval` (`apps/browser/src/manifest.v3.json:18-34`, `:103-111`). Um transform achata chaves prefixadas por navegador (`__firefox__background` usa scripts em vez de service worker) (`apps/browser/webpack/manifest.js:15-49`).
- **Fluxo de preenchimento:** o background gera um `fillScript` com valores em claro e envia-o por `chrome.tabs.sendMessage` ao content script (`apps/browser/src/autofill/services/autofill.service.ts:553-571`); o content script aplica cada ação por `opid`, escrevendo `element.value` e disparando eventos sintéticos de mouse/teclado/input (`apps/browser/src/autofill/services/insert-autofill-content.service.ts:45-60`, `:202-238`).
- **Defesas no content script:** `window.postMessage` só é aceite se `event.isTrusted`, `source === window` e houver `command` conhecido; o referrer é validado no background; a lista de comandos reenviados exclui explicitamente dados sensíveis (`apps/browser/src/autofill/content/content-message-handler.ts:15-26`, `:100-138`). O preenchimento bloqueia iframe não-confiável e pede confirmação em HTTP quando a credencial tem URI HTTPS (`autofill.service.ts:1583-1650`). Reprompt por item é verificada antes do fill (`autofill.service.ts:608-630`).
- **Mobile:** não verificável neste checkout (ver prefácio). O código partilhado só define preferências (auto-fill on page load, auto-copy TOTP, inline menu) em `libs/common/src/autofill/services/autofill-settings.service.ts:25-68`.
- **Desktop:** autofill nativo via provider macOS em Rust, com IPC por socket Unix e UniFFI/NAPI; a extensão nativa fala com o Electron e daí com o renderer Angular/FIDO2 (`apps/desktop/desktop_native/autofill_provider/README.md:11-26`; tipos de pedido em `src/assertion.rs:14-44`).

### 1.7 Decisões notáveis (com citações)
1. **Migrar cripto para Rust/WASM, mantendo adaptadores deprecados.** «Do not import this package» em `libs/legacy-crypto/README.md:7-16`; `@measured(PERF_TRACK, "Legacy Crypto")` em `encrypt.service.implementation.ts:15-16`.
2. **Salt da mestra é o email normalizado**, não um salt aleatório por conta (`legacy-compat-key.service.ts:73-94`); no servidor, emails desconhecidos recebem KDF determinístico e salt email/null para impedir enumeração (`src/Identity/Controllers/AccountsController.cs:258-266`).
3. **Desativar descriptografia de AES-CBC sem MAC** (`encrypt.service.implementation.ts:52-64`).
4. **Snapshot completo em vez de delta** no sync (`default-sync.service.ts:416-424`) — simples e robusto, caro em escala.
5. **Notificações só com IDs** (`_ref/vaultwarden/src/api/notifications.rs:471-501`) — boa higiene para um servidor não-confiável.
6. **Encrypted memory store nativo no desktop** (`secure_memory/README.md:1-21`) — reconhece explicitamente o limite da memória gerida.

### 1.8 Lacunas face ao modelo de ameaças do ArcaMea
- **Chaves em memória gerida:** `MasterKey`/`UserKey` são `Uint8Array` em JS/WASM; não há `zeroize`/`mlock` generalizado. O ArcaMea assume host/SO hostis; aqui só o desktop nativo tem proteção parcial.
- **Dependência de JS e CSP permissiva:** o cliente exige `wasm-unsafe-eval` (`manifest.v3.json:104-107`); qualquer XSS no popup/webapp corre no mesmo processo que as chaves.
- **Verificador no servidor:** PBKDF2 com 1 iteração do masterKey sobre a palavra-passe (`legacy-compat-key.service.ts:136-144`) é material equivalente à senha, exposto a um servidor hostil — incompatível com OPAQUE.
- **Metadados em claro no servidor:** tipo, datas, organização/coleções, preferências de reprompt e eventos de auditoria (`src/Core/Vault/Entities/Cipher.cs:16-29`; `libs/common/src/dirt/event-logs/services/event-collection.service.ts:41-76` — eventos com `cipherId`, `organizationId`, data).
- **Sync com snapshot e clear/replace:** apaga estado local quando o servidor devolve uma resposta parcial; um servidor malicioso pode induzir perda ou omissão de itens. O ArcaMea quer validação/criptografia determinística de envelope.
- **Offline sem janela política explícita:** o cache local existe, mas não há política de expiração/decisão de offline como a pretendida no ArcaMea.
- **Telemetria:** não encontrei SDKs de analytics no recorte; por outro lado há métricas/avisos no servidor (`KeyManagementFailureTelemetry.cs:9-29`) e upload de eventos de auditoria organizacionais — aumento de superfície de correlação.

### 1.9 Ideias concretas para o ArcaMea
1. **Adotar a validação de KDF no pré-login** com mensagem explícita de downgrade (`kdf-config.ts:46-51`) — aplicável ao nosso handshake: mesmo com OPAQUE, parâmetros manipuláveis pelo servidor merecem um mínimo fixo no cliente.
2. **Adotar o modelo de chave de item e de anexo separada da VMK** (`cipher.ts:201-202`, `cipher.service.ts:1083-1090`), mas **tornando-a obrigatória** (RK por registo) e com AAD determinístico — o desenho do Bitwarden é opcional e herda itens antigos sem chave própria.
3. **Adotar o padrão de notificações só com ID/revisão** (`notifications.rs:471-501`) para o nosso canal push, evitando que o servidor intermedie plaintext ou envelopes completos.
4. **Rejeitar o fill por injeção de eventos sintéticos no DOM da página** (`insert-autofill-content.service.ts:202-238`): qualquer script da página lê o valor depois de escrito. Para o ArcaMea, preferir credential providers nativos e, na extensão, cópia controlada com consentimento explícito. O `event.isTrusted` (`content-message-handler.ts:100-107`) é útil mas insuficiente: protege o canal, não o destino.
5. **Rejeitar `wasm-unsafe-eval`** (`manifest.v3.json:104-107`) e a dependência de heap JS para segredos; a nossa core Rust deve manter `zeroize`/`mlock` também quando integrada numa extensão, ou não integrar.
6. **Adotar, com ajuste, o secure_memory do desktop** (`secure_memory/README.md:3-21`): keyctl/memfd_secret/DPAPI são bons backends para o nosso core Rust; mas o próprio aviso do README («não defende contra kernel/admin») tem de ser refletido no nosso modelo de ameaças, não tratado como garantia.

---

## 2. `_ref/bitwarden-server`

### 2.1 O que é, linguagem, licença
Backend oficial: C#/.NET 10 (`global.json`: `"version": "10.0.103"`), ASP.NET Core, SQL Server/T-SQL (`README.md:12-14`). Arquitetura de serviços separados — Admin, Api, Billing, Events, EventsProcessor, Identity, Notifications, Pam, SharedWeb, Sql, etc. (listagem de `src/`). Persistência com Dapper e Entity Framework (`src/Infrastructure.Dapper/`, `src/Infrastructure.EntityFramework/`). Licença AGPL-3.0 por omissão, com módulos comerciais sob Bitwarden License v1.0 restritos a `/bitwarden_license` (`LICENSE.txt:1-12`).

### 2.2 Superfícies e funcionalidades implementadas
`GET /sync` completo (`src/Api/Vault/Controllers/SyncController.cs:95-161`), CRUD de ciphers/folders/sends, IdentityServer para tokens e 2FA, endpoints de gestão de chaves e rotação (`src/Api/KeyManagement/Controllers/AccountsKeyManagementController.cs:95-160`), emergency access (`src/Api/Auth/Controllers/EmergencyAccessController.cs:45-215`), organizations/providers/policies, admin console, event logs, PAM/leasing de credenciais (`SyncController.cs:132-136`), notificações e self-hosting via Docker (`README.md:20-47`).

### 2.3 Segurança e gestão de chaves
O servidor **nunca recebe a mestra**, mas recebe e guarda: `MasterPassword` (verificador), `MasterPasswordHint`, `Key` (UserKey embrulhada), `PublicKey` em claro, `PrivateKey` cifrada com a UserKey, `SecurityStamp`, `ApiKey`, parâmetros KDF, `MasterPasswordSalt`, `UserKeyId` (`src/Core/Entities/User.cs:23-129`). O verificador é comparado com `CheckPasswordAsync` (`src/Core/Auth/UserFeatures/UserMasterPassword/SelfServicePasswordChangeCommand.cs:26`). O `prelogin` devolve os parâmetros KDF do utilizador ou um conjunto determinístico de «defaults falsos» indexado por HMAC do email para não revelar existência da conta (`src/Identity/Controllers/AccountsController.cs:37-48`, `:216-241`, `:258-266`; `PasswordPreloginResponseModel.cs:9-37`).

A rotação de conta é uma transação de reencriptação com validação no servidor: `rotate-user-account-keys` aceita `AccountKeys`, `EmergencyAccesses`, `OrganizationUsers`, `WebAuthnKeys`, `DeviceKeys`, `Ciphers`, `Folders`, `Sends`, `OldUserKeyId`, `NewUserKeyId` e exige que todos os conjuntos estejam presentes, senão lança `AccountKeyRotationException` (`AccountsKeyManagementController.cs:119-145`, `:289-313`; `src/Api/KeyManagement/Validators/EmergencyAccessRotationValidator.cs:23-51`). O comando grava tudo atomicamente e notifica logout das outras sessões (`RotateUserAccountKeysCommand.cs:93-125`).

Não há KDF nem AEAD de cofre no servidor: a cripto relevante no código é verificação de hash e HMACs de tokens (`src/Core/Auth/Identity/TokenProviders/AuthenticatorTokenProvider.cs:9-57`). O caráter «zero-knowledge» é, portanto, consequência do que **não** é enviado, não de uma prova formal. Não encontrei declaração formal de «zero knowledge» em `SECURITY.md` — esse ficheiro é apenas política de divulgação (`SECURITY.md:1-19`); a descrição operacional mais completa está no `THREAT_MODEL.md` do Vaultwarden (secção 3 abaixo).

### 2.4 Sync, conflitos, offline
`SyncController.Get()` faz uma leitura completa de folders, ciphers, sends, collections, policies, credenciais WebAuthn e chaves da conta para o principal autenticado, com filtros de compatibilidade de cliente e gating PAM (`SyncController.cs:95-161`, `:181-224`). `SyncResponseModel` constrói o envelope JSON e inclui `UserDecryption` com KDF, `masterKeyEncryptedUserKey`, salt, `containedKeyId` e opções PRF (`src/Api/Vault/Models/Response/SyncResponseModel.cs:54-105`). Não há token delta, cursor, log de operações nem deteção de conflito no servidor: cada escrita atualiza `RevisionDate` (`src/Core/Vault/Services/Implementations/CipherService.cs:139`, `:263`), e o cliente decide pelo revisionDate nas notificações. A revogação de sessão é feita por `SecurityStamp` — o cliente compara a stamp recebida no sync e faz logout se mudou (`libs/common/src/platform/sync/default-sync.service.ts:277-285`).

### 2.5 2FA e recuperação
Tipos suportados: Authenticator (TOTP), Email, Duo, YubiKey, U2F (obsoleto), Remember, OrganizationDuo, WebAuthn, RecoveryCode (`src/Core/Auth/Enums/TwoFactorProviderType.cs:3-15`). O validador TOTP usa `OtpNet.Totp` com janela de ±1 passo e uma cache distribuída de 2 minutos para impedir replay do mesmo código (`AuthenticatorTokenProvider.cs:15-28`, `:46-65`). WebAuthn e passkeys têm repositórios/comandos próprios (`src/Core/Auth/UserFeatures/WebAuthnLogin/`); Duo tem providers de token dedicados (`src/Core/Auth/Identity/TokenProviders/DuoUniversalTokenProvider.cs`).

```csharp
// Fonte: _ref/bitwarden-server/src/Core/Auth/Identity/TokenProviders/AuthenticatorTokenProvider.cs:46-65 — licença AGPL-3.0
public async Task<bool> ValidateAsync(string purpose, string token, UserManager<User> manager, User user)
{
    var cacheKey = string.Format(CacheKeyFormat, user.Id, token);
    if (await _distributedCache.GetAsync(cacheKey) != null) return false;
    var provider = user.GetTwoFactorProvider(TwoFactorProviderType.Authenticator);
    var otp = new Totp(Base32Encoding.ToBytes((string)provider.MetaData["Key"]));
    var valid = otp.VerifyTotp(token, out _, new VerificationWindow(1, 1));
    if (valid) await _distributedCache.SetAsync(cacheKey, [1], _distributedCacheEntryOptions);
    return valid;
}
```

Emergency access: a entidade guarda `KeyEncrypted` (chave do grantor cifrada para o grantee), `Type` (View/Takeover), `Status`, `WaitTimeDays` e datas (`src/Core/Auth/Entities/EmergencyAccess.cs:8-22`). O fluxo é invite → accept → confirm → initiate → approve/reject → takeover/view; o servidor aplica o estado e devolve os ciphers do grantor ao grantee (`src/Api/Auth/Controllers/EmergencyAccessController.cs:105-203`), mas a chave para os descriptar sai do envelope `KeyEncrypted` — o servidor não a tem em claro. O takeover define uma nova mestra no grantor (`EmergencyAccessService.cs:371-400`).

### 2.6 Integração browser/mobile/desktop
Não há código de cliente neste repositório; a integração é por API HTTP/JSON. O servidor adapta a resposta à versão do cliente (ex.: omite SSH keys para versões antigas) e ao tipo de dispositivo (`SyncController.cs:191-224`). Isto é acoplamento versionado entre servidor e clientes que o ArcaMea deve evitar com um esquema protobuf versionado e determinístico.

### 2.7 Decisões notáveis (com citações)
1. **Falso KDF determinístico por email** para evitar enumeração, com chave HMAC configurável (`AccountsController.cs:37-48`, `:258-266`).
2. **Rotação de conta como transação validada pelo servidor**, mas com reencriptação feita no cliente (`AccountsKeyManagementController.cs:119-145`, `:289-313`).
3. **PAM credential leasing:** ciphers em coleções com leasing são enviados de forma parcial; «Omitting it is the lesser harm — the item stays visible in the web vault» (`SyncController.cs:181-224`, `SyncResponseModel.cs:58-62`).
4. **Telemetria restrita a contadores de falha de gestão de chaves** (`src/Core/KeyManagement/Telemetry/KeyManagementFailureTelemetry.cs:9-29`).

### 2.8 Lacunas face ao modelo de ameaças do ArcaMea
- Verificador de senha no servidor (`src/Core/Entities/User.cs:29`; derivação em `legacy-compat-key.service.ts:136-144`) — um servidor hostil pode tentar adivinhação offline.
- Confia no cliente para reencriptação correta na rotação (`AccountsKeyManagementController.cs:119-145`, `:289-313`); um cliente comprometido pode enviar envelopes malformados — daí a ressalva de inconsistência no sync do cliente.
- Superfície enorme (Admin, Billing, SSO, SCIM, PAM, Events), incompatível com um core Rust único e auditável para 1–10 utilizadores.
- Respostas de sync dependentes da versão do cliente (`SyncController.cs:191-224`) criam comportamento não-determinístico; o ArcaMea deve fixar o formato.
- Arquitetura .NET/SQL Server exige muita infraestrutura para self-hosted; o ArcaMea quer um binário único.

### 2.9 Ideias concretas para o ArcaMea
1. **Adotar o princípio de «falso KDF determinístico»** no endpoint de descoberta de conta (`AccountsController.cs:258-266`) para neutralizar enumeração sem exigir OPAQUE nesse passo.
2. **Adotar a ideia de rotação atómica com validação de conjuntos** (`AccountsKeyManagementController.cs:119-145`, `:289-313`), mas com o servidor a verificar apenas provas de posse/estrutura; nunca confiar em dados reencriptados sem AAD determinístico.
3. **Rejeitar respostas de sync dependentes da versão do cliente** (`SyncController.cs:191-224`); usar protobuf determinístico com padding e negociação explícita no handshake.
4. **Rejeitar o modelo de verificador de senha** (`src/Core/Entities/User.cs:29`; `legacy-compat-key.service.ts:136-144`): OPAQUE evita que o servidor detenha qualquer derivado explorável offline.
5. **Adotar o princípio de notificações mínimas** (o servidor não envia conteúdo no push; ver `notifications.rs:471-501` no Vaultwarden) como requisito do nosso canal de sync.

---

## 3. `_ref/vaultwarden`

### 3.1 O que é, linguagem, licença
Servidor alternativo em Rust (edition 2024, rustc 1.98.1) que reimplementa a API dos clientes Bitwarden para auto-hospedagem, «perfect for self-hosted deployment where running the official resource-heavy service might not be ideal» (`README.md:1-3`, `Cargo.toml:1-20`). AGPL-3.0-only (`LICENSE.txt:1-6`, `Cargo.toml:4`). Backends SQLite/MySQL/PostgreSQL por features de compilação (`Cargo.toml:22-36`), Rocket como framework (`README.md:45`). Não é afiliado da Bitwarden e usa os clientes oficiais; os containers incluem um web vault da Bitwarden com patches próprios (`THREAT_MODEL.md:7`, `README.md:25-27`).

### 3.2 Superfícies e funcionalidades implementadas
Cofre pessoal, Sends, anexos, ícones, API key pessoal, organizações/coleções/grupos/papéis/policies/event logs, MFA (Authenticator, Email, WebAuthn, YubiKey, Duo), emergency access, painel de admin e web vault modificado (`README.md:29-45`). Implementa o mesmo envelope `/sync` e os mesmos endpoints de prelogin/2FA/rotação que o servidor oficial (`src/api/core/ciphers.rs:127-226`, `src/api/identity.rs:1189-1196`, `src/api/core/accounts.rs:1247`, `:2249-2273`).

### 3.3 Segurança, chaves e o que o servidor vê
O próprio `THREAT_MODEL.md` é a melhor fonte:

```md
// Fonte: _ref/vaultwarden/THREAT_MODEL.md:17-23 — licença AGPL-3.0
Clients encrypt vault contents end to end. The server stores and serves ciphertext it cannot decrypt,
and it never sees the master password. [...] The server can read everything that is not end-to-end
encrypted, such as user, group, device and organization names, email addresses, who owns what,
item types and timestamps, attachment sizes, password hints, the stored master password hash and KDF
settings, the TOTP and other 2FA secrets that protect login to the account, API keys, refresh tokens,
security stamps, the JWT signing key, and SMTP and push credentials. [...] Someone who controls the
server can also serve a modified web vault, so end-to-end encryption does not protect web vault users
from them.
```

É a declaração mais honesta de limites do «zero-knowledge» em todo o ecossistema e deve ser citada no nosso ADR. A matriz de atores define que o dono da máquina tem acesso ilimitado, que um membro confirmado pode guardar a OrgKey mesmo após revogação e que apenas o servidor separa coleções (`THREAT_MODEL.md:19-21`, `:29-45`). Fora de escopo: o servidor não descriptar/autenticar ciphertext e não equalizar tempos de login (`THREAT_MODEL.md:66-68`).

Cripto no servidor é apenas `ring`: PBKDF2-HMAC-SHA256 para verificação da hash mestra, HMAC-SHA1 legado para assinaturas, `SystemRandom` para tokens/IDs e comparação em tempo constante (`src/crypto.rs:9-24`, `:41-48`, `:112-115`). A hash mestra produzida pelo cliente é verificada diretamente contra `user.password_hash` e `user.salt`, onde o salt é o email normalizado (`src/db/models/user.rs:210-222`). Não há KDF Argon2 no servidor: os parâmetros apenas são propagados ao cliente (`src/api/core/ciphers.rs:182-197`).

CSPRNG: tokens de email usam `get_random_string_numeric`; API keys pessoais usam 30 caracteres alfanuméricos via `rand::rng()` (~178 bits, conforme comentário no código), IDs de anexo 80 bits e de Send 256 bits (`src/crypto.rs:56-107`).

### 3.4 Sync, conflitos, offline
`GET /sync` reconstrói o estado para o utilizador: ciphers visíveis, filtro de versão para SSH keys, collections, folders, sends, policies, domínios equivalentes e `userDecryption` com KDF/`masterKeyEncryptedUserKey`/salt/keyId/PRF/upgrade token (`src/api/core/ciphers.rs:127-226`). Tal como no servidor oficial, é um snapshot completo — não há delta nem resolução de conflitos no servidor; o cliente compara revisões e faz `clear()`+`replace()`. Um detalhe compatível com o nosso modelo: as notificações enviam só IDs/revisões (`src/api/notifications.rs:471-501`). O Vaultwarden declara explicitamente que tokens de curta duração podem sobreviver a mudanças de autorização até expirarem e que um membro revogado pode manter o que já sincronizou (`THREAT_MODEL.md:70-77`) — lacuna a não replicar.

### 3.5 2FA e recuperação
A verificação TOTP usa `totp_lite::totp_custom::<Sha1>(30, 6, secret, time)` com janela configurável e rejeita reutilização do último passo (`src/api/core/two_factor/authenticator.rs:106-170`). Novos segredos Authenticator são 20 bytes Base32 e o código de recuperação é outro segredo de 20 bytes Base32 (`authenticator.rs:21-40`, `src/api/core/two_factor/mod.rs:117-123`). O estado do 2FA é transportado em JWT curto (5 min) com `nbf/exp/iss/sub` e claims por tipo (`src/auth/two_factor.rs:12-28`, `:112-120`). YubiKey depende do serviço Yubico remoto via `yubico_ng` (`src/api/core/two_factor/yubikey.rs:1-7`, `:31-55`); Duo tem implementações OIDC e legada (`src/api/core/two_factor/duo.rs`, `duo_oidc.rs`). Emergency access segue o contrato do servidor oficial, com `KeyEncrypted` no registo e bloqueio de takeover para contas com Key Connector (`src/api/core/accounts.rs:546-560`, `src/Core/Auth/UserFeatures/EmergencyAccess/EmergencyAccessService.cs:351-371`).

### 3.6 Integração browser/mobile/desktop
Não implementa clientes: usa os da Bitwarden (`THREAT_MODEL.md:7`) e fornece um web vault patched. Exige HTTPS/secure context por causa da Web Crypto API e recomenda reverse proxy (`README.md:33-45`). O modelo de ameaças assume explicitamente proxy TLS à frente e `DOMAIN` definido (`THREAT_MODEL.md:11-13`), e exclui bugs dos clientes e do web vault embutido do seu escopo (`THREAT_MODEL.md:64-65`). Para o ArcaMea, isto é um aviso: um servidor que serve o código do cliente é ponto de exfiltração mesmo com E2EE.

### 3.7 Decisões notáveis (com citações)
1. **Modelo de ameaças explícito, com matriz de atores e severidades** — raro e altamente adotável (`THREAT_MODEL.md:29-45`, `:96-149`).
2. **Rate limit de prelogin por IP** e KDF determinístico para emails desconhecidos (`src/api/core/accounts.rs:2249-2259`; `THREAT_MODEL.md:67`).
3. **Fail-closed no 2FA:** ao remover um método, limpa «remembered device» e reaplica a política (`src/api/core/two_factor/mod.rs:125-134`).
4. **Configurações que reduzem proteção são documentadas como escolha do operador** (`THREAT_MODEL.md:51`) — postura honesta, mas mostra como variáveis de ambiente podem degradar a segurança.

### 3.8 Lacunas face ao modelo de ameaças do ArcaMea
- Partilha da OrgKey entre todos os membros confirmados, sem rotação na saída (`THREAT_MODEL.md:19`, `:77`) — incompatível com RK por registo e revogação imediata do ArcaMea.
- Web vault servido pelo próprio servidor (`THREAT_MODEL.md:23`) — o nosso modelo de servidor não-confiável exige cliente nativo assinado, sem WebView.
- Verificador de senha no servidor e segredos TOTP/API em claro no servidor (`THREAT_MODEL.md:21`, `src/db/models/user.rs:210-215`).
- Rate limits em memória por processo/IP e tokens que sobrevivem a revogações (`THREAT_MODEL.md:70-79`).
- Admin panel com `ADMIN_TOKEN` sem limite depois de autenticado (`THREAT_MODEL.md:43-44`).

### 3.9 Ideias concretas para o ArcaMea
1. **Adotar o formato de documento de modelo de ameaças** (atores × alcance × proibições, fora de escopo, severidade calibrada para E2EE) como modelo para o nosso ADR de segurança (`THREAT_MODEL.md:29-45`, `:57-100`). É o artefacto mais transferível deste ecossistema.
2. **Adotar o fail-closed do 2FA** (`two_factor/mod.rs:125-134`): ao remover um fator, invalidar imediatamente dispositivos lembrados e sessões levantadas com esse fator.
3. **Adotar a validação de janela TOTP com anti-replay persistido** (`authenticator.rs:106-170`) — o nosso provedor TOTP/HOTP deve guardar o último passo usado, não só aceitar ±1 janela.
4. **Rejeitar a partilha de uma chave de cofre por grupo/coleção** (`THREAT_MODEL.md:19`, `:77`): com 1–10 utilizadores, RK por registo e distribuição por empacotamento de chaves é viável e elimina o problema de membro revogado com a chave antiga.
5. **Rejeitar a dependência de web vault servido pelo servidor** (`THREAT_MODEL.md:23`): reforça a decisão de clientes nativos Kotlin/Swift/Linux e extensão Firefox, sem WebView/Capacitor.

---

## 4. `_ref/bitwarden-mobile`

### 4.1 O que é, linguagem, licença
Repositório da app móvel Bitwarden em C#/.NET MAUI (`README.md:5-13`), com SDK .NET fixado em `8.0.402` (`global.json:1-5`). **Atenção ao escopo:** o `README.md:7-8` diz explicitamente «Looking for the new native apps? Head on over to bitwarden/android and bitwarden/ios» — este clone é a implementação legada, não as atuais apps Kotlin/Swift. Licença GPL-3.0 integral no ficheiro `LICENSE.txt:1-6`; `SECURITY.md:1-8` define a política de reporte.

### 4.2 Superfícies e funcionalidades implementadas
- **Android:** `AutofillService` registado com `BIND_AUTOFILL_SERVICE` para o Autofill Framework (`src/App/Platforms/Android/Autofill/AutofillService.cs:19-23`) e `CredentialProviderService` para o CredentialManager do Android (`CredentialProviderService.cs:16-25`); o código distingue suporte a partir de API 26 e 34 (`src/App/Platforms/Android/Services/AutofillHandler.cs:40-93`). O provider de credenciais implementa criação/leitura de passkeys, mas o ramo de palavras-passes está explicitamente por implementar (`CredentialProviderService.cs:93-105`).
- **iOS:** uma `ASCredentialProviderViewController` trata identidades de palavra-passe e pedidos de passkey (`src/iOS.Autofill/CredentialProviderViewController.cs:29`, `:80-113`), com geração/asserção FIDO2 ligada ao motor comum (`CredentialProviderViewController.Passkeys.cs:193-231`).
- Cofre, Sends, política de propriedade pessoal (`personal ownership`), sync, relógio (`src/Core/Services/SyncService.cs:118`) e ecrã de 2FA (`src/Core/Pages/Accounts/TwoFactorPageViewModel.cs:89-102`).

### 4.3 Segurança e gestão de chaves
- `MasterKey` e `UserKey` vivem em `VolatileData` na memória do processo (`src/Core/Services/StateService.cs:315-327`); não há `zeroize`/`mlock` nesta app.
- O `MasterKeyEncryptedUserKey` (UserKey embrulhada) é gravado no armazenamento normal (`StateService.cs:347-356`). Já a UserKey para desbloqueio biométrico/auto-unlock e a device key usam `useSecureStorage: true` (`StateService.cs:241-251`, `:359-369`, `:511-527`), encaminhado por `StorageMediatorService.cs:36-60`.
- O secure storage usa `AndroidKeyStore` com blob cifrado em `Preferences` e KeyChain com `SecAccessible.AfterFirstUnlock` no iOS (`src/Core/Services/LegacySecureStorage/LegacySecureStorage.cs:15-19`, `:27-58`).
- O cache local é LiteDB com JSON por chave (`src/Core/Services/LiteDbStorageService.cs:20-33`, `:62-83`); ciphers, folders, collections, sends, definições e histórico ficam nesse JSON (`src/App/Services/MobileStorageService.cs:15-25`) — os campos sensíveis são `EncString`, mas os metadados são legíveis em claro.
- **Enrollment de dispositivo confiável:** gera-se uma device key de 512 bits e um par RSA-2048; a UserKey é cifrada com a chave pública do dispositivo, a pública com a UserKey e a privada com a device key; o servidor recebe os três envelopes (`src/Core/Services/DeviceTrustCryptoService.cs:18`, `:49-77`, `:79-84`). O caminho inverso descripta a privada com a device key e depois a UserKey com RSA (`DeviceTrustCryptoService.cs:114-132`).
- **Biometria:** no Android uma chave AES no `AndroidKeyStore` é usada como teste de integridade — `KeyPermanentlyInvalidatedException`/`UnrecoverableKeyException` limpam o estado (`src/App/Platforms/Android/Services/BiometricService.cs:15-30`, `:43-83`); no iOS compara-se `LAContext.EvaluatedPolicyDomainState` com o valor guardado (`src/iOS.Core/Services/BiometricService.cs:16-59`); a biometria apenas autoriza a leitura de uma UserKey guardada (`src/Core/Services/BaseBiometricService.cs:17-40`).

```csharp
// Fonte: _ref/bitwarden-mobile/src/App/Platforms/Android/Autofill/AutofillService.cs:32-43 — licença GPL-3.0
public async override void OnFillRequest(FillRequest request, CancellationSignal cancellationSignal,
    FillCallback callback)
{
    try
    {
        var structure = request.FillContexts?.LastOrDefault()?.Structure;
        if (structure == null)
        {
            return;
        }
        var parser = new Parser(structure, ApplicationContext);
        parser.Parse();
```

```csharp
// Fonte: _ref/bitwarden-mobile/src/Core/Services/DeviceTrustCryptoService.cs:57-75 — licença GPL-3.0
// Generate deviceKey
var deviceKey = await MakeDeviceKeyAsync();
// Generate asymmetric RSA key pair: devicePrivateKey, devicePublicKey
var (devicePublicKey, devicePrivateKey) = await _cryptoFunctionService.RsaGenerateKeyPairAsync(2048);
// Send encrypted keys to server
var deviceIdentifier = await _appIdService.GetAppIdAsync();
var deviceRequest = new TrustedDeviceKeysRequest
{
    EncryptedUserKey = (await _cryptoService.RsaEncryptAsync(userKey.Key, devicePublicKey)).EncryptedString,
    EncryptedPublicKey = (await _cryptoService.EncryptAsync(devicePublicKey, userKey)).EncryptedString,
    EncryptedPrivateKey = (await _cryptoService.EncryptAsync(devicePrivateKey, deviceKey)).EncryptedString,
};
var deviceResponse = await _apiService.UpdateTrustedDeviceKeysAsync(deviceIdentifier, deviceRequest);
await SetDeviceKeyAsync(deviceKey);
```

### 4.4 Sync, conflitos e offline
O sync descarrega a resposta completa e aplica profile → folders → collections → ciphers → settings → policies → sends (`src/Core/Services/SyncService.cs:109-118`); `SyncCiphersAsync` substitui o dicionário local (`SyncService.cs:443-447`). Notificações comparam `RevisionDate` local com a recebida (`SyncService.cs:135-151`). Offline existe através do cache LiteDB; tal como no cliente web, não há fila de escrita com resolução de conflitos campo-a-campo.

### 4.5 2FA e recuperação
O enum mobile cobre Authenticator, Email, Duo, YubiKey, U2F, Remember, OrganizationDuo e Fido2WebAuthn, mas **não** inclui `RecoveryCode` (`src/Core/Enums/TwoFactorProviderType.cs:3-13`). A página escolhe o provedor e trata Duo/YubiKey/TOTP/FIDO2 (`TwoFactorPageViewModel.cs:89-102`, `:194-211`). O Duo é feito num WebView apontando para `duo-connector.html` do web vault (`TwoFactorPageViewModel.cs:202-211`) — incompatível com a nossa recusa de WebView. Não encontrei neste clone um fluxo de emergency access próprio; ele é implementado no SDK/servidor (secção 5 e secção 2).

### 4.6 Integração com browser/mobile/desktop
A integração é toda nativa: Android Autofill Framework e CredentialManager (`AutofillService.cs:19-23`, `CredentialProviderService.cs:16-25`), iOS Credential Provider Extension (`CredentialProviderViewController.cs:29`) e sincronização com o watch (`SyncService.cs:118`). Não há código de browser/desktop neste repositório.

### 4.7 Decisões notáveis (com citações)
1. **Dois provedores Android distintos**, um para preenchimento de campos e outro para passkeys (`AutofillService.cs:19-23`; `CredentialProviderService.cs:16-25`).
2. **Enrollment de dispositivo com chave simétrica local + RSA** para desbloqueio sem palavra-passe (`DeviceTrustCryptoService.cs:49-84`).
3. **Verificação de integridade biométrica** por chave invalidada no Android e por `EvaluatedPolicyDomainState` no iOS (`Android/Services/BiometricService.cs:43-83`; `iOS.Core/Services/BiometricService.cs:32-59`).
4. **Separação intencional entre armazenamento comum e seguro** (`MobileStorageService.cs:15-25`; `StorageMediatorService.cs:36-60`).

### 4.8 Lacunas face ao modelo de ameaças do ArcaMea
- `MasterKey`/`UserKey` em heap C# gerida, sem apagamento garantido (`StateService.cs:315-327`).
- Biometria é um *gate* sobre uma chave guardada, não uma KDF ligada ao hardware; um dump do secure storage após desbloqueio expõe a UserKey (`StateService.cs:241-251`; `BaseBiometricService.cs:17-40`).
- Duo via WebView (`TwoFactorPageViewModel.cs:202-211`) — canal com scripts de terceiros dentro do cliente.
- `SecAccessible.AfterFirstUnlock` (`LegacySecureStorage.cs:18`) permite acesso à chave após o primeiro desbloqueio do dispositivo; politicamente fraco face ao nosso modelo hostil.
- LiteDB guarda metadados estruturados em JSON (`LiteDbStorageService.cs:20-33`); não há aqui o envelope determinístico com padding do ArcaMea.
- Device key partilhada com o servidor sob forma de envelope (`DeviceTrustCryptoService.cs:65-72`); um servidor hostil recebe material de enrollment cuja segurança depende da chave local.

### 4.9 Ideias concretas para o ArcaMea
1. **Adotar o modelo de enrollment de dispositivo** com chave gerada no cliente, RSA a embrulhar a UserKey e chave privada guardada localmente (`DeviceTrustCryptoService.cs:49-84`), mas substituindo RSA por encapsulamento HPKE/X25519 e mantendo a device key num enclave/TPM.
2. **Adotar a verificação de integridade biométrica** (`Android/Services/BiometricService.cs:43-83`, `iOS.Core/Services/BiometricService.cs:32-59`): invalidar a chave cacheada quando o conjunto biométrico muda. É uma boa defesa para o nosso cliente nativo.
3. **Rejeitar WebView para 2FA** (`TwoFactorPageViewModel.cs:202-211`): Duo deve ser integrado por deep link/WebAuthn nativo, não por página remota.
4. **Rejeitar memória gerida para chaves** (`StateService.cs:315-327`): o Kotlin/Swift do ArcaMea deve chamar o core Rust com `zeroize`/`mlock`, tal como já previsto.

---

## 5. `_ref/bitwarden-sdk-internal`

### 5.1 O que é, linguagem, licença
Workspace Cargo Rust, toolchain `1.99.0` (`rust-toolchain.toml:1-4`), que centraliza a lógica cripto e de gestão de chaves dos clientes. O aviso do `README.md:6-12` é explícito: o SDK de password manager «is not intended for public use», a interface é instável e muda sem aviso. Crates notáveis: `bitwarden-core`, `bitwarden-crypto`, `bitwarden-crypto-primitives`, `bitwarden-crypto-cipher-suite`, `bitwarden-crypto-sync-handler`, `bitwarden-wasm-internal`, `bitwarden-uniffi`, `bitwarden-auth`, `bitwarden-generators`, `bitwarden-shared-unlock` (`README.md:14-26`). Licença **dual**: GPL-3.0 **ou** Bitwarden SDK License v2.0 à escolha, com `bitwarden_license/` exclusivamente sob a segunda (`LICENSE:1-8`; texto da licença proprietária em `LICENSE_SDK.txt:1-2`).

### 5.2 Superfícies e funcionalidades implementadas
- `bitwarden-crypto`: `EncString`, chaves, envelopes «safe», COSE, assinaturas, `KeyStore`, `CipherSuite` (`crates/bitwarden-crypto/src/lib.rs:15-50`).
- `bitwarden-auth`: prelogin/password login, keys de dispositivo, opções de descriptografia (TDE, KeyConnector, WebAuthn PRF) (`crates/bitwarden-auth/src/login/...`).
- `bitwarden-generators`, `bitwarden-emergency-access`, `bitwarden-shared-unlock`, `bitwarden-crypto-sync-handler` e `bitwarden-wasm-internal/src/pure_crypto.rs` — este último é um «stopgap» para os clientes JS (`pure_crypto.rs:15-20`).
- Bindings WASM para web (`README.md:117`) e UniFFI para Kotlin/Swift (`README.md:155-175`).

### 5.3 Arquitetura cripto, KDF e derivação de chaves
- **`EncString` em Rust.** Tipos 0 (`AES256_CBC`), 2 (`AES256_CBC_HMAC_SHA256`), 7 (`COSE_Encrypt0`) e `Unparseable`; o tipo 7 é o preferido para encriptar (`crates/bitwarden-crypto/src/enc_string/symmetric.rs:25-59`, `:68-92`). O enum deriva `ZeroizeOnDrop` (`:68`). Há parse permissivo (`FromStr` → `Unparseable`) e `parse_strict` para rejeitar valores inválidos (`:109-119`, `:139-161`).

```rust
// Fonte: _ref/bitwarden-sdk-internal/crates/bitwarden-crypto/src/enc_string/symmetric.rs:139-161 — licença GPL-3.0 OU Bitwarden SDK License v2.0
fn parse_known_format(s: &str) -> Option<Self> {
    let (enc_type, parts) = split_enc_string(s);
    match (enc_type, parts.len()) {
        ("0", 2) => Some(EncString::Aes256Cbc_B64 {
            iv: from_b64(parts[0]).ok()?, data: from_b64_vec(parts[1]).ok()?,
        }),
        ("2", 3) => Some(EncString::Aes256Cbc_HmacSha256_B64 {
            iv: from_b64(parts[0]).ok()?, data: from_b64_vec(parts[1]).ok()?,
            mac: from_b64(parts[2]).ok()?,
        }),
        ("7", 1) => Some(EncString::Cose_Encrypt0_B64 {
            data: from_b64_vec(parts[0]).ok()?,
        }),
        _ => None,
    }
}
/// Parses an [EncString], rejecting invalid values
pub fn parse_strict(s: &str) -> Result<Self, CryptoError> {
```

- **COSE e padding.** O cabeçalho protegido declara o algoritmo (A256GCM, XAES-256-GCM, XChaCha20-Poly1305, AES-256-CBC-HMAC-SHA256-AEAD) e é autenticado (`crates/bitwarden-crypto/src/cose/symmetric.rs:34-49`, `:85-107`). Quando o `ContentFormat` é UTF-8, o plaintext é preenchido até múltiplo de 32 bytes para esconder o tamanho (`cose/symmetric.rs:28-32`, `:125-145`); o esquema é PKCS7-like e o último byte vale o tamanho do preenchimento (`crates/bitwarden-crypto/src/keys/utils.rs:25-48`).
- **AEAD e ressalva.** XChaCha20-Poly1305 autentica ciphertext e AAD, tem nonce de 192 bits, mas **não é key-committing** — o próprio código recomenda um cipher key-committing se existirem várias chaves possíveis, por causa de ataques «invisible salamander» (`crates/bitwarden-crypto/src/hazmat/symmetric_encryption/xchacha20.rs:8-18`, `:65-77`). A primitiva subjacente é `chacha20poly1305::XChaCha20Poly1305` com `encrypt_in_place`/`decrypt_in_place` (`crates/bitwarden-crypto-primitives/src/rustcrypto/xchacha20_poly1305.rs:8-31`).
- **KDF.** Mínimos embutidos no Rust: PBKDF2 5000 iterações, Argon2id 16 MiB/2 iterações/1 lane (`crates/bitwarden-crypto/src/keys/kdf.rs:15-19`). Argon2id usa SHA-256 do salt, `argon2id_v13` (RFC 9106) e uma limpeza explícita da stack (`kdf.rs:54-89`; primitiva em `crates/bitwarden-crypto-primitives/src/argon2.rs:1-24`). A derivação da mestra usa email normalizado (`trim().toLowerCase()`) como salt (`kdf.rs:94-103`), e o hash de autorização é PBKDF2 com 1 iteração para o servidor e 2 para uso local (`crates/bitwarden-crypto/src/keys/master_key.rs:83-99`). O embrulho legado da UserKey ainda é AES-CBC-HMAC com master key «esticada» por HKDF `enc`/`mac` (`master_key.rs:171-188`).

```rust
// Fonte: _ref/bitwarden-sdk-internal/crates/bitwarden-crypto/src/keys/kdf.rs:70-89 — licença GPL-3.0 OU Bitwarden SDK License v2.0
let salt_sha = sha256::digest(salt);
let mut hash = Box::pin(Array::<u8, U32>::default());
let params = argon2::Params {
    memory_kib: memory,
    iterations,
    parallelism,
};
measure(SlowCryptoOp::Argon2id, || {
    argon2::argon2id_v13(secret, &salt_sha, &params, hash.as_mut_slice())
})
.map_err(CryptoError::Argon)?;
// Argon2 is using some stack memory that is not zeroed. Eventually some function
// will overwrite the stack, but we use this trick to force the used stack to be zeroed.
crate::util::clear_stack();
Ok(KdfDerivedKeyMaterial(hash))
```

- **Hierarquia V2 (o que mais interessa ao ArcaMea).** O documento `safe/key_hierarchy/README.md` define que **só segredos** (palavra-passe/PIN, PRF, key-connector, biometria) atravessam a fronteira do SDK, nunca chaves; KEKs são reutilizadas para embrulhar outras chaves, CEKs são frescas por dado e nunca reutilizadas (`README.md:3-8`, `:41-63`). Num cofre, a UserKey é KEK, cada `Cipher.Key` é também KEK e embrulha a CEK do item e as CEKs dos anexos (`README.md:65-93`). O `DataEnvelope` gera a CEK internamente, usa namespaces no AAD autenticado e impede reutilização (`crates/bitwarden-crypto/src/safe/data_envelope.rs:52-60`, `:75-90`, `:138-160`, `:228-241`); os namespaces são escritos/validados pelo par indissociável `set_safe_namespaces`/`validate_safe_namespaces` (`crates/bitwarden-crypto/src/safe/helpers.rs:77-100`) e o `safe/README.md:78-92` explica que isso impede confusão de tipos de objeto e de contexto.

```md
// Fonte: _ref/bitwarden-sdk-internal/crates/bitwarden-crypto/src/safe/key_hierarchy/README.md:41-57 — licença GPL-3.0 OU Bitwarden SDK License v2.0
**Key encryption keys (KEKs).** A KEK is protected by a
[password-protected key envelope](../README.md#password-protected-key-envelope) or a
[secret-protected key envelope](../README.md#secret-protected-key-envelope). A KEK **only ever
encrypts other keys** — never content directly — via a
[symmetric key envelope](../README.md#symmetric-key-envelope), a private key envelope (not yet
implemented), or a signature key envelope (not yet implemented). One of the keys a KEK wraps (via
a symmetric key envelope) may itself be another KEK, allowing chained key hierarchies. A KEK is
**reused**: the same KEK wraps many keys over its lifetime, and rotating it means re-wrapping only
the keys it protects, not re-encrypting content. New KEKs are XAES-256-GCM keys. Existing
AES-256-CBC-HMAC keys that act as KEKs, such as V1 user keys and cipher keys, are also accepted so
that they can adopt safe objects before they are rotated.

**Content encryption keys (CEKs).** A symmetric key envelope may hold a CEK. A CEK encrypts content
— via a [data envelope](../README.md#data-envelope) or an attachment stream (not yet implemented).
Unlike a KEK, a CEK is **freshly generated together with the data it protects and is _never_
reused**. This makes key rotation cheap: to rotate the wrapping key, only the (small) wrapped CEKs
need re-uploading rather than all content.
```

- **Memória e RNG.** O crate usa `Pin<Box<...>>` para evitar cópias de stack de material de chave e instala um `ZeroizingAllocator` global salvo a feature `no-memory-hardening` (`crates/bitwarden-crypto/src/lib.rs:3-13`). `Sensitive<T>` reda `Debug`/`Display` e exige `expose()` com justificação (`crates/bitwarden-sensitive-value/src/sensitive.rs:1-25`). O RNG padrão é `SystemRng` do backend cripto (`crates/bitwarden-random/src/lib.rs:24-31`, `:33-50`, `:60-67`).
- **`KeyStore`.** API por identificadores de chave sem material (`KeySlotId`), com contexto local por item que é limpo ao drop (`crates/bitwarden-crypto/src/store/mod.rs:8-23`, `:41-47`). `CipherSuite::Standard` escolhe Argon2id para contas novas; `Fips` restringe a PBKDF2 (`crates/bitwarden-crypto/src/store/cipher_suite.rs:10-17`, `:30-39`).

### 5.4 Sincronização, conflitos e offline
O `CryptoSyncHandler` recebe apenas a parte cripto do sync (`userDecryption`, `accountCryptographicState`), com `deny_unknown_fields`, e a conversão falha antes de qualquer escrita em estado, deixando-o intacto (`crates/bitwarden-crypto-sync-handler/src/crypto_sync_handler.rs:25-39`, `:65-69`, `:89-110`). Não há merge de cofre no SDK; o estado é gerido pelos clientes. Para **estado de lock** local há o `SharedUnlock`: hierarquia de peers (web → extensão → desktop), reconciliação por timestamp, empate desempatado para `Locked` (fail-closed) e escopo por origem web (`crates/bitwarden-shared-unlock/src/lib.rs:1-23`, `:49-79`).

### 5.5 2FA e recuperação
O SDK expõe o enum de provedores na camada de API (`Authenticator`, `Email`, `Duo`, `Yubikey`, `U2f`, `Remember`, `OrganizationDuo`, `WebAuthn`) com TODO explícito «when implementing 2FA support» (`crates/bitwarden-auth/src/api/enums/two_factor_provider.rs:3-18`) — ou seja, a verificação 2FA em si continua nos clientes/servidor. Emergency access, por outro lado, é implementado no SDK: `confirm()` recebe a chave pública do grantee **verificada pelo fingerprint**, encapsula a UserKey **dentro do keystore** e envia o envelope ao servidor (`crates/bitwarden-emergency-access/src/confirm.rs:24-44`); o fluxo completo tem `invite/accept/confirm/initiate/approve/takeover/view` (`crates/bitwarden-emergency-access/src/`).

### 5.6 Integração com browser/mobile/desktop
O mesmo workspace compila para WASM (`bitwarden-wasm-internal`, consumido pelo browser/web/desktop via clients) e para Kotlin/Swift via UniFFI (`README.md:117`, `:155-175`). A camada temporária `PureCrypto` aceita `Vec<u8>` de chaves vindas do JS (`pure_crypto.rs:31-38`, `:67-72`) e rederiva a MasterKey a partir de palavra-passe/email para embrulhar a UserKey (`:95-133`) — é exatamente a exceção que a doutrina «keys never leave the SDK» procura eliminar.

### 5.7 Decisões notáveis (com citações)
1. **Fronteira rígida do SDK:** só segredos entram; chaves ficam dentro (`safe/key_hierarchy/README.md:3-8`).
2. **KEK/CEK com reutilização proibida para CEK** (`safe/key_hierarchy/README.md:41-63`) — é o desenho mais próximo da nossa VMK/RK, mas com uma camada extra.
3. **AAD com namespace duplo (objeto + conteúdo)** (`safe/README.md:78-92`; `safe/helpers.rs:77-100`) — impede troca de envelopes entre contextos.
4. **Padding de 32 bytes para conteúdo UTF-8** (`cose/symmetric.rs:28-32`, `:125-145`) — relevante para o nosso protobuf determinístico com padding.
5. **Cipher suite por ambiente** (`store/cipher_suite.rs:10-17`, `:30-39`) — útil se o ArcaMea precisar de modo FIPS.
6. **Falha fechada no unlock partilhado** (`shared-unlock/src/lib.rs:58-66`).

### 5.8 Lacunas face ao modelo de ameaças do ArcaMea
- **Licença:** a opção SDK License v2.0 proíbe expressamente usar o SDK com implementações não-compatíveis de Bitwarden ou para criar outro SDK (`LICENSE_SDK.txt:47-55`, `:64-66`). O ArcaMea não pode contar com essa via; a via GPL-3.0 existe (`LICENSE:1-8`) mas traz copyleft.
- **Fronteira WASM:** `PureCrypto` recebe `Vec<u8>` e devolve strings/bytes ao JS (`pure_crypto.rs:15-20`, `:31-38`); a exigência de `wasm-unsafe-eval` na extensão permanece (secção 1).
- **Sem key commitment** no XChaCha20-Poly1305 (`hazmat/.../xchacha20.rs:8-18`) — se o ArcaMea usar várias chaves por registo, precisa de AAD que vincule identificadores de chave/versão.
- **Padding condicionado** a `ContentFormat::Utf8` (`cose/symmetric.rs:30-32`); bytes e estruturas CBOR podem não ter o mesmo tratamento.
- **Legado ainda descriptável** (`EncString::Aes256Cbc_B64`, `master_key.rs:181-205`) e `dangerous-crypto-debug` pode instrumentar material de chave (`master_key.rs:64-83`) — uma feature a proibir em builds do ArcaMea.
- **`ZeroizingAllocator` ≠ `mlock`**: protege contra cópias e liberta memória a zero, mas não impede swap/dump de kernel (`lib.rs:11-13`). O ArcaMea mantém `mlock`.
- **API instável/não pública** (`README.md:6-12`): não é uma dependência prudente para um sistema com 10–20 anos de vida.

### 5.9 Ideias concretas para o ArcaMea
1. **Adotar o desenho KEK→CEK com namespaces no AAD** (`safe/key_hierarchy/README.md:41-63`, `safe/helpers.rs:77-100`): mapeia diretamente para VMK (KEK) e RK (CEK por registo), com rotação barata e proteção contra troca de envelopes entre cofres/registos.
2. **Adotar `parse_strict` e o tipo `Unparseable` explícito** (`enc_string/symmetric.rs:109-161`): o nosso parser protobuf deve distinguir «desconhecido» de «corrompido», nunca aceitar silenciosamente.
3. **Adotar os mínimos KDF no próprio Rust** (`keys/kdf.rs:15-19`, `:63-89`) e a verificação de KDF antes de qualquer escrita de estado (`crypto_sync_handler.rs:65-69`) — defesa em profundidade mesmo com OPAQUE.
4. **Adotar o padrão de limpeza de stack após Argon2** (`kdf.rs:84-88`) e o `Sensitive<T>` com `expose()` justificado (`sensitive.rs:1-25`) como convenções do nosso core.
5. **Rejeitar a dependência direta do SDK** (licença restritiva + API instável: `LICENSE_SDK.txt:64-66`, `README.md:6-12`). Reutilizar as *ideias*, não o crate; se algum código for inspirado, fazê-lo sob a opção GPL-3.0 com revisão legal.
6. **Rejeitar XChaCha20-Poly1305 sem vinculação de chave** se houver múltiplas RKs por cofre (`hazmat/.../xchacha20.rs:8-18`): incluir `key_id` e `record_id` no AAD ou escolher uma construção key-committing.
## Tabela comparativa
Nota de cobertura final: a tabela resume os cinco clones lidos. Não há afirmações sobre `bitwarden/android`, `bitwarden/ios` ou `sdk-sm` (fora do escopo) e a app em `_ref/bitwarden-mobile` é a versão legada .NET MAUI.

| Dimensão | `bitwarden-clients` | `bitwarden-server` | `vaultwarden` | `bitwarden-mobile` (legado) | `bitwarden-sdk-internal` | Implicação para o ArcaMea |
|---|---|---|---|---|---|---|
| Linguagem / licença | TS/Angular + Rust nativo; GPL-3.0 (+ módulos Bitwarden License) | C#/.NET 10 + SQL Server; AGPL-3.0 (+ comerciais) | Rust + Rocket; AGPL-3.0-only | C#/.NET MAUI; GPL-3.0 | Rust workspace; GPL-3.0 **ou** Bitwarden SDK License v2.0 | Core Rust único; não depender do SDK (licença restritiva/API instável) |
| Formato cripto | `EncString` `tipo.dados\|iv\|mac`; legado AES-CBC-HMAC; COSE no SDK | Não interpreta ciphertext | Não interpreta ciphertext | Consome `EncString`; cache LiteDB | `EncString` 0/2/7, COSE com 4 AEADs, `parse_strict` | Protobuf determinístico com padding e AAD; rejeitar formatos ambíguos |
| KDF | PBKDF2 600k omissão; Argon2id 6/32MiB/4 | Distribui/verifica; falsos defaults | Propaga parâmetros; `ring::pbkdf2` | Parâmetros via API/SDK | Mínimos no Rust: PBKDF2 5k, Argon2id 16MiB/2/1; `clear_stack` | Argon2id fixo com mínimos validados antes de qualquer escrita |
| Hierarquia | MasterKey(email) → UserKey → OrgKey/chave de item | Guarda UserKey embrulhada + verificador | Guarda `akey`, chaves, hash, KDF | UserKey em `VolatileData`; device key 512 bits | KEK/CEK; UserKey é KEK; CEK fresca por dado; `KeyStore` por IDs | OPAQUE(no verificador); VMK/RK mapeadas para KEK/CEK com `key_id` no AAD |
| Sync/conflitos | Snapshot, `clear()`+`replace()`, notificações só IDs | Snapshot, `RevisionDate` | Snapshot idêntico | Snapshot, `ReplaceAsync`, revisões | Sync handler cripto falha antes de escrita; shared-unlock fail-closed | Notificações mínimas; validação antes de aplicar estado |
| Offline / storage | Cache cifrado; `clearOn: logout` | `SecurityStamp` revoga | Tokens podem sobreviver | LiteDB JSON + secure storage | Contextos de chave por item, limpos no drop | Política explícita de offline; segredos fora de DB legível |
| 2FA/recuperação | TOTP, Duo, WebAuthn, YubiKey, RecoveryCode, PRF | TOTP anti-replay; `KeyEncrypted` | Anti-replay persistido | Sem RecoveryCode; Duo via WebView | Enum 2FA só na API; emergency `confirm()` encapsula no keystore | Anti-replay + fail-closed; recuperação por chave, sem WebView |
| Autofill/integração | MV3, `wasm-unsafe-eval`, fill por opid; provider macOS Rust | API JSON versionada | Web vault patched | Autofill Framework + CredentialManager; iOS Credential Provider | WASM/UniFFI; `PureCrypto` com `Vec<u8>` | Providers nativos; sem injeção no DOM; sem `unsafe-eval` |
| Memória de segredos | JS/WASM gerida; secure_memory só no desktop | N/A | N/A | Heap C# gerida | `Pin<Box<>>`, `ZeroizingAllocator`, `Sensitive<T>` | `zeroize`/`mlock` no core, nunca heap gerida |
| Maior risco | XSS + heap + verificador | Verificador + muitos serviços | OrgKey partilhada + web vault | Biometria como gate sobre chave guardada; WebView Duo | Sem key commitment; padding só UTF-8; legado AES-CBC | Servidor hostil exige cliente nativo e chaves sempre no core Rust |
