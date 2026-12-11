# Recorte 04 — Criptografia client-side e armazenamento durável

Fontes: clones locais `_ref/cryptomator`, `_ref/age`, `_ref/sops` (shallow; commits em `00-catalogo.md`). Toda a afirmação sobre código é citada como `caminho:linha`. Quando uma afirmação não é verificável no clone, isso é dito explicitamente — em particular, o código criptográfico do Cryptomator vive em dependências Maven externas, não neste repositório.

## 1. Cryptomator (`_ref/cryptomator`)

### 1.1 O que é, linguagem, licença

Aplicação desktop (Java/JavaFX) que monta um cofre criptografado como sistema de ficheiros local sobre armazenamento na nuvem. O POM identifica «Cryptomator Desktop App», versão `1.20.0-SNAPSHOT` (`_ref/cryptomator/pom.xml:4-7`). A licença fiel lida em `_ref/cryptomator/LICENSE.txt:1` é **GNU GPL v3**. A criptografia não está neste clone: é trazida por `cryptolib` 2.4.0 e `cryptofs` 2.13.0 (`_ref/cryptomator/pom.xml:36-38`, dependências em `:112-120`).

### 1.2 Superfícies e funcionalidades implementadas

- Ficheiros de estado do cofre: `masterkey.cryptomator`, sufixo de backup `.bkup`, `vault.cryptomator`, extensão `.cryptomator` (`_ref/cryptomator/src/main/java/org/cryptomator/common/Constants.java:9-14`).
- Criação de cofre: geração de `Masterkey` a partir de CSPRNG, persistência com senha, inicialização do CryptoFS com suíte `SIV_GCM` e limite de encurtamento de nomes (`_ref/cryptomator/src/main/java/org/cryptomator/ui/addvaultwizard/CreateNewVaultPasswordController.java:184-201`). O limite configurável vai de 36 a 220 (`_ref/cryptomator/src/main/java/org/cryptomator/ui/addvaultwizard/CreateNewVaultExpertSettingsController.java:27-29`, `:102-105`).
- Montagem por FUSE/WebDAV e passagem de flags/readonly ao CryptoFS (`_ref/cryptomator/src/main/java/org/cryptomator/common/vaults/Vault.java:128-166`).
- Estrutura típica de ciphertext observável nos testes: `/vault/d/AB/CDEF/abc123==.c9r`, diretórios `.c9s/contents.c9r`, `dir.c9r` (`_ref/cryptomator/src/test/java/org/cryptomator/event/EventFileNameTest.java:13-35`); a aplicação deteta esquema lendo o cabeçalho de um `.c9r` (`MasterkeyService.java:60-100`).
- Estratégias de carga de chave selecionadas pelo esquema da URI `keyId` no config (`_ref/cryptomator/src/main/java/org/cryptomator/ui/keyloading/KeyLoadingModule.java:32`): ficheiro local (`MasterkeyFileLoadingStrategy.java:37,64-92`) ou Hub (`HubKeyLoadingStrategy.java:32-34,57-80`).
- Saúde/estatística do cofre lê o `cipherCombo` do config e usa um clone da masterkey (`_ref/cryptomator/src/main/java/org/cryptomator/ui/health/StartController.java:81`, `CheckExecutor.java:71`); contadores de cache de chunks em `VaultStats.java:98-99`.

### 1.3 Segurança e gestão de chaves

**O que é verificável aqui.** A masterkey tem 64 bytes codificados (`RecoveryKeyFactory.java:64-65`). O ficheiro de masterkey usa scrypt: a aplicação documenta `N=2^15, r=8` (32 MiB) e impõe teto de 64 MiB sobre `128*r*N` (`CryptomatorMKFValidator.java:15-28`); testes confirmam aceitação de `32768,8`/`65536,8` e rejeição de `131072,8`, `65536,16` (`_ref/cryptomator/src/test/java/org/cryptomator/common/CryptomatorMKFValidatorTest.java:10-23`). O validador é aplicado ao carregar, trocar senha e recuperar (`MasterkeyService.java:41-43`, `ChangePasswordController.java:87-92`, `RecoveryKeyFactory.java:55`).

A recuperação codifica os 64 bytes da chave + 2 bytes do CRC32 (16 bits mais significativos) em 44 palavras (`RecoveryKeyFactory.java:63-74`, `:135-148`; teste em `RecoveryKeyFactoryTest.java:25-37`). A validação da frase de recuperação é dupla: sintaxe/CRC e, opcionalmente, um predicado que confirma que a chave abre um ficheiro `.c9r` daquele cofre (`RecoveryKeyFactory.java:108-133`, `RecoveryKeyValidateController.java:156`). Isto é uma forma de *key commitment* prática: uma frase com CRC válido pode ainda não corresponder ao cofre.

Troca de senha **não gera nova masterkey**: `changePassphrase` reembrulha os mesmos bytes, move o ficheiro antigo para `masterkey.cryptomator.<fileId>.bkup` com `ATOMIC_MOVE` e escreve o novo com `CREATE_NEW` (`ChangePasswordController.java:87-92`). O mesmo padrão é usado ao redefinir por frase de recuperação (`RecoveryKeyFactory.java:86-99`). O backup é restaurado por varredura de ficheiros regulares (não symlinks), escolhendo o mais recente por `mtime` (`BackupRestorer.java:22-55`); um backup também é feito após desbloqueio bem-sucedido (`MasterkeyFileLoadingStrategy.java:81-91`).

Cabeçalho de deteção de esquema: para cada `CryptorProvider.Scheme`, a aplicação constrói um `Cryptor` com a masterkey, lê `headerSize()` bytes de um `.c9r` e tenta `decryptHeader`; o primeiro sucesso define o esquema (`MasterkeyService.java:78-100`). Ou seja, o esquema criptográfico é **negociado por tentativa de decifração**, não confiado cegamente ao config.

Excerto 1 — limites de KDF (licença GPL-3.0, `_ref/cryptomator/src/main/java/org/cryptomator/common/CryptomatorMKFValidator.java:15-29`):

```java
	// Cryptomator writes masterkey files with N=2^15, r=8 (32 MiB). The launchers cap the heap at 256 MiB, so cryptolib's default limit of 1 GiB is far too generous.
	static final long MAX_SCRYPT_MEMORY = 64L * 1024 * 1024;

	@Override
	public void validate(MasterkeyFile file) throws UnsupportedScryptParametersException {
		try {
			MasterkeyFileValidator.DEFAULT.validate(file); // also bounds N and r, so the multiplication below cannot overflow
		} catch (IOException e) {
			throw new UnsupportedScryptParametersException(e.getMessage(), e);
		}
		if (128L * file.scryptBlockSize * file.scryptCostParam > MAX_SCRYPT_MEMORY) {
			throw new UnsupportedScryptParametersException("scrypt parameters exceed memory limit of " + MAX_SCRYPT_MEMORY + " bytes");
		}
	}
```

**Limite do clone — importante.** Derivação HKDF, formato exato do *masterkey file*, composição dos chunks AES-GCM, derivação de nonce e cifra de nomes de ficheiro são implementadas em `cryptolib`/`cryptofs` (`pom.xml:36-38`) e **não estão presentes** neste clone. Não há aqui código para citar sobre esses detalhes; o que se observa é o uso da API (`MasterkeyFileAccess`, `Masterkey`, `Cryptor`, `CryptorProvider.Scheme.SIV_GCM`) e os artefactos no sistema de ficheiros. Qualquer descrição do interior dessas bibliotecas seria inferência, não evidência deste repositório.

### 1.4 Sync, conflitos e offline

Não há motor de sincronização nem resolução de conflitos neste clone: o cofre é um CryptoFS montado localmente (`Vault.java:156-166`) e a sincronização é delegada ao provedor de nuvem subjacente. Eventos do sistema de ficheiros são agregados e notificados (`Vault.java:161`, `EventFileName.java:15-28`, `NotificationManagerTest.java:84`); um teste mostra nomes cifrados em eventos de conflito de escrita (`EventFileNameTest.java:13-35`). Offline depende da montagem e do provedor; o código só trata capacidades de escrita/readonly e montagem (`Vault.java:129-139`, `mounter.mount(...)` em `:190`). O modo Hub exige rede para obter o JWE (`HubKeyLoadingStrategy.java:64-67`), logo desbloqueio offline não está garantido nesse modo.

### 1.5 2FA e recuperação

Sem 2FA neste repositório. Recuperação é por frase de 44 palavras derivada da própria masterkey (`RecoveryKeyFactory.java:63-74`), com verificação CRC + validação estendida contra o cofre (`:108-133`). O Hub acrescenta uma chave de dispositivo guardada no keychain e um JWE decifrado pela chave privada do dispositivo (`HubKeyLoadingStrategy.java:57-80`), o que é uma forma de posse de dispositivo, não TOTP/WebAuthn.

### 1.6 Integração browser/mobile/desktop

Apenas desktop JavaFX neste clone; montagem via mounter/FUSE/WebDAV (`Vault.java:128-166`, `pom.xml:112-130`). Integração de chaves com o SO (keychain) em `MasterkeyFileLoadingStrategy.java:121-128`. Não há extensão de browser nem cliente mobile neste repositório.

### 1.7 Decisões notáveis

- **Parâmetros KDF com teto defensivo**: limite próprio de 64 MiB porque o heap do launcher é 256 MiB (`CryptomatorMKFValidator.java:15-28`) — protege contra ficheiro hostil que peça memória excessiva.
- **Backup com ID de ficheiro e `ATOMIC_MOVE`** na rotação de senha (`ChangePasswordController.java:89-92`) e restauração que ignora symlinks (`BackupRestorer.java:27-28,48-50`).
- **Deteção de esquema por tentativa de decifração do cabeçalho**, em vez de confiar no config (`MasterkeyService.java:78-100`).
- **Config lido sem verificação no cache**: `VaultConfigCache.readConfigFromStorage` usa `VaultConfig.decode(token)` e o Javadoc diz explicitamente «without verifying its integrity» (`VaultConfigCache.java:53-63`); a confiança final reside na abertura do CryptoFS (`Vault.java:166`).
- **Migração em cadeia**: `Migrators.needsMigration(...)` classifica cofres legados (`VaultListManager.java:290-295`) e a UI reaplica migrações até não haver mais (`MigrationRunController.java:121-134`).

### 1.8 Lacunas face ao modelo de ameaças do ArcaMea

- Masterkey única para o cofre: comprometer a senha compromete todo o conteúdo; não há RK por registo verificável neste clone.
- Sem 2FA; dispositivo é apenas via Hub/keychain, não um segundo fator criptográfico obrigatório.
- Config lido sem verificação no cache (`VaultConfigCache.java:53-63`); se a verificação final falhar, o utilizador vê apenas erro de montagem.
- KDF é scrypt, com parâmetros gravados no ficheiro e validados por limites locais; não há Argon2id nem binding criptográfico dos parâmetros ao resto do envelope (fora do `cryptolib`).
- Sem suporte a múltiplos *wraps* independentes senha/backup/dispositivo dentro do mesmo envelope; a recuperação reescreve o ficheiro inteiro (`RecoveryKeyFactory.java:86-99`).
- Sem prova de integridade de metadata versionada legível por auditoria; o `vault.cryptomator` é texto ASCII (`VaultConfigCache.java:59-62`).

### 1.9 Ideias para o ArcaMea

1. **Adotar**: backup atômico com sufixo identificável e restauração que rejeita symlinks (`ChangePasswordController.java:89-92`, `BackupRestorer.java:27-28`) — aplicável ao ficheiro de envelope do cofre e ao *keystore* local.
2. **Adotar**: limites explícitos de memória/iterações lidos do próprio envelope antes de derivar (`CryptomatorMKFValidator.java:21-29`) — o nosso cliente deve rejeitar parâmetros hostis antes de alocar.
3. **Adotar**: verificação estendida da frase de recuperação contra material do cofre (`RecoveryKeyFactory.java:119-133`) — evita aceitar uma frase com checksum válido mas chave errada.
4. **Rejeitar**: esconder a suíte num ficheiro de config não autenticado e detetá-la por tentativa (`MasterkeyService.java:78-100`); no ArcaMea o `suite_id` deve ser campo autenticado do envelope.
5. **Rejeitar**: uma única chave de cofre partilhada por todos os registos; o ArcaMea já escolheu RK por registo, o que limita o impacto de uma fuga de VMK.

---

## 2. age (`_ref/age`)

### 2.1 O que é, linguagem, licença

Ferramenta, formato e biblioteca Go para encriptação de ficheiros (`README.md:14-16`), com especificação C2SP (`README.md:25`). Licença lida em `_ref/age/LICENSE:1-12`: **BSD de 3 cláusulas** («Neither the name of the age project…»). Compatibilidade declarada: ficheiros de versões estáveis v1 decodificam em versões posteriores; v2 poderá exigir manutenção separada da v1 (`age.go:38-46`).

### 2.2 Superfícies e funcionalidades

CLI + biblioteca, `age-keygen`, armoring ASCII, plugin protocol e implementações interoperáveis (rage em Rust, Typage em TypeScript) (`README.md:18-31`). Um ficheiro age é: intro textual, uma ou mais *stanzas* de recipient, linha `---` com MAC, nonce de 16 bytes e payload em chunks (`age.go:104-117,155-173`; `internal/format/format.go:106-109,145-171`). Recipients nativos: X25519/híbrido pós-quântico (`x25519.go:22-30,68-103`) e passphrase scrypt (`scrypt.go:20-30`); SSH e PIV/YubiKey via plugins (`README.md:31`, `doc/age.1:151-165,248-255`).

### 2.3 Segurança e gestão de chaves

- **File key**: 16 bytes aleatórios por ficheiro; nonce de 16 bytes aleatório por ficheiro (`age.go:116-117,155-171`). Cada recipient recebe um *stanza* que encapsula essa mesma file key (`age.go:119-147`).
- **Domain separation explícita**: HKDF-SHA256 com `info="header"` para a chave HMAC do cabeçalho e `info="payload"` para a chave do stream (`primitives.go:52-71`). O HMAC cobre a serialização exata do cabeçalho sem MAC (`primitives.go:58-62`) e é comparado com `hmac.Equal` (`age.go:370-374`).
- **AEAD**: ChaCha20-Poly1305 com nonce fixo de 12 bytes apenas em contextos onde a chave é derivada de valores com aleatoriedade fresca e usada uma vez (`primitives.go:18-30`); o payload usa uma variante STREAM com chunks de 64 KiB, nonce com contador de 88 bits em big-endian e *flag* de último chunk (`internal/stream/stream.go:21,63-66,160-179`). O decifrador marca o fim com o *flag* e rejeita dados depois do último chunk (`stream.go:98-110,126-137`), além de limitar o tamanho das mensagens cifradas para mitigar ataques multichave (`primitives.go:35-49`).
- **Passphrase**: scrypt com rótulo `age-encryption.org/v1/scrypt`, salt de 16 bytes, `logN=18` por omissão na encriptação e teto `logN=22` na decifração (`scrypt.go:20,39-47,62-88,123-145,178-187`). Um recipient scrypt não pode ser misturado com outros: verificação explícita no unwrap (`scrypt.go:147-160`) e *label* aleatório que força exclusividade (`scrypt.go:91-111`).
- **X25519**: chave efémera, HKDF com salt = chave pública eféfmera ‖ chave pública do destinatário e `info` fixo (`x25519.go:68-103,167-203`). Recipients são anónimos: a mensagem não revela para quem foi encriptada (`x25519.go:27-30`).
- **Canonicalização**: base64 estrito sem CRLF (`internal/format/format.go:31-39`), intro literal (`format.go:106`), linhas de corpo com limite de 48 bytes e última linha curta obrigatória (`format.go:43-45,207-228`), cabeçalho limitado a 2 MiB, 1024 stanzas e 128 argumentos (`format.go:235-239,246-271`). O MAC é sobre bytes serializados, não sobre um objeto re-serializado — fragile se a implementação reformatar.
- **Padding**: **não existe** nesta implementação: `internal/inspect/inspect.go:24-25` e `testkit_test.go:288-289` confirmam `MinPadding == MaxPadding == 0`. O que existe é quebra de linha fixa no base64 e *armor* PEM-like estrito (`armor/armor.go:5-9,23-26`).

Excerto 2 — domain separation do head/payload (licença BSD-3-Clause, `_ref/age/primitives.go:52-71`):

```go
func headerMAC(fileKey []byte, hdr *format.Header) ([]byte, error) {
	h := hkdf.New(sha256.New, fileKey, nil, []byte("header"))
	hmacKey := make([]byte, 32)
	if _, err := io.ReadFull(h, hmacKey); err != nil {
		return nil, err
	}
	hh := hmac.New(sha256.New, hmacKey)
	if err := hdr.MarshalWithoutMAC(hh); err != nil {
		return nil, err
	}
	return hh.Sum(nil), nil
}

func streamKey(fileKey, nonce []byte) []byte {
	h := hkdf.New(sha256.New, fileKey, nonce, []byte("payload"))
	streamKey := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(h, streamKey); err != nil {
		panic("age: internal error: failed to read from HKDF: " + err.Error())
	}
	return streamKey
}
```

### 2.4 Sync, conflitos e offline

Não há sync: `Encrypt`/`Decrypt` operam sobre `io.Reader`/`io.Writer` (`age.go:149-174,243-267`); `DecryptReaderAt` permite leitura aleatória com cache de um chunk e valida o tamanho lendo o último chunk (`age.go:269-319`). Um ficheiro é imutável por desenho: alterar significa produzir novo ficheiro — sem merge, sem CRDT e sem metadados de versão além da intro `v1`. Funciona inteiramente offline, desde que as chaves/identidades estejam disponíveis.

### 2.5 2FA e recuperação

Sem 2FA. Identidades são ficheiros Bech32 (`x25519.go:146-160,212-215`); passphrase via scrypt; plugins permitem PIV/YubiKey sem expor a chave (`README.md:31`, `doc/age.1:248-255`). Não há frase de recuperação nem mecanismo de *recovery* dentro do formato.

### 2.6 Integração browser/mobile/desktop

CLI/portátil; plugin é executado apenas se explicitamente nomeado por recipient/identity, e o plugin pode pedir input ao utilizador através do age (`doc/age.1:154-163`); nomes `age1<plugin>1...` / `AGE-PLUGIN-<NAME>-1...` e o protocolo `recipient-v1`/`identity-v1` estão em `plugin/plugin.go:48-75,78-122,152-169`. Interoperabilidade com Rust e browser existe em projetos separados, não neste clone (`README.md:27-29`).

### 2.7 Decisões notáveis

- **Chave de dados por ficheiro + stanzas múltiplas**: qualquer recipient desencripta a mesma file key (`age.go:119-147,243-267`).
- **Rótulos incompatíveis impedem degradação**: scrypt não pode ser combinado com outros recipients porque isso quebraria a expectativa de autenticação por passphrase (`scrypt.go:91-111,212-218`).
- **AEAD com nonce fixo só após KDF com aleatoriedade fresca**, com comentário explícito no código (`primitives.go:18-30`) — convenção de segurança documentada junto do uso.
- **Anti-malleability**: recusa CRLF no base64 (`format.go:33-38`), exige linha final curta (`format.go:224-227`) e rejeita dados após o último chunk (`stream.go:98-110`).
- **Sem padding**: o problema de vazamento de tamanho é explicitamente reconhecido como possibilidade futura (`internal/inspect/inspect.go:24-25`).

### 2.8 Lacunas face ao modelo de ameaças do ArcaMea

- Sem chave por registo nem estrutura de cofre; um ficheiro = um segredo.
- Sem autenticidade de metadata arbitrária além do HMAC do cabeçalho age; não há campos de política, versão de schema, nem auditoria.
- Sem ocultação de tamanho (padding zero, `inspect.go:24-25`), importante quando o servidor é hostil.
- Sem rotação in-place: para mudar recipients é preciso reencriptar o ficheiro; o formato não guarda histórico de wraps.
- Não há `fsync`/durabilidade explícita; `Encrypt` escreve num `io.Writer` arbitrário (`age.go:155-173`).
- Passphrase é scrypt, não Argon2id; o teto de decifração é uma defesa contra DoS local, não contra KDF hostil (`scrypt.go:134-145,185-187`).

### 2.9 Ideias para o ArcaMea

1. **Adotar** o padrão de *info* por contexto (`"header"`, `"payload"` em `primitives.go:52-71`) para todos os derivados do VMK: uma chave para *wrap* de senha, outra para backup, outra para dispositivo, outra para MAC de metadata, outra para payload de registo.
2. **Adotar** a regra «nonce fixo apenas se a chave é descartável» (`primitives.go:24-26`) e o contador com flag de último chunk (`stream.go:171-179`) se alguma vez cifrarmos blobs grandes; no ArcaMea, registos pequenos devem usar nonce aleatório de 24 bytes por escrita.
3. **Adotar** a validação estrita de serialização antes de autenticar: base64 estrito, tamanhos limitados, ordem fixa (`format.go:33-39,235-239`) — no nosso caso, protobuf determinístico com proibição de `map` nos bytes assinados.
4. **Rejeitar** a ausência de padding: o ArcaMea já prevê padding determinístico de protobuf; manter.
5. **Rejeitar** recipientes passphrase misturáveis: o wrap por senha e o wrap por backup devem ser stanzas independentes mas com rótulos de domínio distintos, ao contrário da exclusividade forçada do age (`scrypt.go:91-111`).

---

## 3. sops (`_ref/sops`)

### 3.1 O que é, linguagem, licença

Ferramenta Go para encriptar documentos estruturados preservando chaves em claro (YAML/JSON/INI/dotenv) ou tratando binários como blob (`sops.go:1-20`, `README.rst:5`). Versão interna `3.13.3` (`version/version.go:15`). Licença lida em `_ref/sops/LICENSE:1`: **Mozilla Public License 2.0**.

### 3.2 Superfícies e funcionalidades

Árvore de pares chave/valor com ramo `metadata` (`sops.go:10-12,301-306`); valores cifrados individualmente com `ENC[AES256_GCM,data:...,iv:...,tag:...,type:...]` (`aes/cipher.go:55,196-201`). Metadados suportam age, PGP, AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault e HCP KMS (`stores/stores.go:37-67`). Comandos de rotação e sincronização de chaves em `cmd/sops/rotate.go:26-89` e `subcommand/updatekeys/updatekeys.go:27-126`. Auditoria opcional para Postgres (`audit/audit.go:43-56,108-170`).

### 3.3 Segurança e gestão de chaves

- **Data key**: 32 bytes aleatórios por documento (`sops.go:661-679`). Cada `MasterKey` tem interface `Encrypt/Decrypt/EncryptIfNeeded/NeedsRotation/ToMap` (`keys/keys.go:3-14`). A chave é embrulhada por cada master key — age gera um ficheiro age armored com a data key (`age/keysource.go:161-190`), KMS usa `Encrypt` com contexto (`kms/keysource.go:262-290`).
- **Múltiplos wraps com Shamir**: `KeyGroup` é um conjunto de chaves que embrulham a *mesma parte* da data key; com um único grupo usa-se a data key inteira, com vários grupos aplica-se `shamir.Split` e limiar por omissão = número de grupos (`sops.go:682-702,772-838`). Na leitura, cada grupo é aberto por qualquer uma das suas chaves e `shamir.Combine` reconstrói a data key se houver limiar suficiente (`sops.go:850-905`).
- **AEAD por valor**: AES-256-GCM com nonce de **32 bytes** (`aes/cipher.go:34,93-99,149-159`); o caminho do valor (`"a:b:"`) é AAD (`sops.go:557-558`, `aes/cipher.go:98`), o que impede troca de valores entre caminhos. Há um *stash* que reutiliza o IV quando plaintext + AAD são idênticos para manter diffs estáveis (`aes/cipher.go:41-46,123,149-158`).
- **MAC encadeado**: SHA-512 alimentado com os bytes de cada folha na ordem da travessia (`sops.go:531-584,595-658`, `ToBytes` em `:980-1003`). O comentário do pacote diz que cobre «keys and values as well as their ordering» (`sops.go:31-35`), mas o código só faz `hash.Write` do valor da folha; os nomes das chaves entram como AAD da cifra de cada valor (`sops.go:557-558`), não diretamente no hash. `MACOnlyEncrypted` usa um vetor de inicialização constante derivado de `sha256("sops")` para separar os dois modos (`sops.go:89-93`). O MAC resultante é **encriptado com a data key**, usando `LastModified` em RFC3339 como AAD (`common.go:121-130`), e verificado com comparação de strings antes de aceitar o documento (`common.go:84-107`, `sops.go:74-75`).
- **Rotação**: `rotate` decide add/remove master keys, gera **nova data key** e reencripta todos os valores (`cmd/sops/rotate.go:54-82`). `updatekeys` mantém a data key atual e apenas a reembrulha com o novo conjunto de chaves (`subcommand/updatekeys/updatekeys.go:101-110`) — operação mais barata, mas que **não verifica o MAC** (`updatekeys.go:101-107`).
- **Versionamento compatível**: `Metadata.Version` é gravada (`stores/stores.go:56,130`), atualizada na edição (`cmd/sops/edit.go:284-289`) e usada para detetar bug histórico de contexto KMS anterior a 3.3.0 (`cmd/sops/common/common.go:197-216`). Não há cadeia de migrações; há heurísticas condicionadas pela versão.

Excerto 3 — MAC encadeado sobre as folhas (licença MPL-2.0, `_ref/sops/sops.go:541-560`):

```go
	walk := func(branch TreeBranch) error {
		_, err := branch.walkBranch(branch, make([]string, 0), make([][]string, 0), func(in interface{}, path []string, commentsStack [][]string) (interface{}, error) {
			_, ok := in.(Comment)
			encrypted := tree.shouldBeEncrypted(path, commentsStack, ok)
			if !tree.Metadata.MACOnlyEncrypted || encrypted {
				// Only add to MAC if not a comment
				if !ok {
					bytes, err := ToBytes(in)
					if err != nil {
						return nil, fmt.Errorf("Could not convert %s to bytes: %s", in, err)
					}
					hash.Write(bytes)
				}
			}
			if encrypted {
				var err error
				pathString := strings.Join(path, ":") + ":"
				in, err = cipher.Encrypt(in, key, pathString)
```

### 3.4 Sync, conflitos e offline

O documento é um ficheiro; chaves em claro preservam merges em Git (`sops.go:13-17`). O MAC cobre a ordem das folhas (`sops.go:31-35`), logo alterações concorrentes que mudem a ordem exigem reencriptação. `keyservice` permite delegar operações de chave a serviços remotos (`keyservice/keyservice_grpc.pb.go:65`), mas não há protocolo de sync, nem estados offline, nem resolução automática de conflitos. A auditoria é local ao processo (`audit.go:59-60`).

### 3.5 2FA e recuperação

Sem 2FA. Recuperação = qualquer master key válida (incluindo age, PGP ou KMS) desembrulhar a data key (`sops.go:850-884`); grupos Shamir permitem quórum (`sops.go:694-696,867-875`). Não há frase de recuperação nem KDF por senha no núcleo (a menos que se use o recipient scrypt do age via chave age).

### 3.6 Integração browser/mobile/desktop

CLI Go e biblioteca; integrações por `KeyService` gRPC (`keyservice/keyservice_grpc.pb.go:65`) e comandos externos para identidades age/SSH (`age/keysource.go:26-45,300-325`). Nenhuma interface mobile/browser neste clone.

### 3.7 Decisões notáveis

- **Data key embrulhada várias vezes** e guardada adjacente ao conteúdo (`sops.go:22-29`) — o mesmo padrão que o ArcaMea deve usar para VMK com wraps senha/backup/dispositivo.
- **MAC encriptado sob a própria data key** com AAD = timestamp (`common.go:94,127`) — integridade do conteúdo sem chave extra, mas dependente de metadata não autenticada.
- **Auditoria falha fechada**: config em `/etc/sops/audit.yaml` (`audit.go:59-60`), erro de gravação chama `log.Fatal` (`audit.go:147-165`); eventos emitidos em Encrypt/Decrypt/Rotate (`sops.go:532-534,597-599`, `rotate.go:39-41`).
- **Rotação explícita vs rewrap**: duas operações distintas com custos e garantias diferentes (`rotate.go:69-82`, `updatekeys.go:105-110`).
- **Compatibilidade por versão em metadata** (`common.go:197-216`) — útil para bugs históricos, frágil se a metadata for editável.

### 3.8 Lacunas face ao modelo de ameaças do ArcaMea

- **Metadata não autenticada**: o MAC é calculado sobre os valores das folhas (`sops.go:531-584,980-1003`), mas não sobre `KeyGroups`, `Version`, `LastModified`, limiar Shamir nem regras de encriptação (`stores/stores.go:37-57`). Com servidor hostil, um atacante pode mexer na política de chaves sem quebrar o MAC do conteúdo.
- **AAD do MAC é a timestamp da própria metadata** (`common.go:94,127`), que é editável; não há binding com chave pública do remetente nem com o identificador do documento.
- **Reutilização de nonce por `stash`** (`aes/cipher.go:41-46,149-158`): com plaintext e AAD iguais o IV é repetido — atualmente seguro apenas porque o plaintext é idêntico, mas é uma armadilha para futuras extensões.
- **`updatekeys` sem verificação de MAC** (`updatekeys.go:101-107`) permite reembrulhar uma data key obtida de um ficheiro potencialmente adulterado.
- **Dependência de KMS externo** para muitas instalações (`stores/stores.go:40-45`): incompatível com 10–20 anos de soberania do utilizador se o fornecedor desaparecer.
- **Sem zero-knowledge**: o servidor de ficheiros vê nomes de chaves, ARNs, timestamps e, se houver auditoria, nomes de ficheiro e utilizador (`audit.go:93-106,141-165`).

### 3.9 Ideias para o ArcaMea

1. **Adotar** o modelo de *data key + múltiplos wraps* (`sops.go:22-29`, `keys/keys.go:3-14`): VMK aleatória por cofre, com wraps independentes para senha, frase de backup e chave de dispositivo, todos com o mesmo VMK.
2. **Adotar** a separação entre *rekey da chave de envelope* e *reencriptação do conteúdo* (`rotate.go:69-82` vs `updatekeys.go:105-110`): no ArcaMea, trocar senha deve apenas reembrulhar a VMK; rodar uma RK deve ser operação por registo, sem reencriptar o cofre inteiro.
3. **Adotar** AAD que inclua caminho/identificador (`sops.go:557-558`) e MAC sobre bytes canónicos (`sops.go:541-560`), mas **corrigindo** a lacuna: autenticar também a metadata do envelope.
4. **Rejeitar** o `stash` de IVs (`aes/cipher.go:149-158`) e a verificação de MAC opcional/omitida (`updatekeys.go:101-107`): no ArcaMea, nonce fresco por escrita e verificação obrigatória antes de qualquer rewrap.
5. **Rejeitar** dependência de KMS externo como única chave-mãe (`stores/stores.go:40-45`): dispositivo e frase de backup devem ser suficientes para sobreviver 20 anos.

---

## 4. Recomendação: formato de envelope protobuf do ArcaMea

À luz dos três projetos, recomendo um envelope **auto-descritivo, versionado e autenticado na íntegra**, com chaves independentes por contexto:

| Mensagem | Campos (número: tipo — papel) |
|---|---|
| `VaultEnvelope` | `1: uint32 schema` obrigatório e monótono (desconhecido ⇒ rejeitar); `2: bytes vault_id` aleatório, usado como AAD; `3: uint32 suite` com IDs estáveis para Argon2id + XChaCha20-Poly1305; `4: KdfParams kdf` (memória, iterações, lanes, salt); `5: repeated KeyWrap wraps` (um por senha/backup/dispositivo/recuperação); `6: bytes vmk_ct` (VMK embrulhada no slot primário); `7: bytes header_mac` (HMAC do prefixo canónico com `info="header"`). |
| `KeyWrap` | `1: uint32 slot` estável, nunca reutilizado com outro tipo; `2: WrapType type` = PASSWORD/BACKUP/DEVICE/RECOVERY; `3: bytes public` (salt, nonce ou chave pública); `4: bytes wrapped_vmk`; `5: uint64 created_at`. |
| `RecordEnvelope` | `1: uint32 schema`; `2: bytes record_id` aleatório e imutável; `3: bytes record_nonce` com 24 bytes aleatórios a cada escrita; `4: bytes wrapped_rk` (RK sob VMK com `info="record-key"`, AAD = id ‖ schema); `5: bytes ciphertext` (XChaCha20-Poly1305 com RK sobre plaintext com padding). |

Decisões concretas e justificação:

| Decisão | Justificação nas fontes |
|---|---|
| `schema` e `suite` autenticados, nunca inferidos por tentativa | age usa intro literal e limites rígidos (`format.go:106,235-239`); Cryptomator deteta esquema por tentativa de decifração, o que é prático mas deixa o config não verificado (`MasterkeyService.java:78-100`, `VaultConfigCache.java:53-63`). |
| HKDF com `info` por uso: `vmk/password`, `vmk/backup`, `vmk/device`, `record-key`, `record-payload`, `header-mac`, `kdf` | age separa `header` e `payload` (`primitives.go:52-71`) e X25519 usa rótulo próprio (`x25519.go:22,88-94`). |
| HMAC cobre **todos** os campos do envelope excepto o próprio MAC, incluindo `wraps`, `kdf`, `schema` | age protege o cabeçalho inteiro (`primitives.go:58-62`, `age.go:370-374`); sops protege só os valores do documento (`sops.go:31-35`), deixando metadata editável (`stores/stores.go:37-57`). |
| AAD = domínio ‖ `vault_id` ‖ `record_id` ‖ `schema` ‖ nonce | sops liga valor ao caminho (`sops.go:557-558`); isto impede copiar ciphertext entre registos/cofres. |
| Wraps múltiplos versionados com `slot` estável; rekey = novo wrap da VMK, não reencriptação global | sops `updatekeys` vs `rotate` (`updatekeys.go:101-110`, `rotate.go:69-82`); age `stanzas` múltiplas (`age.go:119-147`). |
| Nonce aleatório de 24 bytes por escrita de registo; nunca derivado de ID/conteúdo e nunca reutilizado após rekey | age usa nonce aleatório por ficheiro e contador com flag de fim (`age.go:167-171`, `stream.go:160-179`); o `stash` do sops é o anti-exemplo (`aes/cipher.go:149-158`). |
| Serialização determinística: ordem de campos fixa, sem `map`, sem defaults implícitos, assinar os bytes exatos do prefixo | age recusa CRLF e exige linha final curta para evitar malleability (`format.go:33-39,224-228`); sops hashes bytes convertidos de folhas na ordem da travessia (`sops.go:548-553`). |
| Padding determinístico antes de cifrar; tamanho do padded plaintext limitado | age não faz padding (`inspect.go:24-25`); o ArcaMea assume servidor hostil, logo deve manter o padding previsto. |
| Números de campo e enum congelados; campos obsoletos marcados, não renomeados; cadeia explícita de migração com `needsMigration` | age promete compatibilidade v1 e manutenção separada se v2 quebrar (`age.go:38-46`); Cryptomator encadeia migrators (`MigrationRunController.java:121-134`); sops usa versão em metadata para bugs históricos (`common.go:197-216`). |
| Backups atômicos com ID e verificação de integridade na restauração | `ATOMIC_MOVE` + sufixo `.bkup` (`ChangePasswordController.java:89-92`), restauração sem symlinks (`BackupRestorer.java:27-28`). |
| Vetores de teste e parâmetros KDF dentro do envelope, com limites locais | `CryptomatorMKFValidator.java:15-29` e `scrypt.go:134-145,185-187` mostram ambos a limitar custo vindo de dados não confiáveis. |

Regra prática: **o envelope é a única unidade de confiança**. O cliente deve (1) parsear com limites, (2) rejeitar `schema` desconhecido, (3) derivar chaves com `info` específico, (4) verificar `header_mac` antes de usar qualquer wrap, (5) só depois abrir registos. Isto combina a higiene de formato do age, o modelo de wraps do sops/age e a disciplina de migração/backup do Cryptomator, sem herdar as suas lacunas de metadata e nonce.

---

## 5. Tabela comparativa

| | Cryptomator (desktop) | age | sops |
|---|---|---|---|
| Unidade de encriptação | Ficheiros dentro de um CryptoFS (`Vault.java:156-166`); detalhes em `cryptolib`/`cryptofs` externos (`pom.xml:36-38`) | Ficheiro inteiro, stanzas por recipient (`age.go:104-147`) | Valores de um documento + data key por ficheiro (`sops.go:10-29,661-679`) |
| Linguagem / licença | Java / GPL-3.0 (`pom.xml:7`, `LICENSE.txt:1`) | Go / BSD-3-Clause (`LICENSE:1-12`) | Go / MPL-2.0 (`LICENSE:1`, `version/version.go:15`) |
| KDF | scrypt `N=2^15,r=8`, validado com teto 64 MiB (`CryptomatorMKFValidator.java:15-28`) | scrypt `logN=18`, teto de decifração 22 (`scrypt.go:39-47,129-145`) | Nenhum no núcleo; KMS/PGP/age como master keys (`keys/keys.go:3-14`) |
| Wrapping de chaves | Masterkey de 64 bytes embrulhada por senha; recuperação com 44 palavras + CRC (`RecoveryKeyFactory.java:64-74`) | File key de 16 bytes em stanzas X25519/scrypt/plugin (`age.go:116-147`) | Data key de 32 bytes por master key, com grupos Shamir (`sops.go:772-838`) |
| AEAD / nonce | `SIV_GCM` declarado na criação (`CreateNewVaultPasswordController.java:197`); cabeçalho `.c9r` usado para detetar esquema (`MasterkeyService.java:78-100`); interior não verificável neste clone | ChaCha20-Poly1305; nonce de 12 bytes fixo em chaves de uso único, contador de 88 bits + flag de fim no stream (`primitives.go:18-30`, `stream.go:63-66,171-179`) | AES-256-GCM, nonce de 32 bytes, AAD = caminho; `stash` reutiliza IV (`aes/cipher.go:34,149-158`, `sops.go:557-558`) |
| Integridade de metadata | Config lido sem verificação no cache (`VaultConfigCache.java:53-63`); esquema detetado por decifração (`MasterkeyService.java:78-100`) | HMAC-SHA256 sobre cabeçalho serializado, chave por HKDF `info="header"` (`primitives.go:52-62`) | MAC SHA-512 sobre valores; MAC encriptado com AAD=timestamp; metadata fora do MAC (`sops.go:531-584`, `common.go:94,127`) |
| Rotação | Troca de senha reembrulha a mesma masterkey com backup atômico (`ChangePasswordController.java:87-92`) | Sem rotação in-place; novo ficheiro (`age.go:149-174`) | `rotate` gera nova data key; `updatekeys` só reembrulha (`rotate.go:69-82`, `updatekeys.go:101-110`) |
| Sync / offline | Sync externo (nuvem); eventos de conflito do FS; Hub exige rede (`Vault.java:161`, `HubKeyLoadingStrategy.java:64-67`) | Sem sync; leitura aleatória com validação do último chunk (`age.go:269-319`) | Ficheiro em Git; chaves em claro permitem merge; `keyservice` opcional (`sops.go:13-17`, `keyservice/keyservice_grpc.pb.go:65`) |
| 2FA / recuperação | Frase 44 palavras + validação estendida; dispositivo via Hub (`RecoveryKeyFactory.java:108-133`, `HubKeyLoadingStrategy.java:57-80`) | Sem 2FA; identities e plugin PIV/YubiKey (`README.md:31`) | Sem 2FA; quórum Shamir / qualquer master key (`sops.go:850-884`) |
| Padding / tamanho | Não verificável no clone (dependência externa); nomes cifrados com limite configurável (`Vault.java:140-149`) | Nenhum (`inspect.go:24-25`) | Nenhum ao nível de ficheiro; tipo preservado por valor (`aes/cipher.go:164-196`) |
| Durabilidade 10–20 anos | Migrações em cadeia + backups `.bkup` (`MigrationRunController.java:121-134`, `BackupRestorer.java:22-55`) | Compatibilidade v1 prometida; sem campos de versão além da intro (`age.go:38-46`, `format.go:106`) | `Metadata.Version` e correções condicionais (`common.go:197-216`, `edit.go:284-289`); dependência de KMS externo |
| Lição principal para o ArcaMea | Limites de KDF, backup atômico, validação estendida da recuperação | Domain separation, canonicalização estrita, nonce de uso único | Wraps múltiplos, rotação em duas velocidades, auditoria fail-closed — mas metadata não autenticada |
