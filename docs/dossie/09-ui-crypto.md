# 09 — Criptografia/armazenamento: UI e fatores humanos

Escopo: `_ref/cryptomator`, `_ref/age`, `_ref/sops`. Todas as citações são verificáveis no clone. Quando um mecanismo não existe no código clonado, isso é dito explicitamente. O leitor alvo é o ArcaMea: núcleo Rust zero-knowledge, 1–10 utilizadores, 10–20 anos de vida, host/SO/cliente hostis.

---

## Cryptomator

### 1. Superfícies UI encontradas

- Assistente de criação: `src/main/resources/fxml/addvault_new_password.fxml`, `addvault_new_recoverykey.fxml`, `addvault_new_expert_settings.fxml`, `addvault_success.fxml`; controladores em `src/main/java/org/cryptomator/ui/addvaultwizard/`.
- Senha: `src/main/resources/fxml/new_password.fxml`, `changepassword.fxml`, `recoverykey_reset_password.fxml`; `ui/changepassword/NewPasswordController.java`, `PasswordStrengthUtil.java`, `ChangePasswordController.java`.
- Recovery key: `recoverykey_display.fxml`, `recoverykey_validate.fxml`, `recoverykey_onboarding.fxml`, `recoverykey_create.fxml`, `recoverykey_recover.fxml`, `recoverykey_expert_settings.fxml`; `ui/recoverykey/RecoveryKeyFactory.java`, `WordEncoder.java`, `RecoveryKeyDisplayController.java`, `RecoveryKeyValidateController.java`.
- Desbloqueio: `unlock_enter_password.fxml`, `unlock_select_masterkeyfile.fxml`; `ui/keyloading/masterkeyfile/MasterkeyFileLoadingStrategy.java`, `PassphraseEntryController.java`.
- Saúde/migração/configuração: `health_start.fxml`, `health_check_list.fxml`, `health_check_details.fxml`, `migration_start.fxml`, `migration_run.fxml`, `migration_impossible.fxml`, `vault_options_general.fxml`, `vault_options_masterkey.fxml` (implícito), `vault_options_mount.fxml`, `preferences_volume.fxml`; `ui/health/StartController.java`, `ui/migration/MigrationRunController.java`, `common/vaults/AutoLocker.java`.
- Erros: `error.fxml`, `wrongfilealert.fxml`; `ui/error/ErrorController.java`. Strings em `src/main/resources/i18n/strings.properties`.

### 2. Onboarding e criação da senha-mestre

- O componente `new_password.fxml:23-31` pede a senha duas vezes e mostra uma barra `PasswordStrengthIndicator` (`new_password.fxml:24`) com rótulos de *very weak* a *very strong* (`strings.properties:640-645`).
- A métrica é zxcvbn, truncada a 100 caracteres e com "cryptomator" na lista de sanitização (`ui/changepassword/PasswordStrengthUtil.java:22-46`). O bloqueio real, porém, é só `length >= 8` (`PasswordStrengthUtil.java:36-38`; `Environment.java:25`, `:121-122`): **uma senha "muito fraca" é aceite**, com aviso laranja (`NewPasswordController.java:58-68`, `:74-76`). Decisão deliberada: avisar sem frustrar.
- Confirmação por reintrodução é obrigatória e o botão só ativa quando `passwordsMatch && sufficientStrength` (`NewPasswordController.java:48-55`; `strings.properties:638-639`).
- Na criação do cofre não há checkbox "entendi que perderei o acesso": o gate é a escolha explícita entre gerar ou não recovery key (`addvault_new_password.fxml:31-35`; `CreateNewVaultPasswordController.java:126-127`). Os rótulos da opção de recusa são informalmente tranquilizadores — "No thanks, I will not lose my password" (`strings.properties:86-88`); nenhum deles é pré-selecionado no FXML.
- Anti-erro de digitação: indicador de Caps Lock e de caracteres não-imprimíveis, botão de revelar só quando o campo tem foco (`ui/controls/NiceSecurePasswordField.java:38-58`), normalização NFC (`ui/controls/SecurePasswordField.java:159-187`), `wipe()` ao fechar a janela (`CreateNewVaultPasswordController.java:128-131`; `ChangePasswordController.java:70-74`).
- Na troca de senha há sim confirmação final explícita: "I understand that I will not be able to access my data if I forget my password" (`changepassword.fxml:31`; `strings.properties:132`) e o botão exige senha antiga, nova e checkbox (`ChangePasswordController.java:65-75`).

### 3. Preenchimento e proteção anti-phishing

- Não existe conceito de origem/domínio: o cofre é identificado pelo nome local (`unlock.passwordPrompt=Enter password for "%s"`, `strings.properties:141-143`), obtido da lista local (`PassphraseEntryController.java:76`, `:82-86`). Isto evita enganos por URL, mas não protege contra um utilizador que escolha o vault errado na lista.
- Não há preenchimento automático de senha-mestre: o campo começa vazio, salvo se existir segredo no keychain, caso em que é pré-carregado **e** a checkbox "Remember password" é marcada (`PassphraseEntryController.java:82-87`; `strings.properties:143`). O gesto do utilizador é o clique em "Unlock" (`unlock_enter_password.fxml:60`; `PassphraseEntryController.java:142-149`).
- O ficheiro `masterkey.cryptomator` é esperado dentro do cofre; se faltar, a UI abre um seletor manual (`MasterkeyFileLoadingStrategy.java:71-80`; `ChooseMasterkeyFileController.java:86-95`; `strings.properties:146-150`). O CHANGELOG regista que carregar masterkeys de caminhos arbitrários foi corrigido como CVE (`CHANGELOG.md:159-161`) — existe tensão entre "choose the key file manually" e a política de caminhos permitidos.
- O ponto mais forte anti-erro humano: ao validar uma recovery key, a app verifica a **assinatura da configuração do cofre com essa chave** e distingue três estados — correta, válida mas de outro cofre, sintaticamente inválida (`RecoveryKeyValidateController.java:117-137`, `:139-171`; `strings.properties:568-570`). O botão só habilita quando `CORRECT` (`recoverykey_recover.fxml:44`). O campo aceita apenas `[a-z ]` e autocompleta palavras do dicionário (`RecoveryKeyValidateController.java:36`, `:83-115`, `:180-182`).
- Senha errada **não tem mensagem textual**: dispara animação de "shake" da janela e seleção do campo (`MasterkeyFileLoadingStrategy.java:99-108`, `:153-168`; `ChangePasswordController.java:96-100`; `MigrationRunController.java:135-139`). Não foi encontrada nenhuma string "wrong password" no clone. Isto é bom para não revelar informação, mas é um problema de acessibilidade num cliente de longa vida.
- Botão "Reveal Drive" e o ficheiro `WELCOME.rtf` dentro do volume tentam impedir que o utilizador coloque ficheiros na pasta de ciphertext (`strings.properties:93-102`; `wrongfilealert.fxml` e `strings.properties:503-511`).

### 4. Geração de senhas e avisos de fraqueza/reutilização

- Cryptomator **não gera** a senha-mestre; gera a masterkey de 64 bytes com CSPRNG (`CreateNewVaultPasswordController.java:189-192`). Não há aviso de reutilização de senha entre cofres encontrado no clone.
- O que é gerado e apresentado é a recovery key: 66 bytes (64 de chave + 2 de CRC) codificados em 44 palavras (`WordEncoder.java:23-25`, `:60-77`; `RecoveryKeyFactory.java:64-74`). A entropia real é a da masterkey, não a do vocabulário; convém documentar isso na UI para não confundir utilizadores.

### 5. Recuperação e backup

- Visualização: `TextArea` não editável, botões **Print** e **Copy**, e conselhos de armazenamento ("password manager / USB / papel") (`recoverykey_display.fxml:20-40`; `RecoveryKeyDisplayController.java:39-78`; `strings.properties:562-563`). A impressão usa `PrinterJob` com cabeçalho contendo o nome do cofre (`RecoveryKeyDisplayController.java:40-68`; `strings.properties:571`).
- **Verificação ausente na criação**: `CreateNewVaultRecoveryKeyController.java:24-27` apenas troca de cena; o utilizador não precisa de reintroduzir nem confirmar uma única palavra da chave gerada. O CRC valida a digitação no momento da recuperação (`RecoveryKeyFactory.java:135-149`), não no momento de guardar.
- Para **mostrar** a key depois é preciso digitar a senha atual (`RecoveryKeyCreationController.java:117-136`; `strings.properties:559-560`); para **redefinir** a senha, basta a recovery key validada (`recoverykey_reset_password.fxml:36-44`; `RecoveryKeyResetPasswordController.java:117-124`). O reset por recovery key usa a mesma validação de força/confirmação, mas não o checkbox de "perda de acesso" que a troca normal exige.
- Antes de reescrever a masterkey, o ficheiro antigo é movido atomicamente para um backup com sufixo de ID (`ChangePasswordController.java:87-93`; `RecoveryKeyFactory.java:86-100`). Também há backup automático após desbloqueio bem-sucedido (`MasterkeyFileLoadingStrategy.java:82-91`).
- Recuperação de `vault.cryptomator`/masterkey perdidos exige um onboarding com afirmações lidas e entendidas ("todos os ficheiros sincronizados", "tem a recovery key e sabe se usou configurações avançadas") (`recoverykey_onboarding.fxml:70-84`; `RecoveryKeyOnboardingController.java:88-91`; `strings.properties:609-626`). O parâmetro "shortening threshold" deve coincidir com o original (`strings.properties:626`; `recoverykey_expert_settings.fxml:61-62`).
- Privacidade em logs: a exceção de decoding deliberadamente **não inclui as palavras** porque o texto vai para log e para a janela de erro copiável (`WordEncoder.java:87-90`).

### 6. 2FA

Não encontrado no clone: não há TOTP/HOTP, FIDO2, PIN ou biometria na app desktop (a pesquisa por `totp|hotp|2fa|biometric|fido` em `src/main/java` não encontrou implementação). O que existe é integração com o keychain do SO (`strings.properties:331`) e fluxos de dispositivo do Cryptomator Hub, que não são segundo factor local.

### 7. Coerção/duress

Não encontrado no clone: não há cofre oculto, PIN de duress, modo viagem, acesso de emergência com atraso, nem negação plausível. A única noção de "ocultar" é `preferences.general.startHidden=Hide window when starting Cryptomator` (`strings.properties:321`), que é cosmética, não security. Para o ArcaMea, isto é uma lacuna a desenhar, não uma lição a copiar.

### 8. Estados de erro

- Senha errada: shake + `selectAll()` (`MasterkeyFileLoadingStrategy.java:165-167`), sem contador de tentativas nem bloqueio encontrado no clone.
- KDF fraco/manipulado: mensagem dedicada para parâmetros scrypt não suportados — "the masterkey file may be damaged or manipulated. Restore it from a backup or reset the password using your recovery key" (`strings.properties:170-171`; `UnlockWorkflow.java:194-201`; `ChangePasswordController.java:100-103`).
- Montagem/WebDAV/FUSE: mensagens específicas para montagem customizada, ponto em uso, diretório não vazio, extensão FSKit desligada e reinício necessário (`strings.properties:157-169`; `UnlockWorkflow.java:102-115`, `:172-192`). `vault_options_mount.fxml`/`MountOptionsController.java:176-190` permitem *custom mount flags* e desativam "read-only" ao ativá-las ("to prevent invalid states"); a ligação com a documentação externa está em `VolumePreferencesController.java:25`, `:155-157`.
- Sync/conflito: a UI **não tem estado de conflito de sync**; em vez disso, HDL health e migração exigem confirmação de que tudo está sincronizado em todos os dispositivos (`strings.properties:247`, `:272-275`), partindo do princípio de que um erro do provider é erro do utilizador. Health check classifica severidade Good/Info/Warning/Critical e estado de reparação Fixable/Not fixable/Fixing/Fixed/Fix failed, com exportação de relatório (`strings.properties:283-320`), e avisa "not all problems can be fixed" e "only a backup can help".
- Migração de esquema é irreversível e a app exige checkbox "I have read and understood" com avisos explícitos: versões antigas não abrem o cofre, todos os dispositivos devem suportar a versão, tudo sincronizado (`strings.properties:243-248`; `health_start.fxml:61,68` para o padrão análogo). Se o sistema de ficheiros não suporta nomes/caminhos longos, a migração nem começa (`strings.properties:257-266`; `MigrationRunController.java:139-150`). Senha errada durante migração devolve ao estado `NEEDS_MIGRATION` com shake (`MigrationRunController.java:135-139`).
- Janela de erro genérica: código de erro, detalhes copiáveis, pesquisa em base de dados online **com pedido de permissão** e abertura de discussão com template preenchido (`ErrorController.java:37-49`, `:131-169`). Isto é um bom padrão de "reportar sem fazer dump automático de dados".

### 9. Higiene visível

- `SecurePasswordField` guarda `char[]`, não `String`; desativa copy/cut por design (`SecurePasswordField.java:36-41`, `:73-79`), expõe o conteúdo como `Passphrase` sem cópia (`:198-210`), e `wipe()` preenche com espaços (`:243-254`); atalho `Shortcut+Backspace` limpa o campo (`:48`, `:104-110`). `queryAccessibleAttribute(TEXT)` devolve `null` (`:81-86`) — boa higiene, má acessibilidade.
- O campo de recovery key, por contraste, é copiável para clipboard sem aviso nem expiração (`RecoveryKeyDisplayController.java:70-78`); o mesmo vale para detalhes de erro (`ErrorController.java:131-139`). Não há proteção contra screenshot encontrada no clone.
- "Forget Password" apaga explicitamente a senha guardada no keychain (`strings.properties:135-138`; `PassphraseEntryController.java:170-175`).
- Bloqueio por inatividade existe, mas **desligado por omissão**: `DEFAULT_AUTOLOCK_WHEN_IDLE = false`, `DEFAULT_AUTOLOCK_IDLE_SECONDS = 1800` (`common/settings/VaultSettings.java:39-40`); o `AutoLocker` verifica uma vez por minuto (`common/vaults/AutoLocker.java:29-59`) e a UI expõe "Lock when idle for [N] minutes" (`vault_options_general.fxml:29-35`; `strings.properties:517-519`). Para um cliente hostil, o default é o elo fraco.

### 10. Controlos não-código

- README afirma autocontenção de metadados e "Authenticated encryption ... to recognize changed ciphertext before decryption", wiping de dados sensíveis e ligação à arquitetura de segurança externa (`README.md:60-77`). Não há `SECURITY.md` nem política de divulgação no clone; os contactos em `.github/ISSUE_TEMPLATE/config.yml:1-8` são fórum e manual.
- O CHANGELOG é um registo público de falhas e correções: manipulação de vault config no Hub, HTTP não encriptado por omissão, caminho arbitrário de masterkey, plugin directory, fuga de caminhos cleartext para logs (`CHANGELOG.md:159-161`, `:199`, `:70`). Isto é documentação viva de sobrevivência a longo prazo.
- Builds reproduzíveis: **não encontrados no clone**. Existe workflow de release (`.github/workflows/RELEASE.md`, `.github/workflows/*.yml`) e verificação de dependências (`.github/workflows/dependency-check.yml`), mas sem prova de reprodutibilidade.

### 11. Decisões concretas para o ArcaMea

| Decisão | Adotar / Rejeitar | Justificação |
|---|---|---|
| Validar a palavra-passe de backup em tempo real com CRC + assinatura, distinguindo "inválida" de "pertence a outro cofre" | **Adotar** | `RecoveryKeyValidateController.java:123-171` evita que o utilizador gaste 44 palavras num erro de digitação ou tente recuperar com a chave errada; é barato e local (não depende do servidor hostil). |
| Exigir confirmação de leitura da frase de recuperação (marcar/introduzir 2–3 palavras) antes de fechar o assistente | **Adotar (com moderação)** | Cryptomator mostra e avança sem qualquer verificação (`CreateNewVaultRecoveryKeyController.java:24-27`); um teste curto, com CRC, apanha "esqueci de guardar" sem friction de 44 palavras. |
| Força da senha como aviso *não-bloqueante* + mínimo duro + ícones de Caps Lock/caracteres especiais | **Adotar** | `PasswordStrengthUtil.java:36-46` e `NiceSecurePasswordField.java:38-58`; zxcvbn é heurística que envelhece mal em 10–20 anos, enquanto o mínimo é regra estável. |
| Shake + seleção do campo como único feedback de "senha errada" | **Adotar com acréscimo** | O gesto é discreto (`MasterkeyFileLoadingStrategy.java:165-167`), mas é invisível para leitores de ecrã; o ArcaMea deve acrescentar texto curto e acessível sem revelar qual dos factores falhou. |
| Default de "remember password"/keychain ligado quando há segredo guardado | **Rejeitar** | `PassphraseEntryController.java:82-87` pré-carrega a senha; com host hostil isto remove o gesto do utilizador. No ArcaMea, guardar credencial deve ser opt-in explícito por sessão. |
| Copiar a frase de backup para a clipboard sem aviso | **Rejeitar** | `RecoveryKeyDisplayController.java:70-78`; num host hostil a clipboard é uma fuga. Preferir vizualização única + impressão, com aviso e expiração controlada. |
| Defaults de inatividade e de "não gerar recuperação" | **Rejeitar** | `VaultSettings.java:39-40` e `strings.properties:86-88`: "não vou perder a senha" e bloqueio desligado otimizam conveniência, não sobrevivência a 20 anos. |

### 12. Grau de evidência

Código (controladores/FXML/strings) para quase tudo; docs/CHANGELOG para CVEs, arquitetura e canais de suporte; inferência apenas na avaliação de risco para o ArcaMea. Ausências (2FA, duress, screenshot, builds reproduzíveis, SECURITY.md) foram verificadas por pesquisa nos ficheiros do clone.

---

## age

### 1. Superfícies UI encontradas

Não há UI gráfica no clone: a interface é CLI (`cmd/age/age.go`, `cmd/age-keygen/keygen.go`, `cmd/age-inspect/inspect.go`), documentada em `doc/age.1.ronn`/`.html` e `README.md`. A interação com plugins usa uma "TUI" de terminal (`cmd/age/tui.go`, `plugin/tui.go`, `plugin/client.go:321-355`). O plugin YubiKey em si (**age-plugin-yubikey**) não está no clone — apenas referenciado em `README.md:31` e na lista de stanzas clássicas `cmd/age/pqc.go:145`.

### 2. Onboarding e criação da senha/passphrase

- `age-keygen` gera por omissão um par híbrido ML-KEM-768 + X25519 (`cmd/age-keygen/keygen.go:20-31`, `:70`, `:134-151`), escreve a chave privada com `O_EXCL` e `0600`, e recusa sobrescrever (`keygen.go:110-122`). Avisa se o ficheiro de saída for legível por todos (`keygen.go:127-129`). A chave pública vai para stderr quando a saída não é terminal (`keygen.go:153-155`).
- Com `-p`, o prompt diz literalmente "leave empty to autogenerate a secure one" (`cmd/age/age.go:338-341`); se o utilizador deixar vazio, age gera 10 palavras BIP39 concatenadas com `-` e **imprime a frase apenas no terminal** (`age.go:345-353`; `cmd/age/wordlist.go:17-23`), com a regra explícita de que essa frase deve chegar só ao utilizador (`cmd/age/tui.go:7-17`). Se o utilizador digitar, há confirmação com segundo prompt e erro "passphrases didn't match" (`age.go:355-361`).
- Não há barra de entropia: a entropia é estrutural (10 palavras de 2048 ≈ 110 bits) e a auto-geração é o default sugerido pelo prompt.

### 3. Preenchimento e proteção anti-phishing

- Não existe origem, domínio ou preenchimento automático. A proteção é a **explicititude**: o destinatário é uma chave completa `age1...` passa com `-r`/`-R` (`README.md:167-206`), e erros de sintaxe apontam número de linha em ficheiros de recipients (`parse.go:98-128`). Comandos incompatíveis são rejeitados com dicas ("did you mean to use -i/--identity...?") (`cmd/age/age.go:184-220`).
- Aviso de duplicados em recipients, ficheiros de recipients e identidades (`age.go:223-230`) reduz erro por repetição acidental.
- Detalhe notável: um argumento que pareça uma chave privada usada como recipient **não é ecoado** na mensagem de erro ("unknown recipient type") (`parse.go:131-143`). É o mesmo cuidado de não vazar segredo em log que o Cryptomator tem em `WordEncoder.java:89`.

### 4. Geração de senhas e avisos de fraqueza/reutilização

- O aviso mais relevante para 10–20 anos é o de criptografia pós-quântica: `AGE_PQC_REQUIRED` (com valores `YES`, `ALLOW_ONLY_DECRYPT`, `ALLOW_INSECURE`) e `AGE_PQC_WARNINGS` (`VERBOSE`, `SILENCE_I_KNOW_ITS_NOT_SAFE`) (`cmd/age/pqc.go:24-43`). Por omissão, age **aceita** destinatários clássicos mas avisa; o aviso diz que o ficheiro poderá ser decryptado por um computador quântico futuro e lista o tipo (ECC/RSA), com URL (`pqc.go:68-115`, `:191-232`). O README é ainda mais direto: chaves X25519 antigas podem tornar-se retroativamente decryptáveis e é preciso gerar novas chaves e **re-encriptar ficheiros** (`README.md:239-257`).
- `age-inspect` permite ver tipos de recipient e estado pós-quântico sem decryptar (`cmd/age-inspect/inspect.go:92-120`; `README.md:308-325`) — um "health check" de criptografia sem exposição de conteúdo.
- Aviso de metadados: usar chaves SSH embute uma tag de chave pública no ficheiro, permitindo rastrear ficheiros encriptados para essa chave; além disso não são pós-quânticas (`README.md:289-306`). Stanzas reconocidas como clássicas incluem `piv-p256` (YubiKey/Secure Enclave), `tpm-ecc`, `gpg-v1` (`internal/inspect/inspect.go:32-49`), enquanto FIDO2 PRF via plugin é classificada como simétrica/PQ (`internal/inspect/inspect.go:51-60`).

### 5. Recuperação e backup

- Não há frase de recuperação nem UI de backup. A frase gerada é mostrada uma vez no terminal (`age.go:345-353`); a chave privada pode ser guardada como ficheiro encriptado por passphrase (`README.md:271-285`), cuja leitura pede "Enter passphrase for identity file" (`README.md:284`). Não há verificação de que o utilizador guardou a frase nem impressão integrada.
- `age-keygen -y` converte identidade em recipients (`keygen.go:36-38`, `:96-108`). Isto permite reconstruir o que encriptar depois de perder a chave pública, mas não recupera a privada.

### 6. 2FA

Não há TOTP/HOTP nativo. O suporte a tokens PIV (YubiKey) é via plugin externo (`README.md:31`), com pedidos de valores secretos ao cliente através do protocolo de plugin (`plugin/client.go:321-355`) e TUI que pode pedir PIN/seleção e avisar sobre falhas (`plugin/tui.go:16-70`). Não há UI de enrollment no clone. Existem stanzas FIDO2 em `internal/inspect/inspect.go:56-57`, mas apenas para classificação de metadados, não para enrollment. Para o ArcaMea: FIDO2 "obrigatório" exige desenhar enrollment/recuperação — age não fornece esse procedimento.

### 7. Coerção/duress

Não encontrado no clone (sem cofres ocultos, PIN de duress, modo viagem, negação plausível ou acesso de emergência com atraso).

### 8. Estados de erro

- Convenção clara: tudo o que vai para stderr tem prefixo `age:`, sem maiúscula inicial e sem ponto final; só a frase auto-gerada vai para o terminal; prompts são apagados depois (`cmd/age/tui.go:7-17`). Erros adicionam sempre a linha "report unexpected or unhelpful errors at https://filippo.io/age/report" (`tui.go:37-61`).
- Formatos corruptos: deteção específica de ficheiros estragados por redireção PowerShell, com dica "consider using -o or -a to encrypt files in PowerShell" (`cmd/age/age.go:456-467`, `:500-507`). Erro de cabeçalho inválido é reportado pelo parser (`internal/format` via `age.go:517-523`); chaves de recipient desconhecidas não são ecoadas (`parse.go:142`).
- Erros de uso com "hints" acionáveis: `-d` com `-r` → "did you mean to use -i/--identity?" (`age.go:195-201`); ficheiro passphrase-encrypted com `-i` → "remove all -i/-j flags" (`age.go:464-469`); ficheiro não-passphrase sem `-i` → "specify identities" (`age.go:534-537`); plugin ausente → "you might want to install the ... plugin" (`age.go:437-443`, `:527-533`).
- Proteções de saída: recusa escrever binário no terminal sem `-a` ou `-o -` (`age.go:301-315`), e recusa input == output, incluindo symlinks/hardlinks (`age.go:276-284`). Falha de autenticação do payload: "file may be corrupted or tampered with" (`internal/stream/stream.go:152`).
- Senha errada em ficheiro de identidade encriptado é traduzida de "no identity matched any of the recipients" para "incorrect passphrase", porque só existe uma identidade possível na CLI (`cmd/age/encrypted_keys.go:41-49`). Limites de KDF: `workFactor=18` ao encriptar (`scrypt.go:46`), `maxWorkFactor=22` (~15 s) ao decryptar, com erro explícito "scrypt work factor too large" (`scrypt.go:125-144`, `:179-186`) — defesa contra ficheiro hostil que força trabalho excessivo.

### 9. Higiene visível

- Nenhum segredo é escrito em stdout; prompts usam terminal e são apagados (`tui.go:7-17`); ficheiro de chave privada `0600` com `O_EXCL` (`keygen.go:110-122`). Não há clipboard, nem bloqueio de screenshot, nem bloqueio por inatividade (o processo é efémero).

### 10. Controlos não-código

- Documentação externa em `getsops`-like sites: man pages locais `doc/age.1.ronn` e spec pública `age-encryption.org/v1` (`README.md:16`, `:170-172`).
- Verificação de binários por **Sigsum** (log append-only transparente) com chaves e comandos publicados (`SIGSUM.md:1-19`), com plano de passar a artefactos reproduzíveis localmente (`SIGSUM.md:42-43`). Reprodução completa não está implementada no clone.
- Canal de report de erros "unexpected or unhelpful" embutido em todas as mensagens (`tui.go:39`, `:59`). Política de vulnerabilidades separada não encontrada no clone.

### 11. Decisões concretas para o ArcaMea

| Decisão | Adotar / Rejeitar | Justificação |
|---|---|---|
| Auto-gerar a senha-mestre de backup com palavras e mostrar uma única vez, com confirmação apenas quando o utilizador digita a sua própria frase | **Adotar** | `cmd/age/age.go:338-361`:ó多种 menos erro humano do que pedir ao utilizador que invente e confirme uma frase fraca; a confirmação dupla continua disponível. |
| Separar rigorosamente "prompt/segredo → terminal", "erro → stderr com prefixo e hints", e incluir URL de report | **Adotar** | `cmd/age/tui.go:7-17`, `:37-61`; evita que segredos entrem em logs pipes e dá ao utilizador um caminho de escalação. |
| Aviso de "criptografia que envelhece mal" com data de validade e lista de algoritmos | **Adotar** | `cmd/age/pqc.go:191-232` e `README.md:239-257`; num sistema de 10–20 anos, avisar hoje é mais barato do que migrar ciphertext depois. |
| Interpretar chaves/hardware como factor único e tratar "FIDO2 obrigatório" como decisão de produto fechada | **Rejeitar** | Em age, PIV/YubiKey é ECC clássico e avisado (`internal/inspect/inspect.go:32-49`), e não há enrollment/recuperação no clone. Torná-lo obrigatório sem procedimento humano de recuperação criaria lockout. |
| Permitir que um ficheiro hostil escolha o custo do KDF | **Rejeitar** | `scrypt.go:125-144`, `:179-186` mostram limite explícito (22); o ArcaMea deve ter limite análogo e mensagem clara, especialmente com cliente hostil. |

### 12. Grau de evidência

Código (CLI, TUI, parser, scrypt, inspect) e docs locais (README, SIGSUM, man pages). Nenhuma inferência sobre o plugin YubiKey interno: o binário não está no clone.

---

## sops

### 1. Superfícies UI encontradas

CLI apenas: `cmd/sops/main.go` (flag parsing, modos encrypt/decrypt/rotate/edit), `cmd/sops/edit.go`, `cmd/sops/rotate.go`, `cmd/sops/common/common.go`, subcomandos `updatekeys`, `filestatus`, `groups`, `publish`, `exec`, `keyservice`. Configuração declarativa em `.sops.yaml` e `config/config.go`; auditoria em `audit/audit.go` + `audit/schema.sql`; exemplos com metadata visível em `example.ini:20-31`. Documentação local só `docs/release.md`; o manual de utilização está externo (`README.rst:15-18`).

### 2. Onboarding e criação da "senha-mestre"

- Não há senha-mestre nem barra de entropia: sops gera uma **data key** e encripta-a para uma ou mais master keys definidas em `creation_rules` (`.sops.yaml:1-5`; `cmd/sops/encrypt.go:66-72`). A "onboarding" é configurar regras e confiar nas chaves KMS/PGP/age indicadas.
- Para edição, o ficheiro é aberto num `EDITOR` (`SOPS_EDITOR`, `EDITOR`, ou `vim/nano/vi`), com erro explicativo se nenhum existir (`cmd/sops/edit.go:315-344`). O ficheiro temporário é `0600` e apagado no final (`edit.go:120-137`).
- Não há aviso de reutilização de chaves, nem UI de confirmação de perda de chave encontrada no clone.

### 3. Preenchimento e proteção anti-phishing

- Não há domínio nem auto-fill; a identidade é o caminho do ficheiro e as impressões digitais das chaves na metadata (`example.ini:20-31`).
- A proteção é fail-closed: se um ficheiro não existe, sops recusa operações de alteração de chaves com erro explícito "cannot add or remove keys on non-existent file ..., use `--kms` e `--pgp` instead" (`cmd/sops/main.go:1915-1922`); se a árvore editada não tiver master keys, o editor abre outra vez com "No master keys were provided, so sops can't encrypt the file" (`edit.go:291-295`).
- Flags de chaves são explícitas e simétricas (`--add-age`, `--rm-age`, etc., `main.go:1179-1183`, `:1806-1810`) — nenhuma mutação silenciosa.

### 4. Geração de senhas e avisos de fraqueza/reutilização

Não aplicável: sops não gera senhas de utilizador. O mecanismo de "força" é o número e tipo de master keys, incluindo **Shamir** com limiar configurável (`--shamir-secret-sharing-threshold`, `main.go:602-603`, `:1010-1011`, `:1867-1868`; `config/config.go:189`). `groups delete` impede remover um grupo que torne o limiar impossível (`cmd/sops/subcommand/groups/delete.go:41-43`).

### 5. Recuperação e backup

- Não há recuperação sem chave: `rotate` precisa de decryptar com as chaves atuais antes de gerar nova data key e reencriptar (`cmd/sops/rotate.go:26-82`). Se as chaves se perderem, o ficheiro é irrecuperável; nenhum fluxo de "recovery key" existe no clone.
- `updatekeys` mostra um **diff legível** de grupos e do limiar Shamir e pede confirmação interativa `y/n` (`cmd/sops/subcommand/updatekeys/updatekeys.go:62-100`; formatação em `common.go:467-476`). Isto é o padrão a copiar para comunicação de rekey no ArcaMea.
- Auditoria: eventos `DecryptEvent`, `EncryptEvent`, `RotateEvent` com nome de utilizador e ficheiro (`audit/audit.go:93-106`, `:136-170`), backend PostgreSQL configurado em `/etc/sops/audit.yaml` (`audit.go:59-68`). Se o backend falha ao arrancar, o processo termina (`audit.go:41-56`); se falha ao inserir, `log.Fatal` (`audit.go:148-165`). Auditoria é, portanto, fail-closed — com custo de disponibilidade.

### 6. 2FA

Não encontrado no clone: nenhum TOTP/HOTP/FIDO2/biometria. As chaves são KMS/PGP/age externas; a sua proteção (incluindo 2FA) fica fora do código.

### 7. Coerção/duress

Não encontrado no clone: nenhum cofre oculto, PIN de duress, modo viagem, atraso de emergência ou negação plausível. A auditoria centralizada é o único mecanismo que cria responsabilização pós-facto, e nem isso protege contra coerção no momento.

### 8. Estados de erro

- Códigos de saída distintos e documentados (`cmd/sops/codes/codes.go:5-32`): `MacMismatch=51`, `MacNotFound=52`, `CannotChangeKeysFromNonExistentFile=49`, `FileHasNotBeenModified=200`, `NoEditorFound=201`, etc. Isto permite a automação distinguir "dados alterados" de "erro de config".
- Integridade: antes de usar o data key, sops decrypta e compara o MAC; mensagem explícita "MAC mismatch. File has %s, computed %s" (`cmd/sops/common/common.go:85-107`). A flag `--ignore-mac` existe (`main.go:811-813`, `:1369-1371`) e é uma válvula de escape perigosa.
- Loop de edição: se a sintaxe estiver inválida, se a metadata for inválida ou se não houver master keys, a app mostra o erro, pede "Press enter to return to the editor, or Ctrl+C to exit." e repete (`edit.go:226-296`) — não descarta trabalho do utilizador.
- `filestatus` só reporta "encrypted" se houver `Version` **e** `MessageAuthenticationCode` (`cmd/sops/subcommand/filestatus/filestatus.go:36-64`): um ficheiro com metadata partida é tratado como não encriptado.
- Histórico de falhas corrigidas: temp file com permissões erradas, opções de seleção que impediam encriptação em binary store, valores sensíveis em mensagens de erro DotEnv/exec-env (`CHANGELOG.md:306-312`); vulnerabilidade timing em Shamir (`CHANGELOG.md:467-472`); erro de MAC calculado erradamente para sequências com comentários (`CHANGELOG.md:15-17`). São provas de que falhas "pequenas" de UX/CLI podem ser security bugs.

### 9. Higiene visível

- `0600` no ficheiro temporário (`edit.go:134-137`), limpeza com `RemoveAll` (`edit.go:122-126`), sinais SIGINT/SIGTERM tratados para limpar (`edit.go:141-161`).
- Metadados são visíveis por design (`example.ini:20-31`: fingerprints, created_at, lastmodified, unencrypted_suffix, `mac` cifrado); o modo `--show-master-keys` mostra a metadata no editor (`main.go:1365-1367`; `edit.go:168-172`, `:258-272`). A visibilidade é uma ferramenta de diagnóstico, não um segredo.
- Não há clipboard, screenshot blocking ou auto-lock no clone.

### 10. Controlos não-código

- Divulgação privada de vulnerabilidades via GitHub Security Advisory (`README.rst:20-23`); projeto sob CNCFandbox com governação pública (`README.rst:31-35`).
- Release com tag assinada, binários, pacotes, SBOMs e GHReleaser (`docs/release.md:9-17`, `:58-75`); artefactos reproduzíveis não são afirmados no clone.
- Auditoria obrigatória opcional por config `/etc/sops/audit.yaml` (`audit.go:59-68`) e política de falha fechada; CHANGELOG público com security fixes (`CHANGELOG.md:306-312`, `:467-472`).

### 11. Decisões concretas para o ArcaMea

| Decisão | Adotar / Rejeitar | Justificação |
|---|---|---|
| Mostrar diff de alteração de chaves/limiar e exigir `y/n` antes de rekey | **Adotar** | `updatekeys.go:83-100`: torna a rotação compreensível para 1–10 administradores e evita "rotação silenciosa" que invalida dispositivos. |
| Erros de integridade com código estável e mensagem com valores observados/calculados | **Adotar** | `common.go:99-105` e `codes.go:19-20`: permite suporte e scripts sem revelar conteúdo. |
| Auditoria de eventos de desencriptação/rotação com falha fechada quando o backend está configurado | **Adotar** | `audit.go:41-56`, `:148-165`: para 10–20 anos, poder provar quem rodou uma chave vale mais do que disponibilidade total. |
| Validação do editor em loop, preservando o ficheiro temporário até o utilizador aceitar | **Adotar** | `edit.go:251-295`: não perder trabalho do utilizador ao introduzir erros de sintaxe. |
| Expor uma flag tipo `--ignore-mac` ao utilizador final | **Rejeitar** | `main.go:811-813`: num cliente zero-knowledge, "ignorar integridade" é um atalho para cementar dados corrompidos; no máximo, ficar atrás de modo de recuperação documentado e com aviso forte. |
| Depender apenas de chaves externas sem procedimento de recuperação local | **Rejeitar** | `rotate.go:26-82`: sops não recupera nada sem as chaves atuais; o ArcaMea já prevê recovery key própria e deve mantê-la obrigatória na rotação. |

### 12. Grau de evidência

Código (CLI, common, audit, config) e docs locais (README.rst, CHANGELOG, release). Ausências verificadas por pesquisa nos ficheiros do clone; a documentação de utilização está fora do clone.

---

## Quadro comparativo e síntese para o ArcaMea

| Dimensão | Cryptomator | age | sops | Recomendação ArcaMea |
|---|---|---|---|---|
| Segredo de recuperação | 44 palavras com CRC16, visíveis uma única vez, copy/print (`RecoveryKeyFactory.java:64-74`; `recoverykey_display.fxml:22-40`) | Frase de 10 palavras auto-gerada, visível só no terminal (`age.go:338-353`) | Nenhum; depende das master keys (`rotate.go:26-82`) | Frase de backup gerada localmente, apresentação única, verificação curta obrigatória, sem clipboard por default |
| Verificação antes de aceitar | CRC + assinatura da config, 3 estados (`RecoveryKeyValidateController.java:123-171`) | Só confirmação se o utilizador digitar (`age.go:355-361`) | MAC fail-closed (`common.go:85-107`) | Adotar os três estados + MAC; nunca aceitar uma chave "parecida" |
| Feedback de erro | Shake visual, sem texto (`MasterkeyFileLoadingStrategy.java:165-167`) | `error:` + `hint:` + URL de report (`tui.go:37-61`) | Códigos de saída estáveis (`codes.go:5-32`) | Texto acessível + código estável, sem dizer qual factor falhou |
| Rotação / rekey | Backup atômico do masterkey, migração irreversível com checkbox (`ChangePasswordController.java:87-93`; `strings.properties:243-248`) | Re-encriptação explícita exigida para chaves clássicas (`README.md:239-257`) | Diff + `y/n` antes de atualizar chaves (`updatekeys.go:83-100`) | Diff legível, confirmação, backup atômico e aviso de dispositivos incompatíveis |
| Sync/conflito | Não modelado; aviso repetido de "garanta que está tudo sincronizado" (`strings.properties:247`, `:273`) | Não aplicável (ficheiro) | Não modelado; MAC deteta alteração | Mostrar estado de sync e bloquear rotação/migração enquanto pendente |
| Duress/negação plausível | Ausente | Ausente | Ausente | Decisão de produto em aberto: implementar cofre oculto ou PIN de duress; não herdar nada destes projetos |
| Clipboard/screenshot | Recovery key copiável, sem proteção de screenshot | Nenhuma clipboard; segredo só no terminal | Nenhuma | Copiar segmentos com aviso e expiração; bloquear screenshot nas vistas de segredo; assumir host hostil |
| 2FA | Nenhuma | Plugin YubiKey externo; PIV é ECC clássico | Nenhuma nativa | FIDO2 opcional com enrollment e recuperação documentados; obrigatório só com procedimento humano testado |
| Sobrevivência 10–20 anos | CHANGELOG de CVEs + docs externos; sem SECURITY.md no clone (`CHANGELOG.md:159-161`; `.github/ISSUE_TEMPLATE/config.yml:1-8`) | Sigsum transparency log (`SIGSUM.md:1-19`) + aviso PQC | Auditoria PostgreSQL fail-closed + SBOM em release (`audit.go:41-56`; `docs/release.md:9-17`) | Publicar formato, procedimentos de recuperação, política de divulgação e registo de versões/chaves; incentivar verificação de artefactos |

**Foco final — onde a UI pode trair a criptografia:** (i) pré-carregar senha do keychain sem gesto (`PassphraseEntryController.java:82-87`); (ii) recuperar sem verificar que a chave pertence ao cofre (o Cryptomator faz bem em `RecoveryKeyValidateController.java:123-137`; o ArcaMea não pode omitir); (iii) copiar segredo para clipboard num host hostil (`RecoveryKeyDisplayController.java:70-78`); (iv) migration/rekey sem dizer que é irreversível e que outros dispositivos ficam de fora (`strings.properties:243-248`); (v) tratar aviso de sync como "culpa do utilizador" em vez de estado bloqueante; (vi) depender de procedimentos não documentados — age e sops mostram que avisos de "algoritmo envelhece" e auditoria falha-fechada são mais duráveis do que qualquer widget.

Linha de evidência: **código e ficheiros de UI/strings verificados nos três clones; docs/CHANGELOG locais para decisões de política; inferência apenas nas recomendações finais para o ArcaMea.**
