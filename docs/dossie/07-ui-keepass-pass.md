# Dossiê — UI e fatores humanos na família KeePass/pass

Escopo: decisões de interface e controlos **não-código** que reduzem erro do utilizador ou mitigam coerção, nos cinco clones locais. Não repetir a análise criptográfica de `02-keepass-pass.md`: aqui a pergunta é *o que o utilizador vê, confirma e entende*. Todas as citações são `caminho:linha` verificáveis no clone; quando um mecanismo não existe no clone, isso é dito explicitamente.

Ponto de partida do ArcaMea: host/SO/cliente hostis, 1–10 utilizadores, 10–20 anos de vida. O risco não é apenas "a cripto ser fraca", é a UI **pedir a chave errada, ao site errado, sem gesto humano verificável**, ou o procedimento humano não sobreviver a uma mudança de telemóvel, de chave GPG ou de administrador.

---

## 1. KeePassXC (`_ref/keepassxc`)

### 1.1 Superfícies UI encontradas

- Assistente de criação: `src/gui/wizard/NewDatabaseWizard.cpp:38-40` (metadados → encriptação → credenciais), com `initializePage()` a criar a BD e a definir KDF/chave por omissão em `src/gui/wizard/NewDatabaseWizard.cpp:85-96`.
- Páginas do assistente: `src/gui/wizard/NewDatabaseWizardPageEncryption.cpp:21-29`, `src/gui/wizard/NewDatabaseWizardPageDatabaseKey.cpp:21-28`. Subtítulo da página de KDF: "Here you can adjust the database encryption settings. Don't worry, you can change them later…" (`src/gui/wizard/NewDatabaseWizardPageEncryption.cpp:26-28`).
- Widgets de KDF/chave: `src/gui/dbsettings/DatabaseSettingsWidgetEncryption.cpp`, `src/gui/dbsettings/DatabaseSettingsWidgetDatabaseKey.cpp`, `src/gui/databasekey/PasswordEditWidget.cpp`.
- Gerador: `src/gui/PasswordGeneratorWidget.cpp` + `.ui`; barra de qualidade: `src/gui/PasswordWidget.cpp`, `src/core/PasswordHealth.cpp`.
- Definições de segurança: `src/gui/ApplicationSettingsWidgetSecurity.ui`, `src/gui/ApplicationSettingsWidget.cpp`; área de transferência: `src/gui/Clipboard.cpp`.
- Conflitos/recuperação: `src/gui/DatabaseWidget.cpp`, `src/gui/MergeDialog.cpp`, `src/gui/DatabaseOpenWidget.cpp`, `src/gui/MainWindow.cpp`.
- Browser nativo (pedido de acesso): `src/browser/BrowserAccessControlDialog.cpp` + `.ui`, `src/browser/BrowserService.cpp`; manual local `docs/topics/BrowserIntegration.adoc`.
- 2FA/TOTP: `src/gui/TotpSetupDialog.cpp` + `.ui`, `src/gui/TotpDialog.cpp`.

### 1.2 Onboarding e criação da senha-mestre

- A chave é explicitamente composta: password primária + opções escondidas por um botão "Add additional protection…" (ficheiro-chave, YubiKey) em `src/gui/dbsettings/DatabaseSettingsWidgetDatabaseKey.cpp:37-42,47-60`. Isto é bom: o utilizador descobre factores adicionais sem ser forçado a eles.
- **Aviso de senha vazia**: diálogo "WARNING! You have not set a password…" com botão por omissão *Cancel* (`src/gui/dbsettings/DatabaseSettingsWidgetDatabaseKey.cpp:149-166`).
- **Qualidade mínima configurável**: `Security_DatabasePasswordMinimumQuality`, por omissão `0` (não bloqueia), em `src/core/Config.cpp:167`; se a qualidade for inferior ao mínimo, recusa com "Weak password" (`src/gui/dbsettings/DatabaseSettingsWidgetDatabaseKey.cpp:171-181`). Abaixo de `Good` mostra aviso "Continue with weak pass | Cancel", também com *Cancel* por omissão (`:183-196`).
- Confirmação por repetição em `src/gui/databasekey/PasswordEditWidget.cpp:80-82,108-116`; reset explícito dos campos em cancelamento (`:31-33`). A barcode de entropia tem tooltips "Poor/Weak/Good/Excellent" e usa valor numérico de entropy de `PasswordHealth` (`src/gui/PasswordWidget.cpp:275-325`). O campo da repetição **oculta** o botão de visibilidade e o gerador (`src/gui/PasswordWidget.cpp:155-162`) e mostra cor vermelha/amarela enquanto difere do original (`:200-225`). Indicador de Caps Lock com tooltip e *setUserInputProtection* no foco (`src/gui/PasswordWidget.cpp:81-86,227-240,252-273`).
- A entropia é estimada por zxcvbn, com extrapolação linear acima de 256 caracteres (`src/core/PasswordHealth.cpp:35-45`), escala `<=0 / <40 / <75 / <100` (`:99-111`). O texto "Password entropy is N bits" só aparece para senhas fracas (`:51-66`).
- **KDF com benchmark automático**: para BD nova, `initialize()` corre `benchmarkTransformRounds()` (`src/gui/dbsettings/DatabaseSettingsWidgetEncryption.cpp:162-167`); o botão rotula-se "Benchmark 1 s delay" com base em `Kdf::DEFAULT_ENCRYPTION_TIME` (`:69-72`); o slider mostra o tempo legível e o valor é guardado em custom data (`:281-291`, `:415-418`).
- **Avisos de parâmetros fracos/fortes demais** (modo avançado): Argon2 com rounds > 10000 → "may take hours, days, or even longer to open"; AES-KDF com rounds < 100000 → "will not be protected from brute force attacks"; em ambos, botão por omissão é *Cancel* (`src/gui/dbsettings/DatabaseSettingsWidgetEncryption.cpp:299-328`). Falha de retransformação → "KDF unchanged" (`:351-356`).
- Defaults escondem complexidade: KDBX 4 marcado "(recommended)", cipher AES256, KDF Argon2D, aba básica por omissão (`:62-72`, `:103-133`). Argon2**d** (não id) é o default neste clone — decisão criptográfica, mas a UI não explica a diferença ao utilizador.

### 1.3 Preenchimento e proteção anti-phishing

- O pedido de acesso do browser mostra a origem **sem userinfo, path, query e fragmento**: `url.toDisplayString(QUrl::RemoveUserInfo | QUrl::RemovePath | QUrl::RemoveQuery | QUrl::RemoveFragment)` com tooltip do URL completo (`src/browser/BrowserAccessControlDialog.cpp:56-64`); texto "%1 is requesting access to the following entries" (`src/browser/BrowserAccessControlDialog.ui:18-28`).
- **Gesto exigido**, mas com atalhos arriscados: todas as linhas vêm pré-selecionadas, o botão *Allow Selected* tem foco e é default (`:68-82`, `.ui:87-103`); `cellDoubleClicked` chama `accept()` — um duplo clique na tabela autoriza a selecção corrente (`src/browser/BrowserAccessControlDialog.cpp:35-43`). O checkbox "Remember" vem **desmarcado** (`:65-66`) e o tooltip é "Remember access to checked entries" (`.ui:74-83`). Há botão explícito para desactivar entry por site (`:98-136`).
- **Matching parcial de domínio**: prioridade 100 exata, 90 sem query, 85 directório-pai, 80/70 FQDN, e **60/50 quando o host do site termina com o host da entry** (`src/browser/BrowserService.cpp:1339-1407`, em especial `:1391-1397`). O wildcard e a comparação de scheme/port são configuráveis e dependentes do grupo (`src/browser/BrowserService.cpp:1556-1602`). Para o ArcaMea, isto é exactamente o "domínio parcial" que trai a criptografia: `evil-banco.example` pode herdar prioridade de `banco.example`.
- A extensão usa `saveDomainOnly: true` por omissão (`_ref/keepassxc-browser/keepassxc-browser/background/page.js:35`) e o KeePassXC guarda URL da entry no pedido (`src/browser/BrowserService.cpp:859`). O popup do extension mostra o estado (desligado / não associado / bloqueado / pronto com contagem de credenciais) no manual `docs/topics/BrowserIntegration.adoc:68-76`; o pedido de confirmação aparece "may appear" (`:83-90`) — ou seja, **não é garantido** para todas as aberturas.

### 1.4 Gerador e avisos

- Gerador com dois modos (password e passphrase/Diceware), listas de palavras do sistema + utilizador e aviso visual quando a lista é mais pequena que o recomendado (`src/gui/PasswordGeneratorWidget.cpp:95-121`; string em `src/gui/PasswordGeneratorWidget.ui:959`).
- Entropy numérica e barra colorida: "Entropy: %1 bit", "Password Quality: Poor/Weak/Good/Excellent", "Characters: %1" (`src/gui/PasswordGeneratorWidget.cpp:277-327`); regenerate/copy/apply com atalhos (`:44-67`, `:329-340`).
- Reutilização e expiração **não** são avisadas ao gerar, mas sim no health check: penalização de 15 pontos por reutilização, teto em 74 ("Don't allow re-used passwords to be considered good") e expiração com penalização de 2/dia (`src/core/PasswordHealth.cpp:119-200`). A UI do relatório usa estas classes (`src/gui/reports/ReportsPageHealthcheck.cpp`).
- Auto-geração de senha para novas entradas é opcional: "Auto-generate password for new entries" em `src/gui/ApplicationSettingsWidgetGeneral.ui:555` — é uma decisão de default conservadora face a preenchimento automático.

### 1.5 Recuperação e backup

- Não há "código de recuperação" nem "emergency sheet" gerado pela aplicação: **não encontrado no clone** (`docs/` e `src/gui/` não contêm tal fluxo). O que existe é histórico por entrada e restauro (`docs/topics/DatabaseOperations.adoc:241-244`), backup automático antes de gravar (`src/gui/ApplicationSettingsWidgetGeneral.ui:365`, `:431`) e "Save Database Backup" (`src/gui/DatabaseWidget.cpp:2655-2695`).
- O assistente incentiva a guardar a chave em local seguro apenas via educação geral; não há verificação de que o utilizador anotou a senha-mestre — **não encontrado no clone**.
- Gravação: "Backup database file before saving", "Temporary file moved into place", "Directly write to database file (dangerous)" em `src/gui/ApplicationSettingsWidgetGeneral.ui:365,504,509`; após 3 falhas com escrita atómica, pergunta "Disable safe saves?" e desactiva a protecção se o utilizador aceitar (`src/gui/DatabaseWidget.cpp:2482-2544`). Isto troca integridade por disponibilidade com um único clique — para o ArcaMea devia exigir confirmação reforçada e nunca ser oferecido automaticamente.

### 1.6 2FA

- TOTP por entrada: diálogo "Setup TOTP", campo Base32, presets RFC6238/Steam, algoritmo, passo e dígitos configuráveis (`src/gui/TotpSetupDialog.ui:14,26,44,63,90,103,113,156,166,192`), validação "Invalid TOTP Secret" (`src/gui/TotpSetupDialog.cpp:53-60`), remoção com confirmação (`:78-79`). Não há teste obrigatório de código antes de guardar no clone — não encontrado.
- Quick Unlock (Touch ID / Windows Hello / Polkit) é um desbloqueio local rápido e **não** é 2FA: opção em `src/gui/ApplicationSettingsWidgetSecurity.ui:169-171`; se falhar, mostra "Failed to authenticate with Quick Unlock" (`src/gui/DatabaseOpenWidget.cpp:424-434`) e há botão de reset com Escape (`:124-126`, `:650-660`).
- Códigos de backup / desvio de relógio: **não encontrado no clone** para o KeePassXC (o TOTP é local à entrada e não há enrollment de servidor).

### 1.7 Coerção / duress

- **Nenhuma funcionalidade de duress encontrada no clone**: pesquisa por `duress`, `hidden vault`, `travel mode`, `emergency access`, `plausible deniable` em `src/`, `docs/` e ficheiros de UI não produz resultados. O que existe é apenas *quick unlock* biométrico, que **facilita** a abertura sob coacção, e negação plausível informal (ficheiros KDBX separados, sem suporte na UI). Para o ArcaMea: ausência confirmada, não inferência de mercado.

### 1.8 Estados de erro

- Ficheiro modificado externamente: "The database file … was modified externally. Do you want to load the changes?" (`src/gui/DatabaseWidget.cpp:2167-2184`). Se há alterações locais, diálogo com quatro opções: *Merge all changes / Ignore the changes on disk until save / Discard unsaved changes / Cancel* (`:2261-2285`), variando para *Overwrite the changes on disk* quando disparado por save (`:2275-2283`). O diálogo de merge é **modal** e mostra tabela de alterações com Grupo/Título/UUID/Tipo/Detalhes (`src/gui/MergeDialog.cpp:35-46,69-123,152-181`); se o resultado diferir do prévio, só escreve `qWarning` (`:183-190`) — o utilizador não é avisado.
- Se o ficheiro no disco não abre com as credenciais correntes: "Database file on disk cannot be unlocked with current credentials. Enter new credentials and/or present hardware key to continue." (`src/gui/DatabaseWidget.cpp:2328-2331`).
- Sync remoto: barra de progresso "Downloading… / Syncing… / Uploading…" e mensagem "Remote sync '%1' failed:\n%2" com erro do remote (`src/gui/DatabaseWidget.cpp:1153-1190,1220-1231`).
- Falha de gravação: "Writing the database failed: %1" (`src/gui/DatabaseWidget.cpp:2539-2544`); falha de backup: "Failed to save backup database: %1" (`:2688-2691`); KDF inalterado: `:351-356`.
- Sessão expirada: não há sessão servidor; o equivalente é bloqueio por inactividade, config `Security_LockDatabaseIdle=true`/900 s (`src/core/Config.cpp:151-153`). Biometria falhada: ver §1.6.

### 1.9 Higiene visível

- Área de transferência: `Clear clipboard after` + `Clipboard clear seconds` com default **ligado, 10 s** (`src/gui/ApplicationSettingsWidgetSecurity.ui:64-117`; `src/core/Config.cpp:146-147`). `Clipboard::setText` aplica dicas ao MIME para excluir do histórico: `x-kde-passwordManagerHint=secret` (Unix), `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory=0`, `CanUploadToCloudClipboard=0` (Windows), tipo concealado no macOS (`src/gui/Clipboard.cpp:47-72`). A limpeza só apaga se o conteúdo actual for ainda o que a app copiou (`src/gui/Clipboard.cpp:94-120`), e a UI mostra "Clearing the clipboard in N second(s)…" (`:131-136`).
- Bloqueio: inactividade 900 s por omissão, bloqueio ao bloquear ecrã ligado por omissão, minimizar **desligado** por omissão (`src/core/Config.cpp:151-154`). Opções "Lock databases when session is locked or lid is closed", "when switching user", "after minimizing the window" em `src/gui/ApplicationSettingsWidgetSecurity.ui:176-198`.
- Screenshot: menu "Allow Screen Capture", visível apenas onde a plataforma suporta bloqueio (`src/gui/MainWindow.cpp:270`); `m_allowScreenCapture = false` por omissão (`src/gui/MainWindow.h:203`), logo **bloqueio por omissão**; falha ao bloquear gera aviso global (`src/gui/MainWindow.cpp:1690-1710`).
- Memória: há higiene em código (documentada em `02-keepass-pass.md`); na UI, o visível é *setUserInputProtection* no foco de campos de password (`src/gui/PasswordWidget.cpp:234-236`).
- Conveniência com risco: "Use placeholder for empty password fields", "Hide passwords when editing them", "Hide passwords in the entry preview panel", "Hide TOTP/notes in preview panel" (`src/gui/ApplicationSettingsWidgetSecurity.ui:206-236`) — defaults consultáveis em `src/core/Config.cpp:143-147`.

### 1.10 Controlos não-código

- `SECURITY.md` com canal privado (GitHub Security Advisory, Matrix privado, email team@keepassxc.org), pedido explícito para **não** usar canais públicos, política de CVE com prazo de 30 dias e exemplos/contratexemplos do que é vulnerabilidade (`SECURITY.md:1-18,20-39`). É o mais completo dos cinco clones.
- Canais de suporte públicos no README e política de contribuição com revisão e branch estável/testado (`README.md:8-9,57`; `.github/CONTRIBUTING.md:59-63,105-109`).
- Auditoria independente, modelo de ameaças publicado e builds reproduzíveis: **não encontrado no clone** (sem `docs/threat-model`, sem menção a `reproducible` ou `audit` em README/docs/SECURITY). Notar que a ausência no clone não prova ausência no projecto upstream.

### 1.11 Decisões para o ArcaMea

1. **Adotar — benchmark de KDF com tempo alvo e avisos com botão de cancelamento por omissão.** O padrão de `DatabaseSettingsWidgetEncryption.cpp:69-72,299-328` dá ao utilizador um número compreensível ("1 s") e bloqueia valores perigosos sem os proibir. No ArcaMea, o alvo deve ser calibrado no *dispositivo mais fraco* da frota de 1–10 utilizadores, não no servidor.
2. **Adotar — barredora de qualidade com entropy explícita + penalty por reutilização/expiração** (`PasswordHealth.cpp:119-200`). A gerar senha-mestre de backup, o ArcaMea deve mostrar bits e recusar reutilização, não apenas uma cor.
3. **Adotar — origem completa no pedido de acesso, com esquema e porta visíveis** (`BrowserAccessControlDialog.cpp:60-64`), mas **rejeitar** o matching por sufixo de host (`BrowserService.cpp:1391-1397`): num cliente hostil, "termina com" é insuficiente. Exigir registo exato (esquema+host+porta) e confirmação por entry.
4. **Rejeitar — `cellDoubleClicked → accept()` e selecção total por omissão** (`BrowserAccessControlDialog.cpp:35-43,80-82`): um duplo clique involuntário torna-se autorização. No ArcaMea, cada entry deve exigir um gesto distincto e o botão de aprovar não pode ser o default.
5. **Rejeitar — degradação automática para "unsafe saves" com um clique** (`DatabaseWidget.cpp:2524-2536`). Num sistema de 10–20 anos, perder atomicidade para resolver um lock temporário de sync é aceitar corrupção silenciosa. Exigir procedimento explícito e registo de auditoria.
6. **Adotar — bloqueio por omissão de screenshot e limpeza de clipboard com dica anti-histórico** (`MainWindow.h:203`; `Clipboard.cpp:58-66`), reforçado no ArcaMea com aviso persistente de que o SO hostil pode ignorar ambos.

Grau de evidência para esta secção: código e docs locais; a inexistência de duress/auditoria é "não encontrado no clone".

---

## 2. keepassxc-browser (`_ref/keepassxc-browser`)

### 2.1 Superfícies UI encontradas

- Popup: `keepassxc-browser/popups/popup.html`, `popup.js`, `popup_login.html`; banner de guardar credenciais: `content/banner.js`; ícones no campo: `content/icon.js`, `content/username-field.js`.
- Autocomplete: `content/autocomplete.js`, `content/credential-autocomplete.js`, `content/totp-autocomplete.js`.
- Menus contextuais: `background/init.js:3-10,99-105`.
- Opções e emparelhamento: `options/options.html`, `options/options.js`, `_locales/en/messages.json`.

### 2.2 Onboarding e criação da senha-mestre

Não aplicável: a extensão não cria base de dados nem senha-mestre. O onboarding é o **emparelhamento**: popup "KeePassXC-Browser has not been configured. Click the connect button to pair with KeePassXC." (`_locales/en/messages.json:533` para o estado associado; `popup.html:60-67` para o botão Connect), com tooltip "Connect current active database to KeePassXC-Browser." (`messages.json:18`). O manual diz: escolher nome único e clicar "Save and allow access", com aviso de que **reutilizar o nome sobrescreve a ligação anterior** (`_ref/keepassxc/docs/topics/BrowserIntegration.adoc:54-61`). Não há UI de entropy/confirmação de senha — o segredo é o talismã na app desktop.

### 2.3 Preenchimento e proteção anti-phishing

- Defaults **seguros**: `autoFillSingleEntry: false`, `autoFillRelevantCredential: false`, `autoFillAndSend: false`, `autoSubmit: false`, `autoReconnect: false`; mas `autoRetrieveCredentials: true` e `saveDomainOnly: true` (`background/page.js:8-48`). Ou seja: as credenciais são **buscadas automaticamente** no carregamento da página, mas o preenchimento exige gesto.
- Gesto: `CredentialAutocomplete.click()` e `itemClick()` ignoram eventos com `!e.isTrusted` (`content/credential-autocomplete.js:4-21`); a lista só aparece quando o utilizador clica/no campo ou use teclas reais (`content/autocomplete.js:254-318`). A excepção é `autoFillSingleEntry`, que chama `fillFromAutofill()` sem clique (`content/keepassxc-browser.js:506-515`) — desligado por omissão, mas é exactamente o "auto-fill sem gesto" que o ArcaMea deve proibir ou tornar opt-in explícito por entry.
- **Quantas sugestões**: todas as credenciais devolvidas para o domínio, sem limite numérico no código; apenas o título é truncado a 50 caracteres (`content/autocomplete.js:3`, `content/keepassxc-browser.js:402-424,440-481`). Cada item mostra grupo/título/utilizador e marca entries expiradas (`keepassxc-browser.js:411-413`, `autocomplete.js:183-219`). O ícone da toolbar mostra a **contagem** de credenciais encontradas (`_ref/keepassxc/docs/topics/BrowserIntegration.adoc:73`).
- Origem: a extensão usa `document.location.origin` ou `href` conforme `saveDomainOnly` (`content/keepassxc-browser.js:147-150`) e o form action para matching (`keepassxc-browser.js:173-191`). O utilizador vê a origem sobretudo no diálogo **do KeePassXC** (§1.3), não dentro da lista de sugestões da extensão — a lista mostra título/grupo/login, não o URL da entry. Isto é uma falha de anti-phishing: o utilizador escolhe pelo nome, não pelo destino.
- "Always allow": o mecanismo é *Site Preferences* — `addToSitePreferences()` escreve `url`, `ignore`, `allowIframes`, `usernameOnly` etc (`content/keepassxc-browser.js:29-71`); no banner, "Don't ask again for this site" (`messages.json:653`) e `popup.html:135-141` oferecem "Allow Cross-Origin iframes for the site", com aviso explícito "Use at your own risk" (`messages.json:1329`; `options.html:912-915`). Os *redirects* permitidos até o banner desaparecer são configuráveis (1–11) (`options.html:367-371`; `messages.json:885`). O botão "Remember" do pedido de acesso está descrito em §1.3.

### 2.4 Gerador e avisos

- Gerador no browser: menu contextual "Show password generator" (`background/init.js:8`) e ícones junto a campos (`page.js:47`, `usePasswordGeneratorIcons` default false). A geração usa o gerador do KeePassXC quando a app desktop está ligada; não há cálculo de entropia independente na extensão — **não encontrado no clone** (o `content/pwgen.js` apenas interpela a app).
- Aviso de fraqueza/reutilização: não encontrado na extensão; o `banner.js` avisa apenas sobre erro ao guardar, grupo por omissão não encontrado e referências inválidas (`content/banner.js:216,373-391`).

### 2.5 Recuperação e backup

Não há visualização única nem códigos de recuperação na extensão; o emparelhamento pode ser refeito pelo botão Connect/Reconnect (`popup.html:60-84`). O identificador de ligação é mostrado em texto — "has been configured using the identifier: $1" (`messages.json:533,537`) — e a key aparece na tabela "Connected Databases" (`options.html:645-686`; `messages.json:1145,1169`). O utilizador vê um nome/identificador, **não uma explicação do que a chave pública protege**; o manual apenas fala em "unique name" (`BrowserIntegration.adoc:56-61`).

### 2.6 2FA

A extensão suporta preenchimento de TOTP por entry (`content/totp-autocomplete.js`, `content/totp-field.js`) e filtra a lista de TOTP pelos UUIDs com credenciais (`content/keepassxc-browser.js:790-814`). Não há enrollment/QR/códigos de backup na extensão; estes ficam no KeePassXC (§1.6). "Hide TOTP icons without credentials" é default true (`background/page.js:31`).

### 2.7 Coerção / duress

**Não encontrado no clone**: não há modo viagem, PIN de duress, entrada de emergência nem vault oculto. Pior: o popup oferece "lock database" a qualquer momento (`popup.html:26-31`) e `autoReconnect` (experimental, "Use at your own risk", `messages.json:821`) pode religar sem gesto fresco — conveniência que reduz o valor de um bloqueio sob coacção.

### 2.8 Estados de erro

- Estados do popup: "has not been configured", "has been disconnected from KeePassXC", "has not yet connected but configured using identifier", erro com `<code>` e botão Reload, base de dados não aberta com botão Reopen (`popup.html:60-124`; `popup.js:25-53`).
- Detecção de iframe cross-origin dispara banner com acção explícita (`popup.html:135-141`; `messages.json` `popupIframeDetected`).
- O campo de password é limpo quando a app é bloqueada: `kpxc.clearAllFromPage()` esvazia credenciais, fecha autocomplete e notifica o background (`content/keepassxc-browser.js:73-87`), com reatribuição ao desbloquear (`:113-141`). As credenciais em abas inactivas são limpas após `clearCredentialsTimeout` (10 s por omissão) (`background/tabs.js:180-193`; `background/page.js:21`).
- Não há estado de "conflito de merge" na extensão (o merge é feito no desktop); não há rollback nem modo offline próprio — sem ligação, o ícone muda para desligado (`BrowserIntegration.adoc:70-73`).

### 2.9 Higiene visível

- Eventos sintéticos são rejeitados em vários pontos: `e.isTrusted` em `content/ui.js:310-324`, `content/autocomplete.js:260,318,382`, `content/credential-autocomplete.js:5,19`. Os wrappers usam `attachShadow({mode:'closed'})` e `style.all='unset'` para resistir a CSS da página hostil (`content/ui.js:216-227,342-349`; `content/autocomplete.js:93-122`).
- O observador de opacidade limpa tudo se a página tentar esconder a UI (`content/ui.js:261-278`). Notificações auto-desaparecem em 5 s (`content/ui.js:233-236`).
- Não há indicador de tempo de clipboard na extensão; o KeePassXC trata disso (§1.9). Não há aviso de screenshot na extensão — **não encontrado no clone**.

### 2.10 Controlos não-código

- Permissões declaradas no README: `http://*/*`, `https://*/*` "To allow using KeePassXC-Browser on all websites" (`README.md:40-41`) — o utilizador concede acesso universal; o modelo de confiança depende do native messaging e do diálogo da app.
- `.github/CONTRIBUTING.md`, issue templates e CHANGELOG presentes. Política de divulgação de vulnerabilidades, auditoria e builds reproduzíveis: **não encontrado no clone** (o repositório não tem `SECURITY.md`).

### 2.11 Decisões para o ArcaMea

1. **Adotar — `e.isTrusted` em todo o preenchimento** (`credential-autocomplete.js:5,19`): num cliente/web hostil, evento sintético não pode ser aceite como consentimento.
2. **Adotar — rejeição explícita de iframes cross-origin com aviso no pedido** (`messages.json:1329`), aplicando a mesma regra ao WebApp do ArcaMea: nenhuma credencial para um frame de origem diferente sem confirmação na origem superior.
3. **Rejeitar — preenchimento automático de entry única (`autoFillSingleEntry`)** (`keepassxc-browser.js:513-515`), mesmo desligado por omissão: com 1–10 utilizadores e dados de 10–20 anos, a entry única costuma ser a mais antiga e a mais valiosa.
4. **Adotar — contagem de credenciais no ícone** (`BrowserIntegration.adoc:73`) como sinal de "quantas entradas este site vai ver", mas **rejeitar** a lista sem URL de destino visível (`autocomplete.js:183-219`): o ArcaMea deve mostrar `esquema://host:porta` da entry em cada sugestão.
5. **Rejeitar — emparelhamento por nome reutilizável** (`BrowserIntegration.adoc:61`): no ArcaMea, identificador de par de chaves deve ser imutável e ligado ao dispositivo, com confirmação na app nativa e nunca substituível por digitar o mesmo nome.

Grau de evidência para esta secção: código, ficheiros de UI/localização e manual local.

---

## 3. KeePassDX (`_ref/keepassdx`)

### 3.1 Superfícies UI encontradas

- `activities/dialogs/SetMainCredentialDialogFragment.kt` (senha-mestre, keyfile, hardware key), `activities/dialogs/CheckDatabaseCredentialDialogFragment.kt`, `activities/dialogs/DatabaseChangedDialogFragment.kt`.
- `biometric/DeviceUnlockFragment.kt` + `DeviceUnlockManager.kt`, `settings/DeviceUnlockSettingsActivity.kt`.
- `view/PasswordEditView.kt`, `password/PasswordEntropy.kt`, `activities/fragments/PasswordGeneratorFragment.kt`, `database/action/BenchmarkKdfRunnable.kt`.
- `services/ClipboardEntryNotificationService.kt`, `utils/AppUtil.kt` (`FLAG_SECURE`), `res/values/strings.xml`, `res/values/donottranslate.xml`.

### 3.2 Onboarding e criação da senha-mestre

- Fragmento de credencial principal com checkbox de password, campo de repetição, keyfile e hardware key; erros de validação são **por campo**: "Passwords do not match", "No key file selected", "No hardware key selected", "No credentials disallowed", driver em falta (`activities/dialogs/SetMainCredentialDialogFragment.kt:138-150`).
- Avisos de confirmação: senha vazia → "Continue without password unlocking protection?" (`:277-289`); nenhuma chave → "Continue without encryption key?" (`:292-305`); keyfile vazia/grande → explicação + "Remove this data anyway?" (`:307-335`). Strings em `res/values/strings.xml:383-394`.
- **Entropia destaque**: `PasswordEditView` mostra barra colorida e texto "Entropy: %1$s bit", "Entropy: High", "Entropy: Calculate…" (`view/PasswordEditView.kt:81-127`; `strings.xml:704-706`); o estimador usa nbvcxz com `setMinimumEntropy(80.0)` e classifica RISKY/VERY_GUESSABLE/SOMEWHAT_GUESSABLE/SAFELY_UNGUESSABLE/VERY_UNGUESSABLE (`password/PasswordEntropy.kt:43-63,73-104`). Acima de 128 caracteres marca automaticamente "VERY_UNGUESSABLE" (`:82,102-104`) — atalho que pode dar falsa confiança a uma senha longa e repetitiva.
- KDF configurável com explicações em texto ("Additional encryption rounds provide higher protection… but can really slow down loading and saving", "Amount of memory…", "Degree of parallelism…") e botão "Set number of processors" (`strings.xml:350-357`); benchmark explícito "Calculate for %1$s s" / "Benchmarking…" (`:513-514`). Erros de parâmetros são comunicados por **ajuste automático**: `"Transformation rounds" too high. Setting to %1$s.` / memory / parallelism (`strings.xml:185-187`) e, ao abrir, "KDF iteration too high.", "KDF memory usage too high." (`:179-181`). Isto evita o bloqueio fatal, mas esconde uma alteração de parâmetros.

### 3.3 Preenchimento e proteção anti-phishing

- Autofill com *dataset* de entradas; associação entry↔app/domínio guardada em preferências (`util/autofill/AutofillMatcher.kt:30-49,131-163`). Limite de 10 datasets por origem para evitar crashes em Android antigo (`AutofillMatcher.kt:54,135-157`).
- **Sinal anti-phishing notável**: `AutofillPublisherChangedException` — "The publisher of '<id>' changed since an entry was first matched with this app" (`util/autofill/AutofillMatcher.kt:37-47`), e a verificação é repetida antes de guardar uma nova associação (`:140-145`). É o único mecanismo dos cinco clones que detecta explicitamente a mudança de *signer* de uma app.
- Aviso equivalente para passkeys: "A privileged app acts as a gateway to retrieve the origin of an authentication. Ensure its legitimacy…" e orientação para não adicionar assinatura de browser à entry mas à lista de apps privilegiadas (`strings.xml:446,450`).
- Blocklists de app e domínio para autofill (`strings.xml:613-618`); "Restart the app containing the form to activate the blocking." (`:618`).
- Não há exigência de clique por entry no código de autofill lido: o preenchimento é proposto pelo sistema Android após selecção do dataset (gesto do SO). No ArcaMea, isto não deve ser considerado consentimento criptográfico.

### 3.4 Gerador e avisos

- Gerador com conjuntos de caracteres e validação de restrições; erros por Toast: "No characters included", "Length too short for selected criteria", "Failed to generate a password satisfying the constraints. Try to increase the length." (`strings.xml:150-162`; `ui/dialogs/PasswordGeneratorDialogFragment.kt:93-110`). **Não há** aviso de reutilização nem de senha fraca no gerador — apenas entropia na edição de entry (§3.2).
- O gerador de passphrase usa lista de palavras (`password/PassphraseGenerator.kt`); strings de educação: "Create a strong password… easily define it according to the criteria of the form" (`strings.xml:650-651`).

### 3.5 Recuperação e backup

- Não há códigos de recuperação nem verificação de anotação da senha-mestre: **não encontrado no clone**. A educação diz "Backup your database file in a safe place after each change." (`strings.xml:660-661`) — procedimento humano, não verificado pela app.
- Aviso de perda por lock automático: "Remember to validate your entry and save your database. If an automatic lock is activated and you forget you were making a modification, you risk losing your data." (`strings.xml:653`) — excelente exemplo de aviso que liga UI a consequência de dados.
- Conflito de ficheiro: `DatabaseChangedDialogFragment` mostra data/tamanho antigo → novo e texto "Merge the data, overwrite the external modifications by saving the database or reload it with the latest changes." (`activities/dialogs/DatabaseChangedDialogFragment.kt:44-68`; `strings.xml:395-399`). Modo só-leitura restringe a "Please reload the database with the latest changes." (`:396-397`, `:54-60`). Aviso de reload: "Reloading the database will delete the locally modified data." (`strings.xml:398`).

### 3.6 2FA

- TOTP/HOTP gerido na entry, com string de aviso quando o tipo existente já não é reconhecido pelo formulário: "The existing OTP type is not recognized by this form, and its validation may no longer correctly generate the token." (`strings.xml:205`). Não há enrollment, QR, teste de código nem códigos de backup no clone — **não encontrado no clone**.
- Passkeys com noção de "privileged app" e assinatura (§3.3); não há UI de desvio de relógio.

### 3.7 Coerção / duress

**Não encontrado no clone**: nenhum vault oculto, PIN de duress, modo viagem, acesso de emergência com atraso ou negação plausível. O inverso preocupa: o "Auto-open prompt" (`strings.xml:496-497`) e o quick unlock biométrico reduzem o atrito de abrir sob coacção.
- A mitigação humana existente é o aviso ao ligar biometria: "WARNING: You still need to remember your vault main credential" (`strings.xml:420-421`) e o aviso de KeyStore: "Depending on the native API implementation… Check the compatibility and security of the KeyStore with the manufacturer…" (`:506`). São bons avisos de *não delegar confiança cega no SO*, exactamente o problema do ArcaMea com SO hostil.

### 3.8 Estados de erro

- Biometria: `DeviceUnlockFragment` mapeia modos `BIOMETRIC_UNAVAILABLE`, `BIOMETRIC_SECURITY_UPDATE_REQUIRED`, not configured, KeyManager indisponível, `WAIT_CREDENTIAL`, `STORE_CREDENTIAL`, `EXTRACT_CREDENTIAL` (`biometric/DeviceUnlockFragment.kt:154-170,234-305`). Falha de reconhecimento → "Could not recognize device unlock print"; erro de chave → "Cannot read the device unlock key. Please delete it and repeat the unlock recognition procedure." (`strings.xml:425-428`; `DeviceUnlockFragment.kt:326-347`). No modo `WAIT_CREDENTIAL`, o botão diz "Type in the password, and then click this button." (`strings.xml:429`; `DeviceUnlockFragment.kt:279-289`) — fallback explícito para a credencial principal.
- **Detalhe de UX relevante**: `setConfirmationRequired(false)` no `BiometricPrompt` (`DeviceUnlockFragment.kt:198-210`): o scan basta; não é pedido um segundo gesto de confirmação. Em contexto de duress isso é uma desvantagem.
- Sessão expirada: "Timeout — Idle time before locking the database" (`strings.xml:36-37`); screen-off lock (`:481-482`).
- Merge/conflito: ver §3.5; erros de KDF em §3.2; erros de leitura/escrita em `strings.xml:176-198` ("No memory to load your entire database.", "Unable to create database file.", "Unable to create database with this password and keyfile.").

### 3.9 Higiene visível

- Clipboard: "Clipboard timeout — Duration of storage in the clipboard (if supported by your device)" (`strings.xml:47-48`), default **20000 ms** (`res/values/donottranslate.xml:132`); aviso explícito "If automatic deletion of clipboard fails, delete its history manually." (`strings.xml:479`). "Clipboard trust — Allow copying the entry password and protected fields to the clipboard" com aviso "The clipboard is shared by all apps… other software may recover it." (`:538-540`), e first-time toggle por omissão **true** (`donottranslate.xml:352`).
- Screenshot: "Screenshot mode — Allow third party apps to record or take screenshots of the app" (`strings.xml:631-632`), default **false** (`donottranslate.xml:79`) e `setScreenshotMode` aplica/remove `FLAG_SECURE` (`utils/AppUtil.kt:419-432`), com banner visual quando activo (`strings.xml:717`).
- Bloqueio por inactividade, ecrã desligado e botão "Back" (`:36-37,481-486`); aviso de notificação: sem permissão, "the database open in the background will not be visible if another application is in the foreground" (`:402`).
- Memória: `setUserInputProtection` não é citado no clone mobile; não encontrado.

### 3.10 Controlos não-código

- `CONTRIBUTING.md` presente; canais de suporte e donativos no README (`strings.xml:98,683` contém texto de donativos na app). Política de vulnerabilidades/SECURITY.md, auditoria independente e builds reproduzíveis: **não encontrado no clone**.

### 3.11 Decisões para o ArcaMea

1. **Adotar — aviso de mudança de assinante/publicador** (`AutofillMatcher.kt:37-47`): o ArcaMea deve ligar cada entry a uma identidade de cliente verificável e recusar preenchimento se essa identidade mudar, mesmo que o domínio seja igual.
2. **Adotar — avisos explícitos de que biometria não substitui a credencial principal e que o KeyStore depende do fabricante** (`strings.xml:420-421,506`). No ArcaMea, com SO hostil, biometria deve ser *desbloqueio local de convenience*, nunca factor de recuperação.
3. **Rejeitar — `setConfirmationRequired(false)`** (`DeviceUnlockFragment.kt:204`): exigir confirmação separada para operações sensíveis (exportar, autorizar novo dispositivo), mesmo após biometria.
4. **Adotar — clipboard com prazo visível + aviso de que o histórico pode sobreviver** (`strings.xml:47-48,479`; `donottranslate.xml:132`).
5. **Rejeitar — ajuste silencioso de parâmetros KDF** (`strings.xml:185-187`): no ArcaMea, qualquer alteração de Argon2id por limits de memória deve ser mostrada e confirmada, porque altera a promessa de segurança de 10–20 anos.
6. **Adotar — aviso de "modo screenshot" sempre visível quando activo** (`AppUtil.kt:424-432`; `strings.xml:717`), com contrário (bloqueio por omissão).

Grau de evidência para esta secção: código Kotlin, recursos XML e strings localizadas.

---

## 4. Android Password Store (`_ref/android-password-store`)

### 4.1 Superfícies UI encontradas

- Onboarding: `ui/onboarding/fragments/KeySelectionFragment.kt`, `CloneFragment.kt`, `WelcomeFragment.kt`; SSH: `ui/sshkeygen/*`.
- Criação/edição: `ui/crypto/PasswordCreationActivity.kt`, `ui/crypto/EditPasswordScreen.kt`, `ui/crypto/ViewPasswordScreen.kt`, `ui/dialogs/PasswordGeneratorDialogFragment.kt`, `ui/dialogs/DicewarePasswordGeneratorDialogFragment.kt`.
- Sync/Git: `ui/git/base/BaseGitActivity.kt`, `ui/git/config/*`, `ui/git/log/*`; erros em `res/values/strings.xml:321-332`.
- Clipboard: `util/services/ClipboardService.kt`, `ui/crypto/BasePGPActivity.kt`; autofill: `util/autofill/AutofillMatcher.kt`; biometria: `util/auth/BiometricAuthenticator.kt`.

### 4.2 Onboarding e criação da senha-mestre

- Não há senha-mestre: a "credencial" é a **chave GPG**. O onboarding exige selecção de chave — "Select a GPG key to initialize your store with" e "Selecting a GPG key is necessary to proceed" (`app/src/main/res/values/strings.xml:345-347,335`). Erros de `.gpg-id` são específicos e bons: "Found .gpg-id, but it contains an invalid key ID, fingerprint or user ID" e "short hex ID … is not supported" (`:315-316`).
- Clone obrigatório antes de qualquer operação: "Please clone or create a new repository below before trying to add a password or running any synchronization operation." (`:26`), "The repository must be cloned before syncing changes." (`:278`).
- SSH: UI para gerar e **mostrar a chave pública** — "Provide this public key to your Git server." (`:173`), com aviso de que o protocolo `git://` é inseguro (`:354-355`). Biometria protege o uso da chave SSH (`:191`, `util/auth/BiometricAuthenticator.kt`).
- Não há feedback de entropia para a "senha-mestre" (inexistente) nem confirmação de fingerprint de chave GPG na UI lida — **não encontrado no clone**.

### 4.3 Preenchimento e proteção anti-phishing

- Autofill associa entradas a `FormOrigin` (app ou web) e guarda hash do assinante; se mudar, lança `AutofillPublisherChangedException` (`util/autofill/AutofillMatcher.kt:37-47`). Limite de 10 sugestões (`:54,135-157`).
- Blocklists de app e domínio (`strings.xml:613-618`).
- Não há popup com origem comparável ao do browser; a origem é a do sistema Android. Não há "always allow" permanente explícito além das associações guardadas em `matchPreferences` (`AutofillMatcher.kt:30-35,131-163`) — estas persistem indefinidamente, o que é um risco de 10–20 anos.

### 4.4 Gerador e avisos

- Gerador com validação clara de restrições e erros por Toast (`ui/dialogs/PasswordGeneratorDialogFragment.kt:93-110`; `strings.xml:160-162,378`). Diceware disponível (`ui/dialogs/DicewarePasswordGeneratorDialogFragment.kt`).
- Comprimento por omissão 20 (`PasswordGeneratorDialogFragment.kt:54`). Não há entropy em bits nem aviso de reutilização no gerador — **não encontrado no clone**.

### 4.5 Recuperação e backup

- O "backup" é o repositório Git e as chaves GPG/SSH. A recuperação depende de: (a) ter a chave privada GPG noutro dispositivo, (b) saber o passphrase. A app não gera nem verifica nenhum código de recuperação — **não encontrado no clone**.
- "Remember key passphrase" / "Remember password" (`strings.xml:249,299`) guarda segredos para conveniência; não há aviso equivalente ao do KeePassDX sobre o que isso implica num dispositivo hostil — pelo menos não encontrado no clone.
- Mensagens de erro de Git são o mecanismo de recuperação: ver §4.8.

### 4.6 2FA

- TOTP em entradas (`ui/dialogs/OtpImportDialogFragment.kt`, `app/src/main/java/app/passwordstore/util/totp/`). Não há enrollment/QR/teste/códigos de backup/desvio de relógio na UI lida — **não encontrado no clone**.
- Biometria protege operações crypt/Git; `BiometricAuthenticator` mapeia lockout, timeout, hardware indisponível e cancelamento do utilizador com "Authentication failure: %s" (`util/auth/BiometricAuthenticator.kt:84-142`; `strings.xml:258,261`).

### 4.7 Coerção / duress

**Não encontrado no clone**: sem vault oculto, PIN de duress, modo viagem, acesso de emergência com atraso ou negação plausível. Há "tap here to clear clipboard" (`strings.xml:277`) — um gesto de negação rápida, mas apenas de clipboard, não de vault.

### 4.8 Estados de erro

- **Conflito de merge — o elo humano fraco**: "Merge has failed, you're in a conflicting state. TODO: Add a recovery method." (`strings.xml:324`). Esta string é uma admissão explícita de que não há recuperação na app.
- Rebase: "Pull has failed, you're in a detached head. Using 'settings > git utils', save your changes to the remote in a new branch and resolve the conflict on your computer." (`:323`); "Abort rebase and push new branch" (`:251`), "Abort and Push" (`:256`), "There was a conflict when trying to rebase. Your local %1$s branch was pushed to another branch named %2$s. Use this branch to resolve conflict on your computer" (`:331`).
- Push rejeitado: "Push was rejected by remote, run pull before pushing again. You can use Synchronize rather than pull/push as it implements both" (`:326`) — erro com remediação concreta, bom padrão.
- Erros de config: URL inválido, falta de username HTTPS/SSH, modo de autenticação inválido (`:286-290`); "Wrong passphrase"/"Wrong password" (`:291-292`); "An error occurred during a Git operation" (`:55`).
- Para o ArcaMea, isto mostra o custo de depender de Git como camada de sync: a UI herda estados (detached HEAD, rebase abortado) que o utilizador comum não sabe resolver e que podem durar anos num repositório de longa vida.

### 4.9 Higiene visível

- Clipboard: prazo configurável "Password copy timeout … 0 means forever" (`strings.xml:109-112`); `ClipboardService` limpa após timeout e, se activo, inunda o histórico com números consecutivos (`util/services/ClipboardService.kt:83-102`; `strings.xml:128-130`). A cópia usa snackbar "Copied to clipboard" (`ui/crypto/BasePGPActivity.kt:87-99`; `strings.xml:49`) e notificação "Tap here to clear clipboard" (`ClipboardService.kt:139`; `strings.xml:277`). O modo "0 = para sempre" é uma armadilha de segurança óbvia num dispositivo hostil.
- "show_password_pref_summary": "Control the visibility of the passwords once decrypted. This does not disable copying to clipboard." (`strings.xml:205`) — aviso honesto sobre o que a opção **não** faz.
- Bloqueio/inactividade: não encontrado na app (ao contrário do KeePassDX); não há aviso de screenshot — **não encontrado no clone**.

### 4.10 Controlos não-código

- `CONTRIBUTING.md` com triagem obrigatória antes de implementar (`CONTRIBUTING.md:15-17`), `CHANGELOG.md`, workflows de CodeQL em `.github/workflows/`. Política de divulgação/SECURITY.md, auditoria e builds reproduzíveis: **não encontrado no clone**.
- O protocolo de sync é documentado apenas como Git; a app recomenda `Synchronize` em vez de pull/push separados (`strings.xml:199-202,326`).

### 4.11 Decisões para o ArcaMea

1. **Adotar — mensagens de erro com remediação explícita** ("run pull before pushing again", "use Git utils… resolve on your computer") (`strings.xml:323,326`): o ArcaMea deve sempre dizer *o que fazer a seguir*, nunca só "sync failed".
2. **Rejeitar — depender de Git/rebase para resolver conflito no cliente** (`strings.xml:324` com TODO). Com 1–10 utilizadores e 10–20 anos, conflitos são certos; o ArcaMea precisa de merge semântico com escolha explícita e histórico imutável, não de um estado detached HEAD que a app não sabe recuperar.
3. **Adotar — detecção de mudança de publicador/assinante** (`AutofillMatcher.kt:37-47`) e limite de sugestões (`:54`), mas **rejeitar** associações persistentes sem revogação explícita: no ArcaMea devem expirar ou exigir reconfirmação.
4. **Rejeitar — "0 means forever" no timeout de clipboard** (`strings.xml:110`) e a opção de inundar o histórico (`:128-130`): num SO hostil, o ArcaMea deve impor um teto máximo e avisar que o histórico pode não ser apagável.
5. **Adotar — aviso de que esconder a senha não a remove do clipboard** (`strings.xml:205`): transparência sobre o que uma opção de UI não protege.

Grau de evidência para esta secção: código Kotlin, strings XML e mensagens de erro do Git.

---

## 5. password-store (`_ref/password-store`)

### 5.1 Superfícies UI encontradas

- CLI `src/password-store.sh` (sem GUI); `man/pass.1`, `README`, `INSTALL`, scripts de completção e `contrib/`.
- `pass init` / `.gpg-id`, `pass insert -m`, `pass generate`, `pass show -c`, `pass git …`. O modelo de "UI" é o terminal + man page + mensagens `die()`.

### 5.2 Onboarding e criação da senha-mestre

- `pass init gpg-id…` escreve `.gpg-id`, faz commit e **re-encripta todo o store** (`src/password-store.sh:311-356`); a mensagem "Password store initialized for …" (`:340`). Vários recipientes são suportados (`:70-109`) e `reencrypt_path` imprime "reencrypting to …" por ficheiro (`:110-140`). `man/pass.1:61-76` documenta que um `gpg-id` diferente re-encripta e que subpastas podem ter `.gpg-id` próprio.
- Não há senha-mestre: a credencial é a chave GPG e o seu passphrase, geridos fora do `pass`. Não há confirmação de fingerprint na CLI lida — **não encontrado no clone**. O único controlo extra é `PASSWORD_STORE_SIGNING_KEY`, que verifica assinaturas de `.gpg-id` com mensagens "Signature … does not exist"/"is invalid" (`src/password-store.sh:59-69,342-351`; `man/pass.1:460-465`).
- `umask 077` por omissão (`:6`) e `set -o pipefail` (`:7`) são controlos invisíveis mas importantes.

### 5.3 Preenchimento e proteção anti-phishing

- `pass show -c <path>` copia a **linha 1** por omissão, com validação "Clip location … is not a number" e "There is no password to put on the clipboard at line …" (`src/password-store.sh:358-384`).
- **Não há matching de origem, não há preenchimento em browser e não há gesto**: o utilizador escolhe o caminho por nome (`pass find`, `pass grep`) e copia manualmente. Isto é uma vantagem anti-phishing (não existe auto-fill enganável) e uma desvantagem de usabilidade (o nome do ficheiro é o único "domínio" que o utilizador vê, e pode ser errado ou antigo).
- `check_sneaky_paths` bloqueia `..` com a mensagem "You've attempted to pass a sneaky path to pass. Go home." (`src/password-store.sh:142-147`) — validação de entrada com tom humano, mas sem explicação do risco real.

### 5.4 Gerador e avisos

- `pass generate` usa `/dev/urandom`, comprimento por omissão 25, conjunto `[:punct:][:alnum:]` (`src/password-store.sh:18-21,502-530`). Validations: "pass-length … must be a number", "> zero", "Could not generate password from /dev/urandom" (`:520-521,529-530`).
- **Aviso de fraqueza/reutilização: nenhum.** Não há entropy, não há verificação de reutilização; `pass generate` por omissão **imprime a senha no terminal** em negrito/amarelo (`src/password-store.sh:546-552`; exemplo no `man/pass.1:275-280`). Isto é uma decisão de UI com consequência directa: logs de terminal, scrollback e shoulder-surfing.
- `pass generate -c` copia para clipboard com aviso "Will clear in N seconds" (`:157-183`).
- **Confirmação de sobrescrita condicionada a TTY**: `yesno()` retorna 0 (aceita) se stdin não for terminal (`src/password-store.sh:49-54`), e `pass generate`/`insert` só perguntam quando o ficheiro existe (`:444,527`). Em scripts, a sobrescrita acontece sem humano — decisão de conveniência que o ArcaMea não deve copiar.

### 5.5 Recuperação e backup

- `pass insert -m` lê várias linhas até Ctrl+D e encripta sem **retype** (`src/password-store.sh:449-452`); em modo normal, pede a senha duas vezes e falha com "Error: the entered passwords do not match." (`:453-466`). Modo `--echo` mostra a senha no ecrã (`:467-470`, documentado em `man/pass.1:109-116`).
- `pass edit` usa editor externo, recusa "Password unchanged." e permite recuperar por histórico do Git (`src/password-store.sh:475-499`).
- Backup = o directorio + Git. Re-encriptação após troca de chave é automática e verbosa (`:110-140`). Não há código de recuperação, verificação de impressão nem teste de restauro — **não encontrado no clone**. O `man/pass.1` não contém secção de recuperação/compromisso de chave (pesquisa por `compromis|recover|conflict` no manual não produz resultados).

### 5.6 2FA

Nenhuma funcionalidade 2FA no script ou no manual — **não encontrado no clone**. O `pass` assume que a chave GPG (idealmente com passphrase e token hardware) é o único factor.

### 5.7 Coerção / duress

**Não encontrado no clone**: não há vault oculto, PIN de duress, modo viagem, atraso de acesso de emergência ou negação plausível. A única acção rápida é deixar o clipboard limpar-se sozinho. O histórico Git com commits datados e assináveis (`pass.signcommits`, `man/pass.1:167-176`) é o oposto de negação plausível: deixa registo.

### 5.8 Estados de erro

- `die()` escreve só na stderr e sai com 1 (`src/password-store.sh:55-58`); não há níveis, códigos ou sugestões automáticas. Isto é transparente mas exige que o utilizador leia o manual.
- Erros de Git não são traduzidos pelo `pass`: `pass git …` passa argumentos ao `git` (`man/pass.1:167-176`), logo conflitos, rollback e non-fast-forward aparecem como mensagens cruas do Git. O manual remete para `git-push(1)` (`man/pass.1:301-338`) — outro elo humano fraco.
- Offline: o store local funciona sem rede; o sync depende inteiramente de Git. Não há estado de "sync pendente" na UI.
- Sessão expirada/biometria falhada/KDF fraco: não aplicáveis ou não encontrados no clone.

### 5.9 Higiene visível

- Clipboard: `CLIP_TIME` por omissão **45 s**, com mensagem explícita "Copied … to clipboard. Will clear in 45 seconds." (`src/password-store.sh:18,182`; `man/pass.1:246-249`). Em X11 guarda o conteúdo anterior e **restaura** após o prazo (`:170-178`); em Wayland usa `wl-copy --sensitive --foreground` com `timeout` (`:158-161`); quando não há display, falha com "No X11 or Wayland display and clipper detected" (`:179-181`).
- Não há bloqueio por inatividade, aviso de screenshot nem limpeza de memória visível — **não encontrado no clone** (o `gpg-agent` trata do cache fora do script).
- QR code opcional (`pass show -q`, `:185-203`) — útil para transferência para telemóvel sem clipboard, mas com risco de shouldersurf.

### 5.10 Controlos não-código

- `README` com dependências e link para o site/manual (`README:7-13`); `INSTALL`; `COPYING`. **Não há `SECURITY.md`, política de divulgação, modelo de ameaças, auditoria ou menção a builds reproduzíveis no clone.**
- O manual é a documentação de segurança de facto (`man/pass.1`), mas é descritiva, não orientadora: não explica como responder a chave comprometida, nem como verificar integridade de `.gpg-id` além da opção opcional de assinatura.

### 5.11 Decisões para o ArcaMea

1. **Adotar — não imprimir segredos no ecrã por omissão**; o `pass generate` prints (`src/password-store.sh:551`) deve ser invertido: copiar com prazo e/show explícito. No ArcaMea, o terminal/host é hostil.
2. **Adotar — restauração do clipboard anterior + prazo curto e visível** (`src/password-store.sh:157-183`), mas **rejeitar** o default de 45 s: reduzir para ~10 s e proibir "forever".
3. **Adotar — confirmação de sobrescrita por entry** (`:444,527`), mas **rejeitar** `yesno()` que aceita quando não há TTY (`:49-54`): no ArcaMea, ausência de humano = negação, nunca consentimento.
4. **Adotar — `.gpg-id` por subdirectório e re-encriptação visível** (`:110-140`, `man/pass.1:70-76`) como antecedente do Shamir 2-de-3: mudar o conjunto de recipientes é uma operação explícita, auditável e com mensagem por registo.
5. **Rejeitar — "die() genérico" e sync cru via Git** (`:55-58`, `man/pass.1:167-176`): o ArcaMea precisa de códigos de erro estáveis para 10–20 anos de clientes e de mensagens que digam a acção correctiva, não só a falha.

Grau de evidência para esta secção: código shell, manual e README locais.

---

## Tabela comparativa final

| Dimensão | KeePassXC | keepassxc-browser | KeePassDX | Android Password Store | password-store | ArcaMea (recomendação consolidated) |
|---|---|---|---|---|---|---|
| Senha-mestre / credencial | Repetição + quality + avisos (`DatabaseSettingsWidgetDatabaseKey.cpp:149-197`) | Nenhuma; emparelhamento (`BrowserIntegration.adoc:54-61`) | Repetição por campo + avisos de vazio/keyfile (`SetMainCredentialDialogFragment.kt:138-150,277-335`) | Chave GPG obrigatória, `.gpg-id` validado (`strings.xml:315-347`) | `pass init` + re-encriptação (`password-store.sh:311-356`) | Entropy em bits + confirmação + códigos de backup verificados no onboarding |
| KDF / feedback | Slider 1 s, benchmark, avisos (`:62-72,299-328`) | N/A | Texto explicativo + benchmark, ajuste silencioso (`strings.xml:350-357,185-187`) | N/A | N/A | Argon2id com alvo no cliente mais fraco; nunca ajuste silencioso |
| Origem / anti-phishing | URL sem userinfo/path no diálogo; matching por sufixo (`BrowserAccessControlDialog.cpp:60-64`; `BrowserService.cpp:1391`) | Lista por nome; `isTrusted`; auto-fill opt-in (`credential-autocomplete.js:4-21`; `page.js:11-15`) | Publisher-change exception (`AutofillMatcher.kt:37-47`) | Publisher-change exception; 10 sugestões (`AutofillMatcher.kt:54`) | Sem origem, escolha por nome | Esquema+host+porta exactos na sugestão; gesto do utilizador por entry |
| Gerador | Entropy + Diceware + aviso de lista curta (`PasswordGeneratorWidget.cpp:277-327`) | Via app desktop | Entropy nbvcxz mín. 80 bits (`PasswordEntropy.kt:49`) | Validação de restrições, sem bits (`strings.xml:160-162`) | `/dev/urandom`, prints no ecrã (`password-store.sh:529-551`) | Gerador com bits, reutilização bloqueada, nunca print |
| Recuperação | Histórico + backup; sem código (`DatabaseOperations.adoc:241-244`) | Re-par; identificador visível (`popup.html:60-84`) | Aviso "backup after each change" (`strings.xml:660-661`) | Git + chaves; conflito sem recovery (`strings.xml:324`) | Git + `.gpg-id`; sem guia de compromisso | Shamir 2-de-3 com verificação de cada parte e teste de restauro |
| Higiene | Clipboard 10 s + MIME hints, lock 900 s, screenshot bloqueado (`Config.cpp:146-154`; `Clipboard.cpp:58-66`) | `isTrusted`, shadow DOM, 10 s (`ui.js:310-324`; `page.js:21`) | Clipboard 20 s, FLAG_SECURE por omissão (`donottranslate.xml:79,132`) | Clipboard com flood opcional, 0=forever (`strings.xml:109-130`) | Clipboard 45 s com restauro (`password-store.sh:18,170-182`) | Teto rígido de clipboard, bloqueio curto, screenshot proibido no cliente |
| Duress | **Não encontrado** | **Não encontrado** | **Não encontrado** | **Não encontrado** | **Não encontrado** | Definir explicitamente: vault oculto + PIN de duress + atraso/notificação |
| Erros / conflito | 4 opções de merge, modal com tabela, "disable safe saves" (`DatabaseWidget.cpp:2261-2285`) | Estados do popup, clear credentials 10 s (`tabs.js:180-193`) | Diálogo antigo→novo + reload (`DatabaseChangedDialogFragment.kt:44-68`) | "TODO: Add a recovery method" (`strings.xml:324`) | `die()` + Git cru (`password-store.sh:55-58`) | Merge semântico, rollback explícito, erro sempre com acção correctiva |
| Higiene | Clipboard 10 s + MIME hints, lock 900 s, screenshot bloqueado (`Config.cpp:146-154`; `Clipboard.cpp:58-66`) | `isTrusted`, shadow DOM, 10 s (`ui.js:310-324`; `page.js:21`) | Clipboard 20 s, FLAG_SECure por omissão (`donottranslate.xml:79,132`) | Clipboard com flood opcional, 0=forever (`strings.xml:109-130`) | Clipboard 45 s com restauro (`password-store.sh:18,170-182`) | Teto rígido de clipboard, bloqueio curto, screenshot proibido no cliente |
| Não-código | `SECURITY.md` privado + CVE policy (`SECURITY.md:5-39`) | Sem SECURITY.md; permissões universais (`README.md:40-41`) | Sem SECURITY.md | Sem SECURITY.md; CodeQL | Sem SECURITY.md | Política de divulgação, auditoria, builds reproduzíveis e runbook humano de 20 anos |

**Síntese para o ArcaMea**: os cinco projetos convergem em três bons padrões — confirmação com botão seguro por omissão, feedback numérico de entropia e erro com acção correctiva — e em três falhas que o ArcaMea não pode herdar: matching parcial de domínio, auto-fill sem gesto e ausência total de procedimento de duress/recuperação verificada. Como o servidor e o cliente são hostis, nenhuma destas UIs prova identidade ao utilizador; o ArcaMea deve tratar cada gesto de preenchimento como uma autorização criptográfica e cada recuperação como uma cerimónia verificável, com registo e expiração.

Grau de evidência global: **código e docs locais** para todas as afirmações de comportamento; **"não encontrado no clone"** para ausências; apenas as recomendações finais para o ArcaMea são **inferência de desenho** a partir dessa evidência.
