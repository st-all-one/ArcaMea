# 06 — Bitwarden: UI e fatores humanos (recorte para o ArcaMea)

Escopo: `_ref/bitwarden-clients` (principalmente `apps/browser`, `apps/desktop`, `libs`), `_ref/bitwarden-mobile`, `_ref/bitwarden-server`, `_ref/vaultwarden`. Não houve acesso à rede; tudo o que se afirma abaixo foi lido nestes clones. Quando uma superfície não está no clone (em especial o *web vault*, que é onde vivem grande parte do onboarding, do enrollment 2FA e da UI de emergency access), diz-se explicitamente **não encontrado no clone**. Isto é uma análise de decisões de UI e de controlos não-código, não de criptografia.

**Leitura rápida para o ArcaMea:** o ponto mais forte do Bitwarden é ter escrito princípios explícitos para a extensão e os ter aplicado como barreiras reais (fill só na aba em primeiro plano, desativação por omissão do fill-no-carregamento, recusa de reprompt em fill automático, per-passo de host em auto-submit, `event.isTrusted` na UI injetada). O ponto mais fraco é a dependência do servidor para decisões que o utilizador acredita serem locais: KDF/salt no prelogin, verificação de brecha, dica de senha enviada por email, e recuperação de 2FA/bypass de 2FA pelo servidor. Para um sistema com servidor hostil e 10–20 anos de vida, copiar a ergonomia mas rejeitar estas dependências é a regra.

---

## A. `_ref/bitwarden-clients` — extensão browser, desktop e bibliotecas Angular/TypeScript

### A.1 Superfícies UI encontradas

- Onboarding/registo: `_ref/bitwarden-clients/libs/angular/src/auth/registration/registration-finish/registration-finish.component.html:28-36` (`@case (RegistrationFinishViewState.PasswordForm)` com `<auth-input-password [flow]="inputPasswordFlow">`), flow definido em `:94` como `SetInitialPasswordAccountRegistration`.
- Formulário de senha-mestre partilhado: `_ref/bitwarden-clients/libs/auth/src/angular/input-password/input-password.component.html:1-180`; lógica em `_ref/bitwarden-clients/libs/auth/src/angular/input-password/input-password.component.ts:57-93` (enum de flows) e `:181-200` (validadores).
- Medidor: `_ref/bitwarden-clients/libs/angular/src/tools/password-strength/password-strength-v2.component.html:1-7`, `password-strength-v2.component.ts:116-163`, serviço zxcvbn em `_ref/bitwarden-clients/libs/common/src/tools/password-strength/password-strength.service.ts:3-14,23-46`.
- Login: `_ref/bitwarden-clients/libs/auth/src/angular/login/login.component.html:1-60`, `login.component.ts:392-399`.
- Autofill: documentação de princípios em `_ref/bitwarden-clients/apps/browser/src/autofill/principles.md:1-175`, desenho em `autofill.design.md:1-112`; popup de definições em `apps/browser/src/autofill/popup/settings/autofill.component.html:1-380` e `.ts:180-300,704-718`; fundo em `apps/browser/src/autofill/background/notification.background.ts:505-527,657-680,1174-1196`; conteúdo/menu inline em `apps/browser/src/autofill/content/components/inline-menu/password-generator.ts:11-72` e `apps/browser/src/autofill/utils/event-security.ts:4-12`.
- Gerador: `_ref/bitwarden-clients/libs/tools/generator/components/src/password-generator.component.html:16-46`, `credential-generator.component.html:18-49`, `password-settings.component.html:8-120`, `credential-generator-history.component.html:1-24`; defaults em `libs/tools/generator/core/src/data/default-password-generation-options.ts:6-19` e `default-passphrase-generation-options.ts:4-10`.
- Aviso de reutilização/brecha no editor de item: `_ref/bitwarden-clients/libs/vault/src/cipher-form/components/login-details-section/login-details-section.component.ts:400-422`; textos em `apps/browser/src/_locales/en/messages.json:3104,3107,3116,3239,8793,8930,8942`.
- Confirmação de confiança (emergency access / dispositivo): `_ref/bitwarden-clients/libs/key-management-ui/src/trust/emergency-access-trust.component.html:1-32`.
- Desktop: `_ref/bitwarden-clients/apps/desktop/src/app/accounts/settings-dialog.component.html:245-256` (screenshots), `settings-dialog.component.ts:215,330,739-761`.
- Não encontrado no clone: `apps/web` (o clone clients usa sparse-checkout), logo UI de enrollment TOTP/WebAuthn, UI de recuperação/backup e UI de emergency access não estão disponíveis aqui.

### A.2 Onboarding e criação/alteração da senha-mestre

- O formulário de criação usa o mesmo componente da alteração; os flows são `SetInitialPasswordAccountRegistration`, `SetInitialPasswordAuthedUser`, `ChangePassword`, `ChangePasswordWithOptionalUserKeyRotation` e `ChangePasswordDelegation` (`input-password.component.ts:57-93`). O último é usado por emergency-access takeover e recuperação de conta e **não** pede a senha atual — o componente só recolhe a nova senha e o chamador trata do salt (`:78-86`, `:445-458`).
- Campos: nova senha + confirmação (`input-password.component.html:35-106`), dica (`masterPassHintLabel`, `:108-122`), checkbox `checkForBreaches` por omissão **ligada** (`input-password.component.ts:259`), e opcional `rotateUserKey` com caixa de diálogo de aviso de corrupção de dados (`input-password.component.html:135-155`, `input-password.component.ts:570-585`).
- Validação: mínimo `Utils.minimumPasswordLength = 12` (`libs/common/src/platform/misc/utils.ts:72`), política org substitui esse mínimo no texto (`input-password.component.ts:203-211`), confirmação compara inputs (`:187-200`), a dica não pode igualar a senha (`:246-254`) e a nova não pode igualar a atual (`:267-276`). O texto visível é explícito: `masterPassImportant` = "Your master password cannot be recovered if you forget it!" (`apps/browser/src/_locales/en/messages.json:1032`, renderizado em `input-password.component.html:71-75`), e a dica avisa que será enviada por email (`:83`, `messages.json:83`).
- Medidor: zxcvbn com email e nome do utilizador como *user inputs* e com "bitwarden/bit/warden" na lista (`password-strength.service.ts:23-46`); pontuação limitada a 256 caracteres para travar O(n²) na UI (`:8-14`). Visual: barra 5 níveis, `strong/good/weak`, com região `aria-live="polite"` (`password-strength-v2.component.ts:137-157`, `.html:1-7`). O score alimenta os diálogos de aviso: `score < 3` é "fraca" (`input-password.component.ts:480`), com diálogo separado para fraca, exposta, ou ambas (`:482-510`, textos em `messages.json:3258,4771,4777`). **O utilizador pode aceitar** qualquer uma delas; não é bloqueio, apenas atrito informado.
- Política organizacional é avaliada no cliente e falha com toast (`input-password.component.ts:515-528`). Isto é bom desenho de *policy-as-UI*, mas é verificável no cliente, logo contornável por cliente modificado — adequado para orgs, não para ameaça de servidor hostil.
- **Decisão de salt/KDF não comunicada:** no registo usa-se `DEFAULT_KDF_CONFIG` (`input-password.component.ts:333-338`) e o salt vem de `masterPasswordService.emailToSalt(email)` quando não há `userId` (`:341-354`, com TODO PM-32059 para desligar o salt do email). A mesma função é usada no prelogin legado (`libs/common/src/auth/password-prelogin/default-password-prelogin.service.ts:75-87`). Não há nenhuma string de UI que explique "o seu email é o salt" — pesquisa em `apps/browser/src/_locales/en/messages.json` e `apps/desktop/src/locales/en/messages.json` não encontrou qualquer mensagem com `salt`/`kdf` para o utilizador. O utilizador não sabe que o email é público e previsível; a segurança depende de KDF + entropia da senha, e isso devia ser dito. [INFERENCE] a omissão é uma decisão de produto, não uma falha cripto.
- Alteração de senha com rotação de chave mostra aviso longo e concreto sobre logout em todas as apps e risco de corrupção (`messages.json:3270` e `input-password.component.ts:577-585`); é um bom padrão de "consequência operacional visível".

### A.3 Preenchimento e proteção anti-phishing

- **Gesto e default:** fill no carregamento da página está **desligado por omissão** (`libs/common/src/autofill/services/autofill-settings.service.ts:263-265`, `AUTOFILL_ON_PAGE_LOAD` deserializer `?? false`) e a verificação é refeita no momento do fill (`apps/browser/src/autofill/autofill.design.md:34-43`). A UI marca a opção como experimental e diz literalmente "Compromised or untrusted websites can exploit autofill on page load." (`autofill.component.html:239-260`, `messages.json:2379,2382`). O *default por item* é `true` (`autofill-settings.service.ts:267-272`, `?? true`), mas só atua se o interruptor global estiver ligado (`libs/common/src/vault/services/cipher.service.ts:1713-1723`).
- Design documenta barreiras adicionais: fill apenas na aba **hot** (ativo da janela com foco), nunca em aba de fundo (`autofill.design.md:21-29`); nenhum prompt de unlock para fill por carregamento — se a conta está locked a oportunidade é recusada (`:43-48`); iframe não confiável recusado (`:49-51`); alvo resolvido pela identidade **viva** do frame no momento do fill, não pelo snapshot da transição, para não entregar a credencial a outra origem após navegação (`:57-67`). Estas são decisões de UI/estado, não só criptografia, e são exactamente as que o ArcaMea deve copiar.
- Auto-submit ("automated login") é mais restrito: hosts aprovados por administrador, rechecagem a cada passo porque um redirect pode sair do host; o frame contribui só com *timing*, nunca com a decisão de que workflow corre (`autofill.design.md:70-83`). O código de orquestração implementa o princípio: `resolveReprompt` recusa fills com reprompt quando não vêm de comando do utilizador (`apps/browser/src/autofill/orchestration/default-orchestrator.ts:536-555`), e `commit` revalida a tab em primeiro plano com fail-safe (`!== false` mantém a verificação; `:557-571`).
- Menu inline: oculto por omissão (`autofill-settings.service.ts:297-300`, `?? AutofillOverlayVisibility.Off`); opções "mostrar em foco" vs "mostrar ao clicar no ícone" (`autofill.component.html:70-130`, `.ts:271-278`); filtrar sugestões pelo valor digitado é opt-in (`autofill.component.html:115-129`). Os botões injetados aceitam apenas eventos com `event.isTrusted` (`content/components/inline-menu/password-generator.ts:31-48`, `utils/event-security.ts:4-12`) — defesa mínima contra clique sintético da página. A página pode ainda ser bloqueada pelo utilizador, com banner "Autofill is blocked for this website." + link para definições (`vault/popup/components/vault/blocked-injection-banner/blocked-injection-banner.component.html:1-8`, `messages.json:3657`).
- Casamento de origem: default é **base domain** (`libs/common/src/autofill/services/domain-settings.service.ts:77-82,267-270`, `UriMatchStrategy.Domain`), i.e. subdomínios do mesmo domínio base casam (`libs/common/src/vault/models/view/login-uri-view.spec.ts:141-152`). A UI recomenda essa opção (`messages.json:3123`) e avisa que `StartsWith`/`RegEx` são avançadas com "increased risk of exposing credentials" (`autofill.component.ts:215-224`, `messages.json:6747,6751`). **Não encontrado no clone:** uma confirmação visual da origem completa no momento do preenchimento, no estilo "preencher para `https://banco.example.com`"; o que existe é matching silencioso por URL guardada.
- Anti-phishing no login: o campo de email permanece no DOM mas fica `readonly` durante a introdução da senha-mestre, precisamente para que o autofill não troque o email mostrado no subtítulo (`libs/auth/src/angular/login/login.component.html:4-13`). Quando a resposta é "username or password is incorrect", a UI acrescenta "Confirme o seu email e que a conta foi criada em $HOST$" com o host lido da configuração local (`login.component.ts:392-399`, `messages.json:954`). É um bom gesto de ancoragem de identidade, mas tardio: aparece só no erro.
- Notificações de guardar/alterar senha na página usam fila com expiração e exigem interação do utilizador (`background/notification.background.ts:657-680,1174-1196,505-527`); os dados são enviados para a barra injetada com metadados de sistema a ganhar em colisão de chaves (`:519-526`).
- **Risco de servidor para lookup:** verificação de brecha chama `AuditService.passwordLeaked` (`input-password.component.ts:477-479`), que faz range request à Pwned Passwords API (`libs/common/src/services/audit.service.ts:11,80-94`) com k-anonymity e padding. É uma API de terceiros, não o servidor Bitwarden, mas continua a ser uma decisão de UI que depende da rede; em offline a checagem não pode ser prometida. Pior: o editor de item diz "This password was not found in any known data breaches. It should be safe to use." (`messages.json:3116`, usado em `login-details-section.component.ts:411-422`) — uma afirmação de segurança baseada numa resposta externa.

### A.4 Gerador de senhas e avisos de fraqueza/reutilização

- Gerador com dois algoritmos (senha e passphrase), botão gerar/copiar e visual monospace colorido (`password-generator.component.html:16-46`, `credential-generator.component.html:18-49`). Defaults de senha: comprimento 14, maiúsculas/minúsculas/dígitos, min 1 cada, **sem especiais**, evitar ambíguo ligado (`default-password-generation-options.ts:6-19`); passphrase: 6 palavras, separador `-`, sem capitalização nem número (`default-passphrase-generation-options.ts:4-10`).
- A UI mostra limites vindos de política e aviso "generatorPolicyInEffect" (`password-settings.component.html:105-116`); o comprimento tem `min`/`max` e hint (`password-settings.component.html:10-21`). Histórico de credenciais geradas é visível e copiável (`credential-generator-history.component.html:1-24`).
- O gerador inline da extensão permite preencher/regenerar com `event.isTrusted` e navegação por setas sem modifiers (`inline-menu/password-generator.ts:31-121`), ou seja, o gesto do utilizador é a barreira.
- Avisos: score zxcvbn no formulário de senha-mestre (A.2); no editor de item, botão "Check if password has been exposed" (`login-details-section.component.ts:400-422`, `messages.json:3104`) com toast de exposição ou "safe" (`:3107,3116`); relatórios de saúde com `exposedPasswordsDescription`, `reusedPasswordsDescription` e "at-risk" (`messages.json:8930,8942,8793`). Textos de at-risk org: "Your password for this site is at-risk. ... has requested that you change it." (`messages.json:3689`). O valor reutilizado é detectado no lado cliente a partir do cofre — bom; a exposição é lookup externo — fraco.
- **Não encontrado no clone:** UI que impeça guardar uma senha igual à de outro item (o que existe é relatório/notificação, não bloqueio); também não há aviso de reutilização no momento do fill.

### A.5 Recuperação e backup

- Recuperação "normal" da senha-mestre: dica enviada por email (`input-password.component.html:108-122`, `messages.json:83`). Não é recuperação do cofre: a chave não é recuperável; o texto avisa disso (`messages.json:1032`). Atenção: a dica é lida pelo servidor — o modelo de ameaça do Vaultwarden lista explicitamente "password hints" entre o que o servidor pode ler (`_ref/vaultwarden/THREAT_MODEL.md:21-23`).
- "View-only recovery"/takeover: o formulário em modo `ChangePasswordDelegation` recolhe apenas nova senha e confirmação (`input-password.component.html:86-106,108-133` escondem hint/breach nesse flow; `input-password.component.ts:445-458`), com opção de gerar e copiar senha só nesse flow (`:48-63` e `:584-600`). A confiança no grantee é humana: diálogo mostra impressão digital e aviso "only confirm if you have granted emergency access ... and their fingerprint matches" (`libs/key-management-ui/src/trust/emergency-access-trust.component.html:8-22`, `messages.json:5046`).
- A rotação de chave de conta avisa que exportações restritas ficam inválidas e que é preciso relogin em todos os clientes sob pena de corrupção (`messages.json:3270` e `input-password.component.ts:570-585`). Isto é procedimento humano bem comunicado.
- **Não encontrado no clone:** UI de export/import de backup (o módulo `libs/tools/export-vault-ui` existe, mas não foi lido em detalhe neste recorte), nem UX de "visualização única" de código de recuperação, nem confirmação de impressão/verificação de backup. Não afirmo que não existem no produto — apenas que não estão verificáveis neste clone.

### A.6 2FA

- No clone de clients só há **desafio de login**, não enrollment: `libs/auth/src/angular/two-factor-auth/two-factor-auth.component.html:88-112` oferece "Select another method" e "Use your recovery code" (`messages.json:2131`); child components para Authenticator (campo `verificationCode`, `:1-13`), Email, WebAuthn e Yubikey/Duo. O WebAuthn vem em iframe `sandbox="allow-scripts allow-same-origin"` com botão alternativo "open in new tab" (`child-components/two-factor-auth-webauthn/two-factor-auth-webauthn.component.html:1-24`).
- Não há UI de enrollment, QR vs chave manual, teste de código ou lista de backup codes nestes clones. A única evidência de QR é um comentário no servidor (ver C.6). **Não encontrado no clone** = não se pode afirmar como o Bitwarden mostra o segredo ou pede o primeiro código.
- O "remember me" aparece no mobile (B.6) e no servidor (C.6); no clients há textos "two-step login confirmation" que mandam configurar no web app (`messages.json` com `twoStepLoginConfirmationContent`). A dependência do web app é em si um ramo de-factor-humano: o utilizador configura 2FA num sítio e usa noutros.

### A.7 Coerção/duress

- **Ausente** nos clients: pesquisa por `travel mode`, `duress`, `hidden vault`, `decoy`, `plausible deniable` em `apps/browser/src`, `apps/desktop/src` e `libs` não encontrou funcionalidade (apenas palavras na wordlist e `panic()` de logging, sem relação). O "hide passwords" é mascaramento de UI, não ocultação de cofre.
- O que se aproxima é emergency access com atraso e confirmação por impressão digital (A.5); é recuperação, não negação plausível. Não há PIN de duress, modo viagem, cofre oculto nem acesso de emergência com notificação local no cliente (as notificações são email no servidor).
- O bloqueio por inatividade existe (A.9) mas não tem semântica de duress: não há "botão de pânico" que limpe estado sensível com uma interpretação específica.

### A.8 Estados de erro

- Sessão: `loginExpired` = "Your login session has expired." (`messages.json:1139`), `sessionTimeout` = "Your session has timed out..." (`:4308`), `authenticationSessionTimedOut` (comando de login reiniciável), `changePasswordWarning` avisa logout de sessões noutros dispositivos dentro de uma hora.
- Sync/offline: strings `syncingComplete`, `syncingFailed`, `lastSync` existem (`messages.json`), mas **não encontrado no clone** um painel de estado offline na extensão/desktop; a UI de triage de autofill (`apps/browser/src/autofill/popup/autofill-triage/autofill-triage.component.html:1-20`) mostra razões pelas quais um campo não foi preenchido — padrão excelente de "não esconder silenciosamente" (princípio em `principles.md:141-143`), embora os títulos ainda estejam em inglês fixo nessa página.
- Conflito de sync/rollback: não encontrado no clone nenhum diálogo de resolução de conflito ou rollback na extensão/desktop. O único aviso de dados é o de rotação de chave (A.5).
- KDF fraco: o cliente **rejeita** KDF abaixo do mínimo no prelogin com erro "possible pre-login downgrade attack detected" (`libs/legacy-crypto/src/models/kdf-config.ts:46-53,126-145`, chamado em `libs/common/src/auth/password-prelogin/password-prelogin.model.ts:29-35,45-51`). A mensagem é técnica, não uma UI amigável, mas fail-closed.
- Biometria falhada: ver B.8. Fill recusado por política gera `Denied` e termina o pedido, enquanto `Absent` pode mitigar com cópia de TOTP (`autofill.design.md:87-103`) — distinção útil para o utilizador perceber "não houve campo" vs "não foi permitido".
- Injeção bloqueada pelo site: banner ("Autofill is blocked for this website.") com caminho para as definições (A.3); o princípio diz explicitamente que `autocomplete="off"` é dica, não opt-out (`principles.md:95-98`).

### A.9 Higiene visível

- Clipboard: opções de 10 s a 5 min e "never" (`autofill.component.ts:203-208`), default 5 minutos (`autofill-settings.service.ts:128-132,374-377`) e notificação quando o default muda: "Your clipboard timeout is set to the default, which has been updated to 5 minutes for added security." (`autofill.component.html:38-56`, `messages.json` `clipboardSettingUpdatedMessage`). Excelente padrão: mudar default de segurança e **contar** ao utilizador.
- Screenshot: desktop tem checkbox "Allow screen capture" com descrição honesta de que desativar impede alguns monitores externos (`apps/desktop/src/app/accounts/settings-dialog.component.html:245-256`, `apps/desktop/src/locales/en/messages.json:6417-6420`); o estado por omissão é `map(Boolean)` → permitir (`desktop-settings.service.ts:122-127`), aplicado via `setContentProtection` (`main/window.main.ts:624-627`). Mobile semelhante em B.9.
- Bloqueio por inatividade: `vaultTimeout`/`vaultTimeoutAction` com política org que limite o tempo e force ação (`messages.json:4269,4308`, e disabled controls em `autofill.component.ts:284-289` para políticas). A ação de timeout pode ser *lock* ou *logout*, com UI que impede escolher lock sem método de unlock (B.9).
- Memória: não há controlos de higiene de memória visíveis ao utilizador nos clients; não encontrado no clone qualquer botão/estado "wipe memory". Isto é uma lacuna face ao ArcaMea, que assume cliente hostil.

### A.10 Controlos não-código

- `_ref/bitwarden-clients/SECURITY.md:1-12`: HackerOne, política de divulgação responsável, PGP key ID `0xDE6887086F892325FEC04CC0D847525B6931381F`, pedidos para não fazer DoS/spam/social engineering. Mesmo texto em `bitwarden-mobile/SECURITY.md` e `bitwarden-server/SECURITY.md`.
- Suporte: `SECURITY.md` remete perguntas sobre a app/internação para o formulário em `https://bitwarden.com/contact`; o canal de segurança é separado do suporte, o que é uma boa separação de responsabilidades.
- `CONTRIBUTING.md` não contém afirmação de builds reproduzíveis; links para documentação externa. **Não encontrado no clone:** política de divulgação com SLA, relatório de auditoria, ou instruções de verificação de build reproduzível.
- Princípios escritos e versionados no repositório são, por si só, um controlo não-código relevante: `apps/browser/src/autofill/principles.md:11-14` diz que o documento é o padrão, não a descrição do estado atual, e que violações existentes não são precedente — isto é governança de UI segura.
- O design de autofill tem aviso explícito de que está "correct but incomplete" (`autofill.design.md:5-11`) e a secção "Hostile pages: out of scope, but not ignored" (`principles.md:157-175`) impede sobreprometer proteção em texto de UI/docs.

### A.11 Decisões concretas para o ArcaMea

1. **Adotar** a bateria de barreiras de fill: default off para fill-sem-gesto, fill só em aba com foco, revalidar origem viva no momento do fill, recusar reprompt em automático. Justificação: `autofill.design.md:21-67`, `default-orchestrator.ts:536-571` — resolve o risco nº1 do ArcaMea (auto-fill sem gesto) sem exigir que o utilizador confie no servidor.
2. **Adotar** `event.isTrusted` para qualquer UI injetada na página do browser e mínimos de dados projetados (`principles.md:35-67`, `event-security.ts:4-12`). Justificação: extensão Firefox do ArcaMea terá o mesmo problema de página hostil.
3. **Adotar** diálogo de confirmação quando senha é fraca/exposta, com três variantes e possibilidade de aceitar (`input-password.component.ts:482-510`). Justificação: informa sem paternalismo; mas no ArcaMea o lookup de brecha deve ser opcional e explicitamente rotulado como rede externa, e a message "safe" deve ser removida.
4. **Adotar** impressão digital como gesto humano de verificação antes de confiar numa chave pública alheia (`emergency-access-trust.component.html:8-22`). Justificação: é um dos poucos controlos que sobrevive a servidor hostil, desde que a fingerprint seja calculada localmente a partir da chave recebida e o utilizador a compare por canal fora da app.
5. **Rejeitar** o aviso "not found in breaches → it should be safe to use" (`messages.json:3116`). Justificação: ausência de evidência não é evidência de segurança; reforça falsa confiança num mundo de 10–20 anos. Substituir por "sem correspondência conhecida; não implica segurança".
6. **Rejeitar** o casamento por domínio base como default (`domain-settings.service.ts:77-82`). Justificação: `evil.example.com` vs `banco.example.com`; no ArcaMea o default deve ser origem exata (scheme+host+porta), com domínio base apenas opt-in e com aviso.
7. **Rejeitar** depender de lookup remoto para validar senha-mestre no momento da criação (`input-password.component.ts:477-479`, `audit.service.ts:80-94`). Justificação: servidor hostil pode mentir sobre "segura" para incentivar senha fraca; no ArcaMea o avaliador local deve ser a autoridade e a rede só um extra opcional.

### A.12 Grau de evidência

Código e texto de UI lidos diretamente (`input-password.*`, `autofill.design.md`, `principles.md`, `autofill.component.*`, audit/generator/fingerprint), com docs locais de apoio (`SECURITY.md`). A ausência de UI de enrollment/EA/web vault é **não encontrado no clone**, não afirmação sobre o produto atual. Recomendações A.11 são [INFERENCE] a partir dessas evidências.

---

## B. `_ref/bitwarden-mobile` — app Xamarin/MAUI

### B.1 Superfícies UI encontradas

- Login/2FA: `_ref/bitwarden-mobile/src/Core/Pages/Accounts/LoginPage.xaml`, `TwoFactorPage.xaml:1-190`, `TwoFactorPageViewModel.cs:83-135,165-250,339-375`.
- Lock/unlock: `src/Core/Pages/Accounts/LockPage.xaml:42-158`, `LockPageViewModel.cs:184-265,275-370,380-410`.
- Definições: `src/Core/Pages/Settings/SecuritySettingsPage.xaml:45-160`, `SecuritySettingsPageViewModel.cs:59-83,100-150,233-240`, `OtherSettingsPage.xaml:45-62`, `OtherSettingsPageViewModel.cs:200-215`.
- Gerador: `src/Core/Pages/Generator/GeneratorPage.xaml:33-130,318-420`, `GeneratorHistoryPage.xaml`.
- Autofill nativo: diretórios `src/iOS.Autofill/` (com `CredentialProviderViewController.cs`, `PasswordGeneratorViewController.cs`, `LockPasswordViewController.cs`) e `src/App/Platforms/Android/Autofill/` (`AutofillService.cs`, `AutofillHelpers.cs`, `Field.cs`); não foi feita auditoria linha-a-linha destes ficheiros neste recorte.
- Não encontrado no clone: onboarding/registo de conta, UI de recuperação/backup, UI de emergency access (pesquisa por "emergency" em `src/Core` só devolve palavras em wordlists), UI de enrollment 2FA.

### B.2 Onboarding e senha-mestre

- Não há ecrã de criação de conta no clone mobile; a app entra por login (`LoginPage*`) e por unlock (`LockPage*`). O lock aceita PIN **ou** senha-mestre, nunca ambos ao mesmo tempo (`LockPage.xaml:44-127`: `IsVisible="{Binding PinEnabled}"` vs inverter). Título e texto vêm de `VerifyPIN`/`VaultLockedPIN` vs `VerifyMasterPassword`/`VaultLockedMasterPassword` (`LockPageViewModel.cs:217-230`).
- Não há medidor de entropia no unlock; apenas validação de preenchimento e erro "Invalid PIN. Try again." / "Invalid master password. Try again." (`AppResources.resx:256`).
- Fallback importante: se não há senha-mestre, biometria nem PIN, a app faz logout em vez de deixar um ecrã morto (`LockPageViewModel.cs:198-204`).
- **Não comunicado ao utilizador:** o salt no unlock é o email (`_cryptoService.MakeMasterKeyAsync(MasterPassword, _email, kdfConfig)`, `LockPageViewModel.cs:378`), sem qualquer texto que o explique; pesquisa de "salt"/"kdf" nos resources só encontra mensagem de memória insuficiente (B.8).

### B.3 Preenchimento e proteção anti-phishing

- Superfícies nativas existem (B.1), mas **não encontrado no clone** um texto de UI que mostre a origem do pedido de preenchimento no iOS Credential Provider ou no Android Autofill, nem confirmação explícita por gesto nesses fluxos. Não se deve inferir comportamento do sistema operativo a partir da existência dos ficheiros.
- O que é verificável é o login: `LoginPage.xaml.cs` lida com 2FA/SSO, e o servidor envia o host no erro de senha inválida (A.3); não há no mobile um "confirm host" persistente visível durante a introdução da senha-mestre.
- Risco para o ArcaMea: num cliente nativo, o sistema de autofill do SO pode apresentar a sugestão sem gesto explícito do utilizador; se o ArcaMea confiar no SO para decidir origem, o controlo escape-lhe. Exigir gesto dentro da app antes de devolver credenciais ao provider nativo é a decisão segura [INFERENCE].

### B.4 Gerador e avisos

- `GeneratorPage.xaml:83-126` mostra a credencial gerada com botão copiar e botão gerar; `:134` pergunta "What would you like to generate?"; `:318-325` tem picker de tipo de senha; `:329-420` tem opções de passphrase e slider de comprimento. Histórico em `GeneratorHistoryPage.*`.
- Política org é mostrada inline com `PasswordGeneratorPolicyInEffect` (`GeneratorPage.xaml:70-75`).
- **Não encontrado no clone:** aviso de senha fraca/reutilizada no gerador mobile; o medidor de força não aparece nesta página. O gerador produz, mas não julga.

### B.5 Recuperação e backup

- Não encontrado no clone nenhum ecrã de recuperação de conta, visualização única de seed/backup, confirmação de impressão ou verificação de backup no mobile.
- O único mecanismo de recuperação remota visível é indirectly o 2FA recovery code no login (B.6) e, no servidor, emergency access/takeover (C.5). Não há UI mobile para os gerir.
- A dica de senha-mestre é um conceito do servidor (C.2), não uma UX mobile verificável aqui.

### B.6 2FA

- `TwoFactorPage.xaml` tem layouts por provedor: TOTP/email com campo numérico `VerificationCode` e toggle "Remember me" (`:44-74`), YubiKey OTP com campo password (`:75-110`), Fido2/WebAuthn com instrução e botão de autenticação externa (`:111-134`), Duo via WebView ou WebAuthenticator (`:135-172`). "Use another two-step method" está no toolbar (`:34-38`).
- `TwoFactorPageViewModel.cs:89-101,132-145` mapeia provedores; `:165-245` escolhe default com base em `SupportsFido2()` e trata each provider; `:228-231` mostra o email parcial no texto ("Enter the 6 digit verification code that was emailed to {0}") — o único caso em que a UI revela para onde foi o código.
- Fido2 usa `bitwarden://webauthn-callback` e uma página conectora no web vault (`TwoFactorPageViewModel.cs:339-367`) — dependência explícita do servidor/web vault num fluxo de segurança.
- **Backup codes:** não encontrado no clone qualquer ecrã que gere, mostre ou confirme códigos de backup no mobile; apenas o botão "Use your recovery code" existe no cliente Angular (A.6). **Enrollment:** não encontrado no clone. **Desvio de relógio:** não há UI mobile de aviso; a janela de aceitação está no servidor (C.6).
- Texto honesto quando nenhum provedor é suportado: "NoTwoStepAvailable" recomenda adicionar provedores mais portáteis como authenticator (`AppResources.resx:827`) — Bom exemplo de explicar ao utilizador, em vez de falhar silenciosamente.

### B.7 Coerção/duress

- **Ausente**: não há travel mode, PIN de duress, vault oculto, decoy ou botão de pânico no mobile. "Emergency access" não aparece em `src/Core` exceto em wordlists.
- O que existe é bloqueio e logout (B.8) — Measurements de tempo, não de coerção. Se um adversário obrigar ao PIN, não há cofre alternativo nem sinal discreto. Para o ArcaMea isto é uma lacuna a desenhar explicitamente, com cuidado para não confundir "negação plausível" com "ofuscação de UI" (que é frágil num cliente open-source).

### B.8 Estados de erro

- Biometria invalidada: aviso vermelho "Biometric unlock for this account is disabled pending verification of master password." (`LockPage.xaml:140-145`, `AppResources.resx:1749`) e botão de biometria escondido (`LockPageViewModel.cs:230-239`). excelente: falha de confiança → exige senha-mestre, não silêncio.
- PIN errado: contador; após **5 tentativas inválidas** dispara `logout` (`LockPageViewModel.cs:352-366`). É uma decisão forte: protege contra força bruta local, mas destrói sessão e pode ser usada como negação de serviço por quem tem o telemóvel. No ArcaMea com 1–10 utilizadores, ponderar backoff em vez de logout.
- Offline: unlock usa hash local quando existe (`LockPageViewModel.cs:383-392`, comentário "Offline unlock possible"), senão exige online (`:393-410`). Sync mostra `SyncingFailed`, `SyncingComplete`, `LastSync` nos resources. **Não encontrado no clone** um diálogo de conflito de sync/rollback na app mobile.
- KDF com memória insuficiente: "Unlocking may fail due to insufficient memory. Decrease your KDF memory settings or set up biometric unlock to resolve." — traduz um erro técnico em duas ações possíveis. É o único texto que menciona KDF na UI mobile, e recomenda *reduzir* memória; para o ArcaMea isso é um anti-padrão a evitar (não incentivar enfraquecimento do KDF como remediation principal).

### B.9 Higiene visível

- `SecuritySettingsPage.xaml:45-66` oferece toggles "unlock with biometrics" e "unlock with PIN"; `:86-116` permite escolher duração de sessão e ação (lock/logout), com política org exibida (`:68-82`). `IsVaultTimeoutActionLockAllowed` exige senha-mestre, biometria ou PIN (`SecuritySettingsPageViewModel.cs:147`), outra boa barreira de configuração inválida.
- PIN pode ser transitório (só memória) ou persistente (`LockPageViewModel.cs:188-193,288-330`), o que é uma decisão de higiene com implicações diferentes; a UI não explica a diferença ao utilizador [INFERENCE].
- Screenshot: toggle Android "Allow screen capture" em `OtherSettingsPage.xaml:53-60`, com lógica em `OtherSettingsPageViewModel.cs:200-215`; invisível no iOS nesse XAML (`IsVisible="{OnPlatform Android=True, iOS=False}"`). Clipboard tem picker (`OtherSettingsPage.xaml:45-50`).
- Não encontrado no clone: botão de limpeza de memória, indicador real do clipboard, ou aviso de screenshot em sessões.

### B.10 Controlos não-código

- `SECURITY.md` idêntico ao dos clients (HackerOne, PGP, política de divulgação). `CONTRIBUTING.md` e `docs/` existem; não encontrada declaração de builds reproduzíveis nem relatório de auditoria no clone.
- O texto "NoTwoStepAvailable" (`AppResources.resx:827`) funciona como documentação in-app: explica limitação de plataforma e sugere ação. É um controlo de comunicação, não de código.

### B.11 Decisões concretas para o ArcaMea

1. **Adotar** a invalidação de biometria com exigência de senha-mestre (`LockPage.xaml:140-145`, `LockPageViewModel.cs:230-239`). Justificação: após alteração de chave/dispositivo, a biometria não pode continuar a ser um atalho de confiança; o ArcaMea deve fazer o mesmo com VMK rotacionada.
2. **Adotar** "não deixar ecrã morto": se não houver nenhum método de unlock configurado, terminar sessão com mensagem (`LockPageViewModel.cs:198-204`). Justificação: evita estado ambíguo em sistemas com 1–10 utilizadores.
3. **Adotar** explicação quando um método 2FA não é suportado pelo dispositivo (`AppResources.resx:827`). Justificação: reduz erros do utilizador em fleet heterogénea e evita que ele desative 2FA "porque não funciona".
4. **Rejeitar** logout automático após 5 PINs errados sem backoff (`LockPageViewModel.cs:352-366`). Justificação: em ambiente de coerção é uma ferramenta de negação de serviço; preferir backoff exponencial e aviso sem destruir sessão.
5. **Rejeitar** conselho de baixar memória do KDF como remediation principal da falha de unlock. Justificação: troca disponibilidade por força; no ArcaMea a remediation deve ser usar dispositivo com memória adequada ou fallback de senha de backup, nunca enfraquecimento silencioso.
6. **Rejeitar** depender de página web hospedada pelo servidor para o challenge FIDO2 (`TwoFactorPageViewModel.cs:339-367`). Justificação: com servidor hostil, o conector pode ser substituído; usar WebAuthn nativo/CTAP2 com verificação de relying party no cliente.

### B.12 Grau de evidência

Código/XAML/resources lidos diretamente para lock, 2FA, definições e gerador. superfícies nativas de autofill apenas identificadas por diretório/ficheiro, sem análise de linhas — marcado como tal. Ausências são "não encontrado no clone". Recomendações B.11 são [INFERENCE].

---

## C. `_ref/bitwarden-server` — API, trabalhos e documentação (C#/.NET)

### C.1 Superfícies UI encontradas

Não há UI de utilizador neste clone: é API/Identity/jobs/templates de email. As superfícies relevantes para fatores humanos são:
- `_ref/bitwarden-server/src/Core/Auth/UserFeatures/EmergencyAccess/readme.md:1-80` e `EmergencyAccessService.cs:79-119,144-213,215-330`; jobs `src/Api/Auth/Jobs/EmergencyAccessNotificationJob.cs:10-25` e `EmergencyAccessTimeoutJob.cs:10-25`.
- `_ref/bitwarden-server/src/Core/Auth/UserFeatures/TwoFactorAuth/readme.md:1-85+` (enrollment, remember tokens, user verification) e `src/Api/Auth/Controllers/TwoFactorController.cs:112-165,447-505`.
- Prelogin: `src/Identity/Controllers/AccountsController.cs:216-241,258-270`, response `src/Identity/Models/Response/Accounts/PasswordPreloginResponseModel.cs:7-38`.
- Dica de senha: `src/Api/Auth/Controllers/AccountsController.cs:116-122`.
- `src/docs` **não existe** neste clone; a documentação está em `src/**/readme.md` e `README.md` na raiz.

### C.2 Onboarding e senha-mestre

- `POST /accounts/password-hint` é anónimo e envia a dica por email (`AccountsController.cs:116-122`). O servidor guarda `MasterPasswordHint` nos pedidos de registo/set-password (`src/Core/Auth/Models/Api/Request/Accounts/RegisterFinishRequestModel.cs:38,86,105`) — logo a dica é dados legíveis pelo servidor, confirmado pelo threat model do Vaultwarden (D.10).
- Não há medidor de entropia, confirmação ou avisos no servidor; essas decisões ficam no cliente (A.2). Isto é uma separação correcta de responsabilidades para zero-knowledge, mas deixa a política de força dependente do cliente.
- O servidor envia KDF e salt no prelogin para **qualquer** email, com configuração determinística falsa para emails desconhecidos (`src/Identity/Controllers/AccountsController.cs:237-241,258-270`; comportamento assumido como fora de modelo em `vaultwarden/THREAT_MODEL.md:76-78`). O cliente valida mínimos (A.8), mas a UI não comunica nada disto (A.2).

### C.3 Preenchimento e anti-phishing

- O servidor não vê senhas-mestre; vê hash de autorização e metadados. A ancoragem de host feita no cliente (`login.component.ts:392-399`) usa `EnvironmentService` local, não uma resposta do servidor — bom desenho que o ArcaMea deve manter (a origem deve vir do canal/browser, não do servidor).
- O endpoint de prelogin é cego a quem pergunta: devolve parâmetros por email (`AccountsController.cs:237-241`). Num modelo de servidor hostil isto é um canal de degradação; a defesa verificável é `validateKdfConfigForPrelogin()` no cliente (`libs/legacy-crypto/src/models/kdf-config.ts:46-53,126-145`). Recomenda-se ao ArcaMea fixar mínimos localmente e **nunca** aceitar parâmetros de KDF abaixo do piso, nem mudar o algoritmo por resposta do servidor.

### C.4 Gerador e avisos

- Não há UI de gerador no servidor; há políticas que o cliente aplica. Não foi encontrado no clone nenhum endpoint que classifique senha como fraca/reutilizada — o lookup de brecha é direto à API externa no cliente (A.3).
- Para o ArcaMea: política de geração deve ser local e versionada com o cofre, não negociada com o servidor, sob pena de o servidor rebaixar o comprimento ao longo de 10–20 anos.

### C.5 Recuperação e backup

- Emergency access é o mecanismo mais completo do ecossistema e merece ser lido como procedimento, não só código: convite → aceitação → confirmação com chave pública → atraso → aprovação/rejeição → view/takeover (`EmergencyAccess/readme.md:9-80`; `EmergencyAccessService.cs:79-119,144-199,215-238,264-330`). O grantor confirma com `KeyEncrypted` cifrado para a chave pública do grantee (`:215-238`), e o diálogo de confiança no cliente mostra a fingerprint (A.5).
- **Atraso e notificação:** `WaitTimeDays` é definido no convite (`EmergencyAccessService.cs:104-113`); `InitiateAsync` marca `RecoveryInitiatedDate`/`LastNotificationDate` e envia email ao grantor (`:264-286`); jobs separados enviam lembretes e timeout (`EmergencyAccessNotificationJob.cs:20-25`, `EmergencyAccessTimeoutJob.cs:20-25`). Regras documentadas: o grantor pode aprovar antes do prazo, **não pode rejeitar depois** dele (`readme.md:41-48`).
- **Revoke:** ambos os lados podem apagar o registo a qualquer momento, inclusive durante recuperação (`readme.md:75-80`), com verificação de que o chamador é grantor ou grantee (`EmergencyAccessService.cs:201-213`). É o controlo humano mais importante e a UI para ele **não está no clone** (web vault ausente).
- Takeover desativa todos os métodos 2FA e verificação de dispositivo (`readme.md:5-7,60-74`) e remove o grantor das organizações onde não é Owner (`readme.md:15-19`). Isto é uma decisão de segurança drástica: para o ArcaMea, "recuperação" que desativa MFA precisa de visibilidade explícita e novo enrollment obrigatório.
- Senha-mestre de backup / Shamir: não encontrado no clone nenhum mecanismo de recuperação por partilha (Shamir 2-de-3); só a dica por email e o emergency access por convite.

### C.6 2FA

- Enrollment com prova humana: GET ao provider exige senha-mestre/OTP e devolve token de verificação de utilizador de curta duração, default **30 min** (`TwoFactorAuth/readme.md:55-73`); PUT/DELETE replayam esse token ligado a `(UserId, ProviderType)` e expiram (`:76-85`). Authenticator é especial: token ligado a `(UserId, Key)` porque o servidor gera o segredo TOTP e o cliente poderia trocá-lo entre GET e PUT (`readme.md:87-100`; `TwoFactorController.cs:112-165`).
- QR vs manual: o servidor gera chave Base32 de 20 bytes e comenta que o cliente a usa para renderizar o QR (`src/Api/Auth/Models/Response/TwoFactor/TwoFactorAuthenticatorDetails.cs:17-33`); a UI do QR/manual **não está no clone**. Teste de código é obrigatório no PUT: `VerifyTwoFactorTokenAsync` (`TwoFactorController.cs:141-147`). Email 2FA também valida código no PUT (`:447-455`).
- Códigos de recuperação: é **um** código de 32 caracteres por conta, não uma lista (`UserService.cs:773-793`, `TwoFactorRecoverResponseModel.cs:9-23`). Usá-lo desativa **todos** os providers 2FA, revoga remember tokens, gera novo código e envia email com IP (`:777-793`). É um padrão fraco para o ArcaMea: um código longo, sem impressão/verificação, que destrói MFA — deve ser substituído por códigos de backup numerados, de uso único, com confirmação de guardado e sem desativar FIDO2.
- Desvio de relógio: `VerificationWindow(1, 1)` — tolera ±1 passo TOTP (`src/Core/Auth/Identity/TokenProviders/AuthenticatorTokenProvider.cs:46-64`), com cache anti-replay de 2 minutos por `(user, token)` (`:48-61`). Não há UI para o utilizador ver/ajustar isto.
- Remember-me: 30 dias por `(UserId, DeviceId)` com token assinado, documentado em `TwoFactorAuth/readme.md:7-9`; revogado em reset admin, recuperação 2FA, remoção do último provider, takeover, password change/key rotation (`:11-35`). Boa higiene invisível.
- WebAuthn enrollment: `RequireResidentKey = false`, `UserVerification = Discouraged`, attestation `None` (`src/Core/Auth/UserFeatures/TwoFactorAuth/Implementations/StartTwoFactorWebAuthnRegistrationCommand.cs:61-74`). Isto contraria a decisão "FIDO2 obrigatório" do ArcaMea se copiado: para o ArcaMea, exigir `userVerification = required` e preferred resident key; a resiliência de 10–20 anos não pode depender de tokens de transporte sem verificação de usuário.

### C.7 Coerção/duress

- Emergency access é o análogo: atraso configurável e notificações (C.5) são controlos anti-coerção parciais — dão tempo ao grantor para reagir. Não há travel mode, PIN de duress, cofre oculto ou negação plausível no servidor.
- O mecanismo de "password change / key rotation revoga remember tokens" (`TwoFactorAuth/readme.md:27-35`) é um controlo de recuperação de sessão útil em cenário de suspeita de coerção, mas não é accionável pelo utilizador com um gesto discreto.
- Não encontrado no clone qualquer endpoint ou UI que implemente um "duress PIN" que desbloqueie um cofre decorativo; se isso for desenhado no ArcaMea, tem de ser local e não delegado ao servidor.

### C.8 Estados de erro

- Respostas de 2FA deliberadamente aplanadas: "Cannot send two-factor email." com `ThrowDelayedBadRequestExceptionAsync` (`TwoFactorController.cs:430-444`), para não revelar qual factor existe; bom padrão de erro uniforme.
- Validação de token de verificação falha com `BadRequestException("UserVerificationToken", "User verification failed.")` (`TwoFactorController.cs:131-138,490-505`), sem detalhes exploráveis.
- Emergency access: erros de "not valid"/"invalid token" (`:121-130,152-160`); timeout é gerido por job, não por erro de request.
- Sync/conflict/rollback, offline e KDF-fraco-ao-utilizador: não há estados de erro de UI no servidor; KDF fraco é rejeitado no cliente (A.8). Para o ArcaMea, o servidor hostil nem sequer deve ser consultado para saber se o KDF é fraco.
- Não encontrado no clone nenhum mecanismo de rollback versionado visível ao utilizador nem resolução de conflitos no servidor.

### C.9 Higiene visível

- Não há UI de clipboard/screenshot/bloqueio no servidor. O que existe são efeitos de higiene: `SecurityStamp` invalidates remember tokens on password change/key rotation (`TwoFactorAuth/readme.md:27-35`), limpeza de tokens expirados (`:37-39`), revogação de remember tokens ao recuperar 2FA (`UserService.cs:783-786`).
- Para o ArcaMea, estas são decisões de servidor que não podem ser a única barreira: revogação tem de ser também local e verificável pelo dono do dispositivo.

### C.10 Controlos não-código

- `SECURITY.md` HackerOne + PGP (como A.10). `CONTRIBUTING.md` e documentação de deployment em `README.md:15-45`.
- Documentação interna de domínio de alto valor: `TwoFactorAuth/readme.md`, `EmergencyAccess/readme.md`, `src/Core/Auth/Identity/TokenProviders/OtpTokenProvider/readme.md` (TTL 5 min, one-time use), `src/Core/Auth/UserFeatures/UserVerification/readme.md`.
- **Não encontrado no clone:** relatório de auditoria, política de SLA de correção, instruções de build reproduzível. O diretório `src/docs` pedido no enunciado não existe; a documentação está espalhada por `readme.md` locais.

### C.11 Decisões concretas para o ArcaMea

1. **Adotar** tokens de verificação de utilizador de curta duração e ligados ao par ``(utilizador, provider, segredo)`` para alterações de 2FA (`TwoFactorAuth/readme.md:55-100`, `TwoFactorController.cs:112-147`). Justificação: impede que um atacante com sessão troque o segredo TOTP entre o GET e o PUT; o ArcaMea deve aplicar o mesmo ao enrollment FIDO2 e à rotação VMK.
2. **Adotar** janela TOTP ±1 passo com cache anti-replay (`AuthenticatorTokenProvider.cs:46-64`) e erros uniformes com atraso (`TwoFactorController.cs:430-444`). Justificação: lida com relógios de 10–20 anos sem vazar enumeração de fatores.
3. **Adotar** emergency access com atraso, notificação por email e possibilidade de revoke até ao fim (`EmergencyAccess/readme.md:41-48,75-80`). Justificação: é o único análogo de duress com procedimento humano verificável; no ArcaMea acrescentar notificação **local** e confirmação presencial.
4. **Rejeitar** código único de recuperação 2FA que desativa todos os fatores (`UserService.cs:773-793`). Justificação: concentra poder num segredo e degrada MFA; usar backup codes numerados de uso único.
5. **Rejeitar** `UserVerification = Discouraged` e `RequireResidentKey = false` em WebAuthn (`StartTwoFactorWebAuthnRegistrationCommand.cs:61-74`). Justificação: o ArcaMea debate FIDO2 obrigatório/opcional; copiar este default criaria factor sem posse+presença verificadas.
6. **Rejeitar** salt/KDF vindos do servidor sem pin local (`AccountsController.cs:237-241`, `PasswordPreloginResponseModel.cs:18-37`). Justificação: servidor hostil é precisamente o cenário do ArcaMea; a KDF deve ser um parâmetro versionado do cofre, com piso mínimo no cliente e aviso se o valor recebido discordar.

### C.12 Grau de evidência

Código C# e readmes de domínio lidos diretamente. UI não existe neste clone, pelo que todas as afirmações sobre "o que o utilizador vê" são inferidas a partir do que o cliente mostra (A/B) ou marcadas como ausentes. Recomendações C.11 são [INFERENCE].

---

## D. `_ref/vaultwarden` — servidor self-hosted Rust e painel de administração

### D.1 Superfícies UI encontradas

- Painel de administração: `_ref/vaultwarden/src/static/templates/admin/{login,settings,diagnostics,users,organizations}.hbs`.
- Web vault empacotado: o THREAT_MODEL diz que as imagens de container incluem web vault do Bitwarden com patches (`THREAT_MODEL.md:7-9`), mas o código desse web vault **não está no clone** (`src/static/` só tem `global_domains.json`, `images`, `scripts`, `templates`).
- Templates de email: `src/static/templates/email/`; registos em `src/config.rs:1910-1927`.
- Documentação: `SECURITY.md`, `THREAT_MODEL.md`, `README.md`.

### D.2 Onboarding e senha-mestre

- Não há UI de onboarding de utilizador no clone; o registo é aberto por omissão (`SIGNUPS_ALLOWED=true`) e o modelo de ameaça assume que isso implica um mínimo de confiança na comunidade (`THREAT_MODEL.md:25-27`).
- O painel de administração avisa quando `ADMIN_TOKEN` está em texto simples e ensina a gerar Argon2 PHC (`src/static/templates/admin/settings.hbs:2-7`) — excelente ejemplo de aviso no momento da decisão insegura.
- Feedback de entropia/confirmação/avisos de senha-mestre: **não encontrado no clone** (estão no web vault ausente). O que o modelo de ameaça diz é que o servidor vê o hash da senha-mestre e as KDF settings, mas nunca a senha (`THREAT_MODEL.md:21-23`).

### D.3 Preenchimento e anti-phishing

- Não há UI de fill neste repositório. O controls de origem são do cliente Bitwarden (A.3).
- Aviso crítico do threat model: quem controla o servidor pode servir um web vault modificado, pelo que **a criptografia ponta-a-ponta não protege utilizadores do web vault contra o operador** (`THREAT_MODEL.md:23-25`). Para o ArcaMea isto é argumento directo a favor de clientes nativos e contra depender do webapp para operações sensíveis — e contra a decisão de usar um agente local no WebApp sem verificação independente do bundle.
- O painel verifica `DOMAIN` vs localização do browser e avisa "No Match", além de "No HTTPS" (`diagnostics.hbs:205-210`) — bons controlos não-código de configuração que evitam phishing por URL errada.

### D.4 Gerador e avisos

- Não encontrado no clone qualquer gerador ou aviso de fraqueza/reutilização no servidor Vaultwarden; apenas a política herdada do cliente. O threat model coloca explicitamente "organization policies on values the server never sees, such as master password complexity and password generator rules" fora de escopo (`THREAT_MODEL.md:64-68`).
- Implicação para o ArcaMea: servidor self-hosted não é uma autoridade de força de senha; não delegar essa decisão.

### D.5 Recuperação e backup

- Emergency access existe no servidor e é controlável globalmente por `EMERGENCY_ACCESS_ALLOWED` (default `true`) (`src/config.rs:695-700`), com cron de lembretes e timeout (`:606-612`) e templates de email para initiated/approved/rejected/reminder/timed-out (`:1910-1927`).
- Ao registar conta sem email configurado, convites pendentes podem ser aceites automaticamente (`src/api/core/accounts.rs:689-693`) — decisão de conveniência com risco de aceitação involuntária; no ArcaMea, exigir gesto explícito.
- Rotação de chave exige que **todas** as chaves de emergency access sejam fornecidas (`accounts.rs:1379-1406`), evitando deixar chaves embrulhadas desatualizadas.
- **Não encontrado no clone:** UI de revoke/visualização única/backup; README recomenda backups regulares e desresponsabiliza perda de dados (`README.md:140`) — é um controlo humano, não técnico.
- Dica de senha: `SHOW_PASSWORD_HINT` aparece na lista de definições que removem proteção de propósito (`THREAT_MODEL.md:47-51`), reforçando que a dica é um canal inseguro.

### D.6 2FA

- No clone não há enrollment/QR/backup-codes UI; o threat model diz que o servidor vê "the TOTP and other 2FA secrets that protect login to the account", embora os TOTP guardados em itens do cofre sejam cifrados (`THREAT_MODEL.md:21-23`). Isto é uma enorme diferença face ao ArcaMea: **o provedor TOTP/HOTP do ArcaMea não pode ter o segredo em claro no servidor**.
- Email 2FA depende de SMTP configurado, listado entre funcionalidades opcionais com as mesmas expectativas que os defaults (`THREAT_MODEL.md:47-49`).
- Desvio de relógio: o painel de diagnóstico mostra `Server/Browser Ok` vs `Server/Browser Error`, `Server NTP Ok/Error`, `Browser NTP Ok/Error` com limiar de **15 segundos** (`src/static/templates/admin/diagnostics.hbs:188-200`). É o melhor controlo não-código do recorte para TOTP: tornar visível a saúde do relógio antes de culpar o utilizador por códigos inválidos.
- Não encontrado no clone: lista de backup codes ou confirmação de guardado; nada a afirmar além disso.

### D.7 Coerção/duress

- **Ausente**: nem travel mode, PIN de duress, cofre oculto nem negação plausível. O threat model define que o "emergency access grantee" só obtém acesso após aprovação ou wait time, e nunca mais do que o grantor configurou (`THREAT_MODEL.md:41-43`), o que é uma forma de limitar abuso por coerção do grantee, mas não protege contra coerção física do próprio utilizador.
- O threat model exclui explicitamente ataques que exigem acesso físico ao dispositivo (`THREAT_MODEL.md:88-90`) — o ArcaMea, com hostilidade do cliente, **não pode** usar essa exclusão.

### D.8 Estados de erro

- Diagnostics: avisos para ficheiro de configuração inválido, variáveis de ambiente inválidas, IP header inválido, sem internet, websocket, DNS, domínio, HTTPS, cabeçalhos/respostas inválidas e feature flags (`diagnostics.hbs:79-223`). Cada erro diz a ação corretiva no `title` — bom padrão de erro acionável.
- Sync/offline/conflict/rollback/biometria/KDF/sessão: não há UI de utilizador final no clone; apenas admin. Não encontrado no clone qualquer diálogo destes.
- Aviso de perda de dados no README (`README.md:140`) é a única comunicação de "rollback pode acontecer" — e é honesta.

### D.9 Higiene visível

- Não há clipboard/screenshot/bloqueio no servidor. O que existe: aviso de `ADMIN_TOKEN` simples (D.2) e a distinção entre config editável vs read-only no painel (`settings.hbs:9-18`).
- O threat model exclui "issues that need physical access to a user's device" e "self-exploitation ... weak KDF settings they choose" (`THREAT_MODEL.md:88-92`); para o ArcaMea ambas devem estar **dentro** do modelo.

### D.10 Controlos não-código

- `THREAT_MODEL.md:1-105` define expectativas de deployment (TLS reverse proxy, `DOMAIN`), encryption, trust matrix por actor, configurações que removem proteção, upstream, out-of-scope e severidade. É o melhor artefacto de governança entre os quatro repos e devia inspirar um `THREAT_MODEL.md` do próprio ArcaMea.
- `SECURITY.md:1-40` (Vaultwarden) aceita reportes privados via GitHub advisories ou email cifrado com GPG `13BB3A34C9E380258CE43D595CB150B31F6426BC`, define escopo (release atual e `main`), pede reprodução em instância própria, **não oferece recompensas**, dá crédito no advisory e tem regras explícitas para uso de ferramentas de IA na reportagem. É mais concreto que o HackerOne dos outros repos.
- Suporte/comunidade: `SECURITY.md` indica Matrix `#vaultwarden:matrix.org` apenas para perguntas **sem detalhes de vulnerabilidade**; é uma norma explícita de canal, útil para o ArcaMea com uma comunidade de 1–10 utilizadores.
- Não encontrado no clone: auditoria externa, build reproduzível; o README recomenda backups regulares (`README.md:140`).

### D.11 Decisões concretas para o ArcaMea

1. **Adotar** um `THREAT_MODEL.md` com matriz de actores, "fora de escopo" explícito e critérios de severidade (`THREAT_MODEL.md:1-105`). Justificação: com 1–10 utilizadores e 10–20 anos, as decisões de UI dependem de quem é confiável em cada momento; documentar evita regressões.
2. **Adotar** diagnóstico visível de desvio de relógio servidor/browser/NTP com limiar explícito (`diagnostics.hbs:188-200`). Justificação: evita que falhas TOTP sejam confundidas com erro do utilizador; aplicável ao provedor TOTP/HOTP do ArcaMea.
3. **Adotar** aviso no ponto de decisão quando uma config protege mal (admin token em texto simples) (`settings.hbs:2-7`). Justificação: mesmo princípio para o ArcaMea: se o operador escolher Shamir 1-de-2 ou desligar FIDO2, mostrar a consequência no ecrã.
4. **Rejeitar** servir qualquer parte da UI sensível a partir do servidor (`THREAT_MODEL.md:23-25`). Justificação: o próprio projecto admite que um servidor hostil pode entregar web vault modificado; o ArcaMea deve manter assinatura/verificação do client e operações críticas no nativo.
5. **Rejeitar** excluir acesso físico ao dispositivo e KDF fraco escolhido pelo utilizador do modelo de ameaça (`THREAT_MODEL.md:88-92`). Justificação: o ArcaMea assume host/SO/cliente hostis; esses casos são centrais, não periféricos.
6. **Rejeitar** aceitação automática de convites de emergency access sem gesto do utilizador (`accounts.rs:689-693`). Justificação: ao usar Shamir 2-de-3 ou recuperação por contacto, a aceitação tem de ser confirmada com fingerprint (A.5) e explicitamente visível.

### D.12 Grau de evidência

Templates Handlebars, `config.rs`, trechos de `accounts.rs`, `THREAT_MODEL.md`, `SECURITY.md` e `README.md` lidos diretamente. A web vault empacotada não está no clone, logo todas as afirmações sobre onboarding/2FA do utilizador final são "não encontrado no clone". Recomendações D.11 são [INFERENCE].

---

## Tabela final — decisões consolidadas para o ArcaMea

| Tema | Evidência Bitwarden | Decisão ArcaMea | Porquê (thumbprint) |
|---|---|---|---|
| Fill ao carregar página | default off + verificação no fill (`autofill.design.md:34-43`) | **Adotar** | Gesto do utilizador é a barreira contra página hostil |
| Fill em aba de fundo | recusado, só tab *hot* (`autofill.design.md:21-29`) | **Adotar** | Evita entregar credencial onde o utilizador não está a olhar |
| Auto-submit | hosts aprovados, recheck por passo (`autofill.design.md:70-83`) | **Adotar com cautela** | Só com allowlist local explícita; nunca por domínio parcial |
| Reprompt em fill automático | recusado (`default-orchestrator.ts:536-555`) | **Adotar** | Automação não pode aceitar risco por ninguém |
| UI injetada | `event.isTrusted` (`event-security.ts:4-12`) | **Adotar** | Mínimo contra clique sintético da página |
| Matching de origem | base domain por default (`domain-settings.service.ts:77-82`) | **Rejeitar** | Origem exata por default no ArcaMea |
| Host visível no login | só no erro (`login.component.ts:392-399`) | **Adotar e reforçar** | Mostrar host/últimos dígitos do email antes da senha |
| Salt = email | usado e não explicado (`input-password.component.ts:341-354`) | **Rejeitar + explicar** | Salt previsível exige comunicação; ArcaMea usa salt aleatório por registo |
| KDF do servidor | prelogin devolve parâmetros (`AccountsController.cs:237-241`) | **Rejeitar** | Servidor hostil pode degradar; fixar localmente com piso |
| Medidor zxcvbn | local, com email/nome, 5 níveis (`password-strength.service.ts:23-46`) | **Adotar** | Feedback útil sem depender de rede |
| Lookup de brecha | API externa + "safe" toast (`audit.service.ts:80-94`, `messages.json:3116`) | **Adotar só como opcional** | Nunca afirmar "seguro" por ausência de match |
| Aviso fraca/exposta | diálogo aceitável (`input-password.component.ts:482-510`) | **Adotar** | Informa sem bloquear |
| Dica de senha | enviada por email, lida pelo servidor (`AccountsController.cs:116-122`) | **Rejeitar** | Substituir por frase de backup local/Shamir 2-de-3 |
| Emergency access | atraso + email + revoke + fingerprint (`EmergencyAccess/readme.md:41-80`) | **Adotar** | Melhor análogo de procedimento anti-coerção |
| Takeover desliga 2FA | documentado (`EmergencyAccess/readme.md:5-7,60-74`) | **Rejeitar em silêncio** | Exigir re-enrollment e aviso explícito |
| Backup code 2FA | um código, desativa todos fatores (`UserService.cs:773-793`) | **Rejeitar** | Códigos numerados de uso único no ArcaMea |
| WebAuthn UV | `Discouraged` (`StartTwoFactorWebAuthnRegistrationCommand.cs:61-74`) | **Rejeitar** | FIDO2 deve exigir verificação do utilizador |
| TOTP clock skew | ±1 passo, anti-replay 2 min (`AuthenticatorTokenProvider.cs:46-64`) | **Adotar** | Robustez sem enfraquecer |
| Diagnóstico de relógio | limiar 15 s no admin (`diagnostics.hbs:188-200`) | **Adotar** | Visível antes de culpar o utilizador |
| Biometria invalidada | exige senha-mestre (`LockPage.xaml:140-145`) | **Adotar** | Falha de confiança não deve virar atalho |
| 5 PINs → logout | (`LockPageViewModel.cs:352-366`) | **Rejeitar** | Backoff em vez de negação de serviço |
| Clipboard default mudou | notificação in-app (`autofill.component.html:38-56`) | **Adotar** | Comunicar mudanças de default de segurança |
| Screenshot | opt-out, default permitir (`desktop-settings.service.ts:122-127`) | **Adotar como opt-in forçado** | Cliente hostil: bloquear por default |
| Travel/duress/hidden vault | ausente em todos os clones | **Decisão em aberto, local-first** | Não delegar ao servidor; evitar "segurança por ofuscação" |
| Web vault servido pelo servidor | admitido como não protegido (`THREAT_MODEL.md:23-25`) | **Rejeitar para operações críticas** | Servidor hostil; verificar bundle/assinar cliente |
| Threat model + disclosure | `THREAT_MODEL.md`, `SECURITY.md` | **Adotar** | Controlo não-código de baixo custo e alto valor |

**Grau de evidência global:** código e ficheiros de UI lidos diretamente nos quatro clones para todas as secções marcadas com `caminho:linha`; documentação local (`SECURITY.md`, `THREAT_MODEL.md`, readmes de domínio) para controlos não-código; ausências assinaladas como "não encontrado no clone" (principalmente web vault, UI de enrollment 2FA, UI de emergency access e operações de backup). Todas as recomendações "Adotar/Rejeitar" são [INFERENCE] fundamentada nessas citações, não afirmações sobre versões atuais do produto Bitwarden.
