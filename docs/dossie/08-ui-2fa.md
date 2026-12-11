# 08 — UI e fatores humanos da 2FA

Recorte de segundo nível do dossiê: não pergunta "qual criptografia?", mas **que decisões de interface e de procedimento humano impedem que a criptografia seja traída**. Assume-se o modelo ArcaMea: anfitrião/SO/cliente hostis, 1–10 utilizadores, 10–20 anos de vida, cofre zero-knowledge com VMK+RK por registo, Argon2id, XChaCha20-Poly1305, OPAQUE, TOTP/HOTP, FIDO2 opcional, senha-mestre de backup e Shamir 2-de-3 em aberto.

Método: apenas ficheiros presentes nos clones sob `_ref/<nome>/`. Quando uma capacidade não existe ou não é verificável no clone, diz-se explicitamente. Citações `caminho:linha` são relativas à raiz do ArcaMea. Não se executaram builds nem testes.

---

## google-authenticator

### 1. Superfícies UI encontradas
iOS legado (Objective-C): `Classes/OTPAuthURLEntryController.m` (entrada manual e scanner), `Classes/OTPAuthAppDelegate.m` (confirmação e gravação), `Classes/RootViewController.m` (lista, relógio, gestos de copiar), `Classes/OTPTableViewCell.m` (código, aviso de expiração, cópia), `Classes/OTPWelcomeViewController.m`, `Classes/OTPAuthBarClock.m`, recursos em `Resources/*.lproj/Localizable.strings` e `Resources/Hints.html`. BlackBerry: `mobile/blackberry/src/com/google/authenticator/blackberry/AuthenticatorScreen.java`, `CheckCodeScreen.java`, `EnterKeyScreen.java`. Android: só um README que remete para outro repositório (`mobile/android/README:1-3`) — código Android **não encontrado no clone**.

### 2. Onboarding e criação da senha-mestre
Não há senha-mestre: a app é apenas geradora de OTP. O fluxo de entrada manual mostra `Account:` e `Key:`, botão *Scan Barcode*, e segmentação *Time Based / Counter Based* (`OTPAuthURLEntryController.m:90-111`); o campo é limpo ao entrar e o botão *Done* começa desativado, ativando assim que há qualquer caractere na chave (`OTPAuthURLEntryController.m:123-128`, `:401-410`). A chave é decodificada em Base32 e, se válida, o OTP é gerado como prova local (`OTPAuthURLEntryController.m:230-251`); chave inválica/ausente produz alerta explícito (`OTPAuthURLEntryController.m:252-275`; strings `:17-24`). **Feedback de entropia, confirmação de segredo repetido e avisos de força: não encontrados no clone** — o "comprimento > 0" é o único critério de aceitação. Defaults documentados: SHA1, 6 dígitos, período 30 s, segredo ≥128 bits (`mobile/ios/README:17-30`).

### 3. Preenchimento e proteção anti-phishing
O identificador mostrado é o `label` do `otpauth://`; o parser reconhece apenas `algorithm`, `secret`, `counter`, `digits` (`OTPAuthURL.m:30-37`, `:99-150`) — não há chave `issuer` nessa lista, portanto o clone não mostra domínio/issuer verificado; o texto do alerta de URL pergunta apenas pelo *nome* do token (`OTPAuthAppDelegate.m:146-165`; `Localizable.strings:11-16`). Há um gesto do utilizador no fluxo de URL externa (Sim/Não) e no fluxo manual (Done), **mas no fluxo de QR o delegado é chamado diretamente após decodificar, sem diálogo de confirmação** (`OTPAuthURLEntryController.m:425-438`). O nome é editável na célula e gravado no keychain (`OTPTableViewCell.m:188-195`). Não há ligação criptográfica entre o código gerado e o domínio visitado: não há anti-phishing no sentido WebAuthn; **matching de origem não encontrado no clone**.

### 4. Geração de senhas e avisos de fraqueza/reutilização
A app gera apenas HOTP/TOTP (`OTPGenerator.m:26-145`, `TOTPGenerator.m:29-64`), não gera senhas de cofre nem reutilização; **avisos de reutilização não encontrados no clone**. O único sinal de "fraqueza temporal" é visual: o relógio fica vermelho nos últimos 12,5% do período (`OTPAuthBarClock.m:63-87`) e a célula faz fade para o código antigo antes da troca (`OTPTableViewCell.m:338-350`).

### 5. Recuperação e backup
Explicitamente ausente por desenho: “There are **no account backups** in any of the apps by design.” (`README.md:17`). Aviso adicional de que o código diverge do que está nas lojas (`README.md:19-20`). Não há visualização única, confirmação de gravação, impressão ou verificação de backup — **não encontrados no clone**. Os segredos ficam no keychain (`OTPAuthAppDelegate.m:111-115`, `:173-180`).

### 6. 2FA
A app *é* o segundo fator; não há enrollment de WebAuthn/PIN/biometria. O período por defeito é 30 s, com limite superior de 300 s na inicialização (`TOTPGenerator.m:29-31`, `:41-47`).

### 7. Coerção/duress
**Ausente no clone**: não há vault oculto, PIN de duress, modo viagem, acesso de emergência com atraso, nem negação plausível. A interface mostra todos os tokens na lista (`RootViewController.m:59-105`).

### 8. Estados de erro
Alertas de chave inválida, chave obrigatória e código de barras inválido (`OTPAuthURLEntryController.m:252-275`, `:439-456`), com botão *Try Again*. Não há estados de sync, conflito, rollback, offline, KDF fraco ou sessão expirada — **não encontrados no clone**. Ao voltar ao foreground, a célula recalcula o código para não mostrar valor obsoleto (`OTPTableViewCell.m:316-324`).

### 9. Higiene visível
O código pode ser copiado por toque longo/duplo (`RootViewController.m:91-104`, `:113-126`) para a área de transferência geral (`OTPTableViewCell.m:161-181`, `:217-220`) — sem limpeza posterior, aviso ou expiração visíveis. O relógio para quando a app sai de cena (`OTPAuthBarClock.m:141-148`). **Bloqueio por inatividade e higiene de memória: não encontrados no clone.**

### 10. Controlos não-código
README com âmbito e limitações (`README.md:1-28`), licença Apache-2.0 (`LICENSE`), guia iOS com formato URI (`mobile/ios/README:1-36`), dicas de leitura de QR (`Resources/Hints.html:9-20`). **SECURITY.md, política de divulgação e builds reproduzíveis: não encontrados no clone.**

### 11. Decisões para o ArcaMea
- **Adotar**: exigir confirmação explícita com issuer + conta antes de guardar um TOTP; o QR do Google Authenticator guarda sem confirmar (`OTPAuthURLEntryController.m:433-438`) enquanto o URL handler confirma (`OTPAuthAppDelegate.m:146-165`) — uniformizar no ArcaMea.
- **Adotar**: barra/anel de expiração e aviso visual antes da rotação (`OTPAuthBarClock.m:81-87`; `OTPTableViewCell.m:338-350`) para reduzir erro do utilizador no cliente hostil.
- **Adotar**: recalcular TOTP ao voltar ao foreground (`OTPTableViewCell.m:316-324`); essencial quando o relógio do dispositivo pode ser alterado.
- **Rejeitar**: cópia irrestrita para clipboard (`OTPTableViewCell.m:217-220`) — no ArcaMea, cópia com gesto, curto prazo e aviso.
- **Rejeitar**: ausência de backup por desenho (`README.md:17`) para a senha-mestre/VMK; o ArcaMea precisa de backup verificável (Shamir/senha de backup), não de "sem backup".

---

## pquerna-otp

### 1. Superfícies UI encontradas
**Nenhuma.** É uma biblioteca Go: `otp.go`, `totp/totp.go`, `hotp/hotp.go`, `doc.go`, `example/main.go`. O único "front" é um programa de demonstração em terminal (`example/main.go:16-32`, `:50-79`). Não há templates, views, ficheiros de recursos nem comandos com prompts além de `fmt.Print("Enter Passcode: ")` (`example/main.go:27-32`).

### 2. Onboarding e criação da senha-mestre
A API dita o fluxo em prosa: gerar chave, **mostrar segredo e QR**, validar um código, gravar segredo no backend, fornecer códigos de recuperação (`README.md:22-31`; `doc.go:26-56`). `Generate` exige `Issuer` e `AccountName` (`totp/totp.go:157-165`) e produz URL `otpauth://totp/<issuer>:<conta>?...` com issuer, período, algoritmo e dígitos (:183-209). Não há feedback de entropia nem confirmação: o segredo é aleatório de 20 bytes por defeito (`totp/totp.go:171-181`), 10 bytes para HOTP (`hotp/hotp.go:199-209`). O `doc.go:21-24` avisa que o segredo tem de ser guardado cifrado e **não pode ser hashado como uma senha** — decisão de UI implícita: mostrar uma vez, nunca deduzir do login.

### 3. Preenchimento e anti-phishing
A biblioteca não valida domínio nem origem; `Validate` recebe apenas `(passcode, secret)` (`totp/totp.go:37-50`). O exemplo imprime `Issuer`, `Account Name` e `Secret` no terminal (`example/main.go:16-24`), o que ajuda o utilizador a conferir a conta, mas não é proteção contra phishing. **Matching de origem e exigência de gesto do utilizador: não encontrados no clone** (o "prompt" é `bufio.NewReader(os.Stdin)`, `:27-32`).

### 4. Geração de senhas e avisos
Gera códigos HOTP/TOTP com truncamento RFC 4226 e comparação em tempo constante (`hotp/hotp.go:97-145`, `:149-165`). Normaliza segredo Base32 sem padding e em minúsculas (`hotp/hotp.go:81-95`) — decisão de UX escondida: aceitar variações de formato em vez de culpar o utilizador. Não gera senhas nem deteta reutilização; **avisos de fraqueza/reutilização não encontrados no clone**.

### 5. Recuperação e backup
A README recomenda códigos de recuperação de uso único quando o telemóvel se perde (`README.md:48-51`) e inclui esse passo no enrollment (`README.md:31`), mas **nenhuma implementação de recovery codes existe no clone**. A responsabilidade é toda da aplicação chamadora.

### 6. 2FA
Skew de 1 período em `Validate` (`totp/totp.go:37-49`), com aviso no código de que valores >1 são "likely sketchy" (`totp/totp.go:64-78`); `ValidateCustom` testa o contador atual e os vizinhos simétricos (`totp/totp.go:99-131`). O código-fonte usa `time.Now().UTC()` (`totp/totp.go:41`), logo não compensa relógio hostil do cliente por si só.

### 7. Coerção/duress
**Ausente no clone** (biblioteca de primitivas; nenhum estado de sessão, vault ou PIN).

### 8. Estados de erro
Erros tipados apenas para Base32 inválido e comprimento inesperado (`otp.go:38-41`; `hotp/hotp.go:150-154`, `:92-95`). Não há rate limit, lockout, conflito, rollback, biometria ou sessão — **não encontrados no clone**. Nota de UI: `Validate` descarta o erro com `rv, _ :=` (`totp/totp.go:38`), pelo que a aplicação não consegue distinguir "código errado" de "segredo mal formado" sem chamar `ValidateCustom`.

### 9. Higiene visível
O QR é gerado por `Key.Image` (`otp.go:78-94`) e o exemplo escreve `qr-code.png` com permissão `0644` e imprime o segredo em claro (`example/main.go:19-21`) — mau precedente para o ArcaMea. Não há clipboard, bloqueio por inatividade ou limpeza de memória — **não encontrados no clone**.

### 10. Controlos não-código
README com fluxo de enrollment e recuperação (`README.md:20-51`), documentação de pacote (`doc.go:18-71`), licença Apache-2.0, issues/PRs como canal (`README.md:54-56`). **Política de vulnerabilidades, auditoria e builds reproduzíveis: não encontrados no clone.**

### 11. Decisões para o ArcaMea
- **Adotar**: a sequência explícita "gerar → mostrar → validar primeiro código → só então gravar" (`README.md:27-31`; `doc.go:49-56`) como porta de ativação do TOTP no cofre.
- **Adotar**: janela de skew pequena e configurável, com o aviso "valores >1 são suspeitos" (`totp/totp.go:64-78`), em vez de tolerância arbitrária.
- **Rejeitar**: o exemplo de terminal que imprime o segredo e grava QR com `0644` (`example/main.go:19-21`) — no ArcaMea, segredo apenas dentro da UI autenticada, nunca em ficheiro legível.
- **Rejeitar**: `Validate` que engole erros (`totp/totp.go:38`) — mensagens de erro distintas são necessárias para não confundir drift com segredo corrompido.
- **Adotar (com implementação própria)**: a recomendação de códigos de recuperação (`README.md:48-51`), pois a biblioteca não os fornece.

---

## libfido2

### 1. Superfícies UI encontradas
Não há GUI. Superfícies: biblioteca C (`src/`), ferramentas CLI (`tools/fido2-cred.c`, `fido2-assert.c`, `fido2-token.c`, `pin.c`, `credman.c`, `util.c`) e manuais (`man/fido2-cred.1`, `fido2-assert.1`, `fido2-token.1`, `fido_*.3`). `README.adoc:15` remete para `examples/` como documentação de uso.

### 2. Onboarding e criação da senha-mestre
O "onboarding" é a criação/alteração do PIN do autenticador: `fido2-token -S` pede PIN com `readpassphrase(..., RPP_ECHO_OFF)`, pede-o duas vezes, recusa PINs diferentes e impõe 4–63 caracteres (`tools/pin.c:20-77`, em especial `:32-61`). A alteração pede PIN atual + novo + confirmação (`tools/pin.c:81-156`). **Não há barra de entropia**: a única validação é comprimento e igualdade. Defaults da UI CLI: prompt no tty se disponível, senão stdin (`man/fido2-token.1:405-413`).

### 3. Preenchimento e anti-phishing
A proteção é criptográfica e o utilizador vê pouco: o challenge é vinculado ao RP ID pelo autenticador; a CLI não mostra domínio nenhum — só `Enter PIN for <argv[0]>: ` (`tools/cred_make.c:245-257`, `tools/util.c:37-65`). O que a UI *deveria* mostrar é inferido da info do dispositivo: `pin complexity policy url`, `pin retries`, `uv retries`, `pin change required`, `minpinlen/maxpinlen`, `long touch for reset` (`tools/token.c:476-525`). A CLI de reset **não pede confirmação** (“`fido2-token -R` … will NOT prompt for confirmation”, `man/fido2-token.1:296-300`) e o fluxo físico depende do fabricante: em Yubico, reset só nos primeiros 5 s após alimentação e com toque confirmatório em 30 s (`man/fido2-token.1:420-426`) — exemplo claro de controlo não-código que impede erro do utilizador.

### 4. Geração de senhas e avisos
Não gera senhas. Há, contudo, gestão de PIN: `-S -l <n>` define comprimento mínimo e `-S -f` força mudança (`man/fido2-token.1:376-385`). A ferramenta expõe declaradamente a política de complexidade do dispositivo (`tools/token.c:494-502`), mas **não avisa sobre PIN fraco** além do comprimento — o utilizador pode escolher "1234".

### 5. Recuperação e backup
**Não encontrado no clone**: não há códigos de backup, export, recuperação assistida nem "chave de recuperação" na CLI. O que existe é revogação local: apagar credencial residente com `fido2-token -D -i <id> <device>` pedindo PIN (`man/fido2-token.1:160-168`), apagar biometria com `-D -e` (:197-205) e listar credenciais com `-B`/credman pedindo PIN (`tools/credman.c:151-181`). Perder o dispositivo = perder a credencial; não há procedimento de emergência documentado no clone.

### 6. 2FA
`fido2-cred -M` cria credencial; `-r` cria residente/discoverable (`man/fido2-cred.1:174-178`); `-v` pede user verification e `-t uv=true|false` / `-t pin=true|false` controlam UV e prompt de PIN (`man/fido2-cred.1:188-195`, `:206-209`). Se o autenticador exigir PIN e não estiver em modo quiet, a CLI pergunta (`man/fido2-cred.1:73-87`; `tools/cred_make.c:242-258`). Para asserções, `-p` pede PIN e exige UV verificada na validação (`man/fido2-assert.1:176-178`). O código volta a tentar com PIN em `FIDO_ERR_PIN_REQUIRED`, `UV_BLOCKED`, `UV_INVALID` e `UNAUTHORIZED_PERM` (`tools/util.c:627-643`) — mensagens de erro do autenticador mapeadas para uma decisão de UI concreta.

### 7. Coerção/duress
**Ausente no clone**: nenhum PIN de duress, modo viagem, cofre oculto ou negação plausível. O mecanismo mais próximo é o toque físico obrigatório e os limites de tentativas (visíveis em `pin retries`/`uv retries`, `tools/token.c:486-510`), que são barreiras contra uso remoto, não contra coerção presencial.

### 8. Estados de erro
A CLI usa códigos de saída 0/1 (`man/fido2-cred.1:103-108`; `man/fido2-token.1:415-416`), mensagens `fido_strerr(r)` (`tools/pin.c:64-66`) e `errx(1, ...)` (`tools/cred_make.c:261-262`). Não há sync/conflito/rollback/offline/sessão. Há sim estado de bloqueio do dispositivo: retries e "pin change required" (`tools/token.c:486-492`), e erro `FIDO_ERR_UV_BLOCKED` tratado no retry (`tools/util.c:634-640`). **Biometria falhada → não há mensagem dedicada no clone**, apenas o código de erro genérico.

### 9. Higiene visível
Echo desligado no PIN (`tools/pin.c:38-52`) e zeragem explícita das buffers (`explicit_bzero` em `tools/pin.c:74-75`, `:154-156`; `tools/cred_make.c:260`; `freezero` em `tools/util.c:61`). **Clipboard, screenshot e bloqueio por inatividade: não encontrados no clone** — são responsabilidade da aplicação que usar a biblioteca.

### 10. Controlos não-código
`SECURITY.md:1-5` dá email de divulgação (security@yubico.com) e chave PGP; `README.adoc:146-151` define issues vs. segurança; tarballs assinados e versão 1.17.0 (`README.adoc:39-43`); badges de CI/fuzzing (`README.adoc:3-7`); hardening por defecto (`ENABLE_HARDENING=ON`, `README.adoc:113-133`); nota de DLLs em diretório não gravável no Windows (`README.adoc:93-97`). **Auditoria independente e builds reproduzíveis: não encontrados no clone.**

### 11. Decisões para o ArcaMea
- **Adotar**: confirmar PIN novo duas vezes e validar comprimento antes de gravar (`tools/pin.c:43-61`); aplicar o mesmo padrão à senha-mestre de backup.
- **Adotar**: expor ao utilizador retries, UV e "pin change required" antes de cada operação sensível (`tools/token.c:486-516`) — transforma estado opaco do dispositivo em decisão informada.
- **Adotar**: exigir UV `required` para FIDO2 no cofre (o `preferred` deixa o utilizador pensar que verificou identidade quando não verificou, `man/fido2-cred.1:188-209`).
- **Rejeitar**: operações destrutivas sem confirmação, como `fido2-token -R` (`man/fido2-token.1:296-300`); no ArcaMea, revogação de chave exige diálogo + gesto + registo de auditoria.
- **Rejeitar**: PIN de 4 dígitos por defeito (`tools/pin.c:59`) como "seguro" — o ArcaMea deve dizer explicitamente que o PIN do autenticador não é a senha-mestre.

---

## privacyidea

### 1. Superfícies UI encontradas
WebUI Angular em `privacyidea/static/src/app/`: inscrição (`components/token/token-enrollment/enroll-totp`, `enroll-webauthn`, `enroll-passkey`, `enroll-push`), verificação (`token-verify-enrollment`, `token-details/verify-enrollment`), diálogo de dados divulgados uma vez (`token-enrollment-data/otp-key`, `qr-code-text`), lost token (`token-details-actions/lost-token`), sessão (`interceptor/unauthorized`, `services/session-timer`). App de smartphone à parte (`pi-authenticator`, secção própria). Documentação extensa em `doc/policies/`, `doc/tokens/`, `doc/conditional_access/`, `doc/webui/`.

### 2. Onboarding e criação da senha-mestre
No enroll TOTP o admin escolhe gerar a chave no servidor e mostrar QR, ou introduzir a chave; há ainda *two-step enrollment* opcional (`enroll-totp.component.html:19-49`). Validação de UI avisa que alguns apps só suportam 6 dígitos e SHA1 (`:61-64`, `:74-77`) — redução concreta de erro do utilizador. A政策 `verify_enrollment` exige um OTP válido antes de ativar o token; até lá o token não autentica (`doc/policies/enrollment.rst:601-620`), e a UI mostra "to activate your token you still need to verify the enrollment" (`token-verify-enrollment.component.html:38-65`). O QR contém o segredo e a UI avisa: "You need to protect it" e "If you are in doubt, that someone else saw it, please regenerate the QR Code, when no one else is watching" (`qr-code-text.component.html:24-33`); há botão de regenerar (`token-enrollment-data.component.html:35-44`, lógica em `token-enrollment-data.component.ts:111-151`). A chave é recolhida num accordion (`otp-key.component.html:19-31`). Não há senha-mestre: o PIN do token é opcional e configurável por política (`doc/policies/enrollment.rst:167-206`).

### 3. Preenchimento e anti-phishing
Push: o telemóvel verifica assinatura do servidor sobre `nonce|uri|serial|question|title|sslverify` antes de mostrar o pedido (`pi-authenticator/lib/model/push_request/push_default_request.dart:61`, verificação em `push_request.dart:108-167`) e o `sslVerify` está incluído nos dados assinados. O texto da notificação pode incluir `{client_ip}`, `{ua_browser}`, `{ua_string}`, `{action}`, `{time}`, `{date}`, `{url}` (`doc/policies/authentication.rst:828-853`) — é o mecanismo pelo qual o utilizador vê *quem* pediu o login. Título não substitui tags (`doc/policies/authentication.rst:884-889`), e tags inexistentes fazem cair para "Do you want to confirm the login?" (`:855-864`): se o admin configurar mal, a informação desaparece sem erro visível. WebAuthn/passkey são descritos na UI como "phishing-resistant" (`privacyidea/static/src/app/utils/token.utils.ts:188`, `:195`) e `doc/tokens/tokentypes/passkey.rst:12-13`. O WebUI encerra sessão perante 401 com aviso explícito (`interceptor/unauthorized/unauthorized.interceptor.ts:26-50`) e avisa 30 s antes do expiry (`services/session-timer/session-timer.service.ts:87-97`).

### 4. Geração de senhas e avisos de fraqueza/reutilização
O servidor gera segredos HOTP/TOTP (10/20 bytes implícitos nas opções de enrollment), mas não é um gerador de senhas de cofre. A política `losttoken_PW_length` (default 16) e `losttoken_PW_contents` (default Base58) controla a senha temporária, com aviso de que misturar `8` com `C` duplica caracteres e enviesa a distribuição (`doc/policies/enrollment.rst:368-405`). Replay de OTP é bloqueado: um contador já usado é recusado e registado (`privacyidea/lib/tokens/totptoken.py:358-362`). **Feedback de entropia em tempo real: não encontrado no clone.**

### 5. Recuperação e backup
Fluxo de *lost token* assistido por admin: botão "Lost This Token?" com confirmação "Mark Token as Lost", gera token de senha temporário, copia o PIN antigo sem o admin o conhecer, desativa o token antigo (`doc/webui/token_details.rst:26-37`; diálogo em `lost-token.component.html:25-43`). A senha é mostrada **uma única vez** com aviso em negrito "The password can not be shown again later!" e data de validade (`lost-token.component.html:55-76`); o diálogo não pode ser fechado enquanto a senha está visível (`lost-token.component.ts:59-64`). Repetir o processo invalida a senha anterior (`doc/webui/token_details.rst:55-57`). Revogação (`revoke`) desativa e bloqueia o token, que só pode ser apagado (`doc/policies/admin.rst:124-133`); re-inscrição por admin com novo segredo via `token_rollover` (`doc/policies/admin.rst:198-221`). **Logout remoto geral: não encontrado no clone.**

### 6. 2FA
Enrollment WebAuthn/passkey mostra instruções explícitas ("pressionar botão ou voltar a ligar o autenticador; procurar diálogo do SO") e explica que falhar é possível se o dispositivo não suportar WebAuthn (`token-enrollment-first-step-dialog.component.html:35-45`). UV no enrollment e na autenticação são políticas separadas, `required|preferred|discouraged` (`doc/policies/enrollment.rst:757-786`; `doc/policies/authentication.rst:1334-1367`), com aviso de que `required` só faz sentido com authenticators que suportam UV. Passkey é sempre residente e o login na WebUI exige UV mesmo com `preferred` (`doc/tokens/tokentypes/passkey.rst:20-38`); sem UV, o seletor de contas pode mostrar "Passkey 1"/"Unknown" porque o autenticador não liberta nomes (`doc/policies/authentication.rst:1369-1375`; `doc/tokens/tokentypes/passkey.rst:46-55`). A política `webauthn_avoid_double_registration` não conta tokens revogados, mas conta desativados (`doc/policies/enrollment.rst:1065-1079`).

### 7. Coerção/duress
**Ausente no clone**: não há PIN de duress, vault oculto, modo viagem, nem acesso de emergência com atraso/notificação. O mecanismo mais próximo é o *push decline* com razão `unknown_trigger` — o utilizador pode reportar que não iniciou o pedido (`doc/tokens/tokentypes/push.rst:106-143`) — e as condições de事件 handler que transformam esse reporte em notificação ao helpdesk, desativação de token ou incremento de contador: "PUSH fatigue mitigations" (`doc/eventhandler/index.rst:507-522`). É mitigação de *push bombing*, não de coerção presencial.

### 8. Estados de erro
Failcounter por token com clear automático (`doc/faq/brute-force.rst:8-20`; `doc/configuration/system_config.rst:37-64`), `auth_max_fail` com janela (`doc/policies/authorization.rst:305-325`), rate limits por utilizador/IP com *dry run* antes de aplicar (`doc/conditional_access/policies.rst:406-454`). Mensagens: por omissão, recusa de conditional access diz apenas "Authentication failed." e não revela bloqueio nem duração; a policy `show_default_ca_error_message` é opt-in (`doc/conditional_access/error_messages.rst:7-40`, `:99-101`); `hide_specific_error_message` e `hide_auth_error_status` uniformizam ainda mais (`doc/policies/authentication.rst:1492-1512`; `doc/policies/hardening.rst:29-52`). Admin pode desbloquear por CLI (`doc/installation/system/pi-manage.rst:220-221`), e há escape hatch quando uma política bloqueia o próprio WebUI (`doc/faq/policies.rst:7`). Sync/offline/rollback: **não encontrados como estados de UI de autenticação no clone**.

### 9. Higiene visível
`logout_time` (default 120 s de inatividade) e `timeout_action` (`doc/policies/webui.rst:135-164`); aviso de sessão a expirar 30 s antes (`session-timer.service.ts:87-97`); sessão invalidada com aviso e logout automático (`unauthorized.interceptor.ts:40-50`). O WebUI bloqueia o fecho do diálogo enquanto dados sensíveis ainda podem ser vistos (`token-enrollment-last-step-dialog.component.ts:139-146`). **Clipboard, screenshot e memória: não encontrados no clone.**

### 10. Controlos não-código
`SECURITY.md:1-13` descreve SAST/SCA/lint, push protection e testes; `:15+` canais de divulgação. Práticas detalhadas em `doc/faq/security-practices.rst`: Bandit/CodeQL/OSV/Ruff/Zizmor (`:22-51`), testes com MariaDB e PostgreSQL e cobertura de replay/failcounter/FIDO2 (`:53-74`), pinning SHA-256 de dependências (`:76-88`), Argon2 e comparação constante (`:92-112`). Dry-run de políticas (`doc/conditional_access/policies.rst:425-454`) e admin de locks (`doc/conditional_access/index.rst:38-49`) são controlos operacionais. **Auditoria independente e builds reproduzíveis: não encontrados no clone.**

### 11. Decisões para o ArcaMea
- **Adotar**: obrigar verificação do primeiro OTP antes de ativar qualquer TOTP (`doc/policies/enrollment.rst:601-620`), com o mesmo padrão do `example/main.go` do pquerna.
- **Adotar**: mostrar IP/agente/hora/URL no pedido de aprovação e *exigir* que esses campos existam — a queda silenciosa para texto genérico do privacyIDEA (`doc/policies/authentication.rst:855-864`) é uma armadilha.
- **Adotar**: razão de recusa `unknown_trigger` + ligação a notificação/revogação (`doc/tokens/tokentypes/push.rst:106-143`; `doc/eventhandler/index.rst:507-522`) como resposta a push bombing.
- **Adotar**: visualização única com aviso e bloqueio de fecho para o código de recuperação (`lost-token.component.html:68-76`; `lost-token.component.ts:59-64`).
- **Rejeitar**: depender do utilizador para "configurar bem" o texto de push — no ArcaMea os campos de origem são obrigatórios e renderizados pela app, não por política de admin.

---

## pi-authenticator

### 1. Superfícies UI encontradas
App Flutter/Dart: diálogos de push (`lib/widgets/dialog_widgets/push_request_dialogs/`), listener (`lib/widgets/push_request_listener.dart`), widgets de token (`lib/views/main_view/main_view_widgets/token_widgets/`), modelos de pedido e razão de recusa (`lib/model/push_request/`), autenticação local (`lib/utils/lock_auth.dart`), settings de push (`lib/views/settings_view/settings_groups/settings_group_push_token/`), localização (`lib/l10n/app_en.arb`).

### 2. Onboarding e criação da senha-mestre
A app não cria senha-mestre; cria/importa tokens. O rollout push tem estados explícitos e visíveis — gerar par de chaves, receber Firebase token, enviar chave pública, analisar resposta, concluir — com mensagens de falha por etapa (`lib/l10n/app_en.arb:2212-2226`). O enrollment push é QR em duas fases no servidor (`privacyidea/doc/tokens/tokentypes/push.rst:53-75`), e o diálogo mostra "not completely enrolled yet" com link e aviso de que o telemóvel precisa de internet (`privacyidea/privacyidea/static/src/app/components/token/token-enrollment/token-enrollment-firtst-step-dialog/token-enrollment-first-step-dialog.component.html:47-65`). No app, importação de backups de outras apps vem com avisos de segurança; por exemplo, QR de exportação do Google Authenticator é marcado "⚠ It is not safe to save the QR code on your device, as the tokens are not encrypted! ⚠" (`app_en.arb:2019`) e recomenda-se apagar exports não cifrados (`:2017`). **Feedback de entropia/confirmação de segredo: não encontrado no clone.**

### 3. Preenchimento e anti-phishing
Cada push é verificado contra a chave pública do servidor gravada no token, incluindo nonce, URI, serial, pergunta, título e `sslverify` (`lib/model/push_request/push_default_request.dart:61`; `lib/model/push_request/push_request.dart:108-167`). A UI mostra o emissor e a conta quando o servidor não envia pergunta: "Sent by {issuer} for your account: “{account}“" (`app_en.arb:2208`), e o cabeçalho do diálogo usa o serial quando o título é o genérico "privacyIDEA" (`push_request_header.dart:29-41`). A pergunta de recusa é explícita: "Was this request triggered by you?" com opções "Yes / but discard it" e "No / decline it" (`app_en.arb:2210`, `:1869`; `push_decline_confirm_dialog.dart:72-132`). A recusa é assinada e negociada por capacidades (`push_request.dart:187-197`; `decline_reason.dart:21-33`). **Nota de fraqueza**: se o servidor envia texto arbitrário como `question`, a app mostra esse texto em vez de issuer/conta (`push_request_base_info.dart:38-44`) — um atacante que consiga assinar um pedido pode alterar a narrativa, embora não o nonce/URI assinados.

### 4. Geração de senhas e avisos
Não gera senhas de cofre; mostra e incrementa OTP. O código HOTP é apresentado agrupado para leitura e copiado por toque (`hotp_token_widget_tile.dart:51-76`), com **cooldown de 5 s na cópia** (`:52-61`). O TOTP tem contagem decrescente e zonas de aviso/crítico (`totp_token_widget_tile.dart:64`, `:125-130`; `totp_token_widget_tile_countdown.dart:39-47`). **Avisos de reutilização de senha: não encontrados no clone.**

### 5. Recuperação e backup
Exportação cifrada com palavra-passe: "Enter a password to encrypt the tokens. This password will be required to import the tokens." (`app_en.arb:1942`); ao importar, "The tokens are encrypted. Please enter the password to decrypt them." (`:2278`) e erro de chave corrompida com instrução clara (`decryptErrorContent`, `:1918`). Tokens que podem ser privacyIDEA não são exportáveis; a UI explica que é preciso contactar o administrador para obter novo QR (`app_en.arb:2236-2238`). Aviso de "Important information" antes de exportar (`:1970-1971`). Tokens ocultos não aparecem na lista e continuam visíveis em ecrã separado (`:2004-2005`, `:2044`).

### 6. 2FA
A app protege ações com autenticação do SO: aceitar/recusar push pede auth se o token estiver locked (`push_request_dialog.dart:93-99`, `:134-144`); descartar pedido pede auth se o token estiver oculto (`:155-194`); exportar token bloqueado pede auth (`app_en.arb:1966`). O modo de autenticação é global (PIN, biometria ou qualquer) (`lock_auth.dart:44-58`, `:99-125`; `app_en.arb:1849`, `:2172`), com erros dedicados quando biometria não está configurada/suportada (`app_en.arb:1865-1868`). **Não há enrollment de FIDO2 na app** — o clone é consumidor de push/OTP, não autenticador WebAuthn.

### 7. Coerção/duress
**Ausente no clone**: não há PIN de duress, modo viagem, cofre oculto com senha distinta, nem acesso de emergência com atraso. "Hide push tokens" (`app_en.arb:2004-2005`) esconde tokens da lista principal, mas **não é negação plausível**: os tokens continuam num ecrã separado e a autenticação é a mesma.

### 8. Estados de erro
Rollout com falha por etapa e botão de retry (`app_en.arb:2212-2226`, `:2211`), "server could not be reached" e "SSL handshake failed" com mensagens distintas (`:1950-1954`), parse error de push (`:2192`), falha ao enviar resposta (`:2242`). Comportamento offline deliberado: se o servidor não puder ser avisado ao descartar, o pedido é removido localmente e expira no servidor (`push_request_dialog.dart:162-166`) — decisão de UI a replicar com cuidado. Não há lockout, conflito ou rollback de sync no clone.

### 9. Higiene visível
Tokens podem ser bloqueados com gesto (`token_widget_base.dart:126-134`), cópia de OTP é limitada no tempo (`hotp_token_widget_tile.dart:51-61`), e a app pode fechar automaticamente após aceitar push (`app_en.arb:1862-1863`). **Limpeza de clipboard, proteção contra screenshot e bloqueio por inatividade em todo o app: não encontrados no clone** (a auth é por ação, não por tempo).

### 10. Controlos não-código
README e CHANGELOG com histórico de decisões de UX (`README.md`, `CHANGELOG.md`), licença Apache-2.0 (`LICENSE.txt`), notas de patch documentando mudanças de segurança visíveis (ex.: razão em push recusado, `app_en.arb:2167`; issuer/account quando não há pergunta, `:2159`). **SECURITY.md, política de divulgação e builds reproduzíveis: não encontrados no clone.**

### 11. Decisões para o ArcaMea
- **Adotar**: pergunta obrigatória "Foi você que iniciou?" com duas respostas distintas e assinadas (`app_en.arb:2210`; `decline_reason.dart:21-33`) — é o antídoto de UI para push bombing.
- **Adotar**: mostrar issuer/conta/serial e incluir `sslVerify` nos dados assinados (`push_request_base_info.dart:38-44`; `lib/model/push_request/push_default_request.dart:61`), mas **não permitir que texto do servidor substitua esses campos**.
- **Adotar**: auth local por ação sensível (aceitar, recusar, descartar, exportar), com menção do motivo (`push_request_dialog.dart:93-99`; `lock_auth.dart:44-58`).
- **Adotar**: cooldown de clipboard e contagem decrescente com aviso (`hotp_token_widget_tile.dart:51-61`; `totp_token_widget_tile.dart:125-130`).
- **Rejeitar**: remover localmente um pedido que o servidor não confirmou (`push_request_dialog.dart:162-166`) como "sucesso" silencioso; no ArcaMea, estado pendente com aviso.

---

## webauthn-go

### 1. Superfícies UI encontradas
**Nenhuma.** Biblioteca Go de servidor: `webauthn/` (config, registration, login, session, credential) e `protocol/` (parsing e verificação). O README adverte no topo: "THIS LIBRARY IS DEPRECATED" e recomenda migrar para o fork comunitário (`README.md:1-5`). Não há templates, HTML, prompts nem ficheiros de recursos.

### 2. Onboarding e criação da senha-mestre
Sem UI. A configuração que a UI deve refletir é `RPDisplayName`, `RPID`, `RPOrigin` (`webauthn/main.go:17-29`); se `RPOrigin` estiver vazio, é preenchido com o próprio RPID (`main.go:50-58`) — comportamento que pode esconder erro de configuração. As opções de registo permitem `AuthenticatorAttachment`, `RequireResidentKey` e `UserVerification` (`README.md:115-130`). **Feedback de entropia e confirmação: não aplicável/não encontrado no clone.**

### 3. Preenchimento e anti-phishing
É aqui que a biblioteca é mais instrutiva: `CollectedClientData.Verify` compara challenge em tempo constante e exige correspondência exata da origem (`protocol/client.go:62`, `:80-96`); `AuthenticatorData.Verify` exige hash do RP ID e bit de presença do utilizador e, se `required`, o bit de verificação do utilizador (`protocol/authenticator.go:252-272`); `ParsedCredentialAssertionData.Verify` liga challenge, origem, RP ID, assinatura e chave (`protocol/assertion.go:103-159`). **Ou seja: a anti-phishing não é uma mensagem na UI, é uma verificação que a UI não pode substituir.** O ArcaMea deve mostrar o RP ID e exigir o gesto no autenticador, não confiar num domínio desenhado na página.

### 4. Geração de senhas e avisos
Não gera senhas. A biblioteca deteta clonagem de autenticador pelo contador: `UpdateCounter` marca `CloneWarning` quando `signCount` não avança (`webauthn/authenticator.go:7-20`, `:32-51`) e o comentário recomenda usar isso em risk scoring; a decisão de falhar ou avisar é da aplicação. **Avisos ao utilizador: não encontrados no clone.**

### 5. Recuperação e backup
**Não encontrado no clone**: não há códigos de backup, export, recuperação assistida nem revogação. O registo de credenciais é deixado ao chamador (`README.md:27-28`, `:65-75`). `BeginDiscoverableLogin` permite login sem username via `userHandle` (`webauthn/login.go:46-49`, `:123-139`), mas não resolve perda do autenticador.

### 6. 2FA
`BeginLogin` constrói opções com challenge aleatório, timeout, RPID, UV e lista de credenciais permitidas (`webauthn/login.go:51-79`); `BeginRegistration` e `CreateCredential` verificam attestation com os mesmos controlos (`webauthn/registration.go:133`). A sessão com challenge deve ser guardada de forma segura pelo RP (`webauthn/login.go:23-26`). Sem UV `required`, `RequireResidentKey` e attachment ficam ao critério da aplicação (`README.md:115-130`).

### 7. Coerção/duress
**Ausente no clone**: não há PIN de duress, modo viagem, nem cofre oculto. A presença física exigida pelo WebAuthn (`protocol/authenticator.go:261-265`) é uma barreira ao ataque remoto, não à coerção local.

### 8. Estados de erro
Erros tipados de verificação (`ErrVerification`, `ErrAssertionSignature`, `ErrParsingData`), com detalhes de expected/received em origem e RP hash (`protocol/client.go:93-96`; `protocol/authenticator.go:257-259`; `protocol/assertion.go:110-127`, `:150-157`). A biblioteca não define estados de sessão expirada, lockout, sync, conflito ou offline — **não encontrados no clone**; o chamador deve traduzir falhas de verificação em mensagens de UI.

### 9. Higiene visível
`subtle.ConstantTimeCompare` no challenge (`protocol/client.go:81`), random via `protocol.CreateChallenge()` (`webauthn/login.go:52`). **Clipboard, screenshot, inatividade e limpeza de memória: não encontrados no clone.** A biblioteca não desenha nada, logo não pode proteger contra shoulder surfing — isso é responsabilidade do cliente ArcaMea.

### 10. Controlos não-código
README com quickstart e depreciação explícita (`README.md:1-5`, `:23-100`), licença (`LICENSE.txt`), diretório `metadata/` com dados de attestation. **SECURITY.md, divulgação de vulnerabilidades, auditoria e builds reproduzíveis: não encontrados no clone.** O facto de estar depreciado é, por si só, um controlo de risco: não se deve construir algo de 10–20 anos sobre esta biblioteca.

### 11. Decisões para o ArcaMea
- **Adotar (como especificação, não como dependência)**: verificação rigorosa de origem + RP ID + presença + UV (`protocol/client.go:80-96`; `protocol/authenticator.go:252-272`) como contrato mínimo do provedor FIDO2 do ArcaMea.
- **Adotar**: sinalizar `CloneWarning` na UI e exigir re-inscrição quando o contador não avança (`webauthn/authenticator.go:7-20`, `:45-50`).
- **Rejeitar**: depender desta biblioteca depreciada (`README.md:1-3`) num produto com horizonte de 10–20 anos; usar implementação mantida ou a biblioteca nativa escolhida.
- **Rejeitar**: preencher `RPOrigin` com `RPID` por omissão (`webauthn/main.go:50-58`) — no ArcaMea, origem ausente é erro de configuração, não default silencioso.
- **Adotar**: `BeginDiscoverableLogin` apenas com UV obrigatória, para que o seletor de contas não mostre nomes genéricos (`webauthn/login.go:46-49`, `:123-139`).

---

## Matriz final

| Repositório | Superfície UI | Enrollment / verificação | Anti-phishing visível | Recuperação | Duress | Evidência dominante |
|---|---|---|---|---|---|---|
| `google-authenticator` | iOS/BlackBerry nativo; Android ausente | Chave manual/QR; confirmação só no URL handler | Nome do token, sem issuer verificado | Nenhuma, por desenho | Ausente | Código + README |
| `pquerna-otp` | Nenhuma; exemplo de terminal | API dita "gerar→mostrar→validar→gravar→recuperação" | Nenhuma; `Validate` só secret+código | Recomendada na docs, não implementada | Ausente | Código + docs |
| `libfido2` | CLI + manuais; sem GUI | PIN com dupla confirmação e 4–63 chars | RP ID/UV no autenticador, não na CLI | Apenas revogação local de resident keys | Ausente | Código + manuais |
| `privacyidea` | WebUI Angular + políticas + app parceira | QR com aviso, regenerate, `verify_enrollment`, 2step | IP/UA/hora no push; decline `unknown_trigger`; WebAuthn | Lost token de visualização única; revoke/rollover | Ausente (há mitigação de push fatigue) | Código + docs extensas |
| `pi-authenticator` | App Flutter com diálogos de push | Rollout por etapas com erros e retry | Assinatura + issuer/conta/serial + SSL no payload | Export cifrado; tokens privados não exportáveis | Ausente ("hide" ≠ duress) | Código + strings |
| `webauthn-go` | Nenhuma; servidor deprecated | Opções de registration/login sem UI | Origem/RP ID/UV verificados no servidor | Nenhuma | Ausente | Código + README |

**Síntese para o ArcaMea (3 decisões transversais):** (1) TOTP dentro do cofre deve ser tratado como segredo de visualização única com emissor/conta obrigatórios, cópia com gesto e expiração visível — não como campo autofill; (2) FIDO2 deve ser explicado como *opcional e phishing-resistant*, com UV `required` e aviso explícito de que a sua perda exige recuperação assistida por Shamir/senha-mestre; (3) perante relógio hostil, aceitar janela curta e aprender drift a partir de um OTP válido (como `timeShift` do privacyIDEA), nunca confiar cegamente no relógio do cliente nem alargar a janela até aceitar qualquer código.

Grau de evidência: código e documentação verificados nos clones para todas as afirmações positivas; ausências marcadas como “não encontrado no clone”; recomendações finais são inferência de desenho a partir dessa evidência.
