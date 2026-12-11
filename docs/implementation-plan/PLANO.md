# Plano de implementação sequencial — ArcaMea

> **Regras de leitura:** executar na ordem. Um passo `Pn.m` só começa quando o passo anterior fechou. Uma fase só fecha com o DoD inteiro verde. Não abrir a fase seguinte com DoD pendente.
>
> **Base:** `ADR-001.md`, `STACK.md`, `docs/ARQUITETURA.md`, `docs/dossie/`.

## 0. Grafo de dependências

```mermaid
flowchart TD
  P0[P0 Fundações] --> P1[P1 Contrato de dados]
  P1 --> P2[P2 Erros e observabilidade]
  P2 --> P3[P3 Cripto]
  P2 --> P4[P4 Domínio puro]
  P3 --> P5[P5 Portas e adaptadores]
  P4 --> P5
  P5 --> P6[P6 Servidor]
  P5 --> P7[P7 Sync]
  P6 --> P7
  P3 --> P8[P8 Firefox]
  P7 --> P8
  P7 --> P9[P9 WebApp]
  P7 --> P10[P10 Mobile]
  P7 --> P11[P11 Linux]
  P8 --> P12[P12 Recuperação e rotação]
  P9 --> P12
  P10 --> P12
  P11 --> P12
  P12 --> P13[P13 Endurecimento e release]
```

P3 e P4 podem correr em paralelo **dentro da mesma fase de trabalho**, mas nenhum dos dois pode começar antes de P2 fechar: toda a cripto e todo o domínio já nascem instrumentados e com erros do catálogo.

## 1. DoD global — aplica-se a todas as fases

Um passo só está feito quando **todos** os pontos são verdade:

- [ ] Código formatado: `cargo fmt --all -- --check` e `biome check` limpos.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` limpo, com a lint que proíbe `unwrap`/`expect` no Core.
- [ ] Testes do passo passam; toda a mudança de comportamento tem teste que a explica.
- [ ] Funções públicas novas do Core/servidor têm span `arcamea.<modulo>.<funcao>` com os campos obrigatórios da ADR-001 §5.
- [ ] Erros novos têm `code` no catálogo RFC 9457 e texto em `messages.pt.json`.
- [ ] Nenhum log gerado no teste contém marcador de segredo; teste de redação passa.
- [ ] Nenhuma regra de negócio foi parar a adaptador, UI ou servidor.
- [ ] `docs/` atualizado sempre que o comportamento observável mudou.
- [ ] ID do passo (`Pn.m`) referenciado no commit/PR.

DoD de fase = DoD global de todos os passos **+** os critérios específicos listados no fim da fase.

---

## P0 — Fundações e disciplina de repositório

**Objetivo:** deixar o repositório capaz de recusar código que viole a ADR-001 antes de existir código de domínio.

### Passos

**P0.1 — Workspace Rust**
Criar `Cargo.toml` de workspace com os crates `core`, `adapters/*`, `server`, `proto`, `observability`. Definir `resolver = "3"`, perfil release com `lto = "thin"`, `codegen-units = 1`, `panic = "abort"` no servidor (não no Core de teste).

**P0.2 — Toolchain e lint**
`rust-toolchain.toml` com versão exata e componentes `rustfmt`, `clippy`. Criar `clippy.toml`/`lints` com: proibição de `unwrap_used`, `expect_used`, `panic_in_result_fn` no Core; `missing_docs = warn`; `unsafe_code = forbid` fora de `adapters/keystore` com justificação ADR.

**P0.3 — CI com dez portas**
Implementar o pipeline de `STACK.md` §5. Começar com os passos 1–3 ativos e os restantes como jobs que falham explicitamente enquanto não existem alvos — nunca como `continue-on-error` silencioso.

**P0.4 — Documentos fundacionais**
Aceitar esta ADR-001, publicar `README.md` do plano e ligar `docs/ARQUITETURA.md` §11 ao novo índice.

**P0.5 — Modelo de ameaça inicial**
Registar em `docs/ameacas.md`: hostilidade de servidor, browser, SO, relógio, coerção, supply chain. Cada risco com mitigação prevista e fase responsável.

### DoD — P0

- [ ] Build vazio do workspace passa nos dez passos de CI aplicáveis.
- [ ] `rust-toolchain.toml` fixa versão exata; duas máquinas produzem o mesmo `Cargo.lock`.
- [ ] ADR-001 aceite e referenciada no `README.md` principal.
- [ ] `docs/ameacas.md` existe com pelo menos os seis riscos acima e dono de fase.

---

## P1 — Contrato de dados e determinismo

**Objetivo:** fixar o formato antes de qualquer criptografia, para que não existam duas codificações competindo.

### Passos

**P1.1 — Schema protobuf**
Mover `docs/dossie/snippets/vault.proto` para `proto/arcamea.proto`, mantendo `Envelope`, `KdfParams`, `DeviceWrap`, `VaultHeader`, `Field`, `Record`, `SyncBatch`. Gerar Rust com `prost-build`. Nenhum `map` em mensagens assinadas; `reserved 10, 11` preservados.

**P1.2 — Canonizador explícito**
Implementar `core/src/serialize/canonical.rs`: escrita de campos por ordem numérica crescente, comprimentos em varint canónico, `bool` estrito, strings UTF-8 validadas, `repeated Field` ordenado por `name` bytes. A função `canonical_bytes(&Message)` é a única fonte para MAC e AAD.

**P1.3 — Envelope e padding**
`Envelope { version, kind, payload, pad }` com buckets 4/16/64 KiB. `decode` rejeita: padding não-zero, bucket não reconhecido, versão superior, campo desconhecido em mensagem assinada.

**P1.4 — Tipos novos e segredos**
`VaultId`, `RecordId`, `DeviceId`, `Rev`, `SuiteId`, `Origin { scheme, host, port }` com parsing estrito; `Secret<T>` com `Debug` redactado. `Origin` compara `scheme+host+port` exatamente — sem PSL, sem sufixo, sem normalização permissiva.

**P1.5 — Vetores dourados**
`tests/golden/` com casos para: envelope mínimo, envelope preenchido, record com seis campos, campos desordenados na entrada (devem ser rejeitados ou canonizados — decisão explícita), versão futura. Snapshots versionados com hash SHA-256.

**P1.6 — Fuzz do parser**
Targets `fuzz_envelope`, `fuzz_record`, `fuzz_origin` com `arbitrary`; propriedade: nenhum panic, toda a entrada é decodificada ou termina em erro de domínio com `code`.

### DoD — P1

- [ ] `canonical_bytes` produz os mesmos bytes em Linux, macOS, Windows e Android (vetores dourados idênticos).
- [ ] Alterar a ordem de um `Field` na entrada não altera o MAC canónico; campo desconhecido em mensagem assinada falha.
- [ ] Fuzz de 60 s por target sem panic.
- [ ] `Origin` rejeita `banco.pt.seguro-login.com` como correspondência de `banco.pt`.


---

## P2 — Erros padronizados e observabilidade

**Objetivo:** criar a infraestrutura que todas as fases seguintes usam. Nenhuma função é escrita sem ela.

### Passos

**P2.1 — `DomainError`**
Enum fechado em `core/src/error.rs` com variantes alinhadas ao catálogo da ADR-001 §7. Cada variante tem `code()`, `status()`, `retryable()`, `title_key()`, `detail_key()`. `Display` nunca expõe dados sensíveis.

**P2.2 — Catálogo RFC 9457**
Tabela canónica em `observability/problems.json` e tipo `Problem` com `type`, `title`, `status`, `detail`, `instance`, `code`, `trace_id`, `retryable`, `fields`. `Content-Type: application/problem+json` em todas as respostas HTTP; mesmo objeto serializado em IPC.

**P2.3 — Catálogo de texto da UI**
`messages/<code>.pt.json` único, com `title`, `detail`, `cta` em linguagem plain. A UI nunca constrói frases de erro por concatenação. Textos seguem `docs/dossie/10-sintese-ui-e-fatores-humanos.md` e as propostas visuais.

**P2.4 — Instrumentação por função**
Macro `#[arcamea_span]` que gera span `arcamea.<modulo>.<funcao>` e campos obrigatórios. Lint AST no CI falha se função pública do Core/servidor não tiver a macro ou equivalente explícito.

**P2.5 — Redação e propagação**
`Secret<T>` com `Debug` `[REDACTED]`; IDs em logs como SHA-256 truncado a 16 bytes hex; `trace_id` gerado na fronteira e propagado em HTTPS, Unix socket, NativeMessaging e FFI. Teste captura logs de um fluxo com senha e segredo TOTP e falha se aparecerem.

**P2.6 — Auditoria local**
Evento de auditoria por operação sensível (desbloquear, preencher, rekey, revogar, enrolar): `trace_id`, `op`, `outcome`, IDs opacos, timestamp local. Log local append-only, retenção configurável, sem exportação automática.

### DoD — P2

- [ ] Todo `DomainError` tem entrada em `problems.json` e em `messages.pt.json`.
- [ ] Resposta HTTP de erro é válida segundo RFC 9457 e não contém stack trace, SQL, path ou nome de crate.
- [ ] Lint de instrumentação falha deliberadamente quando removido um span de exemplo.
- [ ] Teste de redação falha deliberadamente quando um segredo é logado.
- [ ] `trace_id` sobrevive a HTTPS → Core → IPC → UI num teste de ponta a ponta.

---

## P3 — Núcleo criptográfico

**Objetivo:** implementar a hierarquia de chaves e OTP com parâmetros versionados e agilidade de suíte.

### Passos

**P3.1 — KDF e derivação com domínio**
`KdfParams::validate` com limites do snippet (suite 1, 64–1024 MiB, 2–10 iterações, 1–8 paralelismo) e `calibrate` com alvo 0,5–1,5 s. Derivação Argon2id → HKDF-SHA256 com labels distintos: `password`, `backup`, `auth-opaque`, `device-wrap`. Nunca reutilizar o mesmo label para dois usos.

**P3.2 — AEAD e AAD tipado**
`XChaCha20-Poly1305` com nonce de 192 bits por escrita, gerado pela porta `Rng`. `aad(vault_id, record_id, field, rev, suite_id)` constrói bytes canónicos. Teste: trocar qualquer componente do AAD invalida a decrypt.

**P3.3 — Corrente MAC**
MAC por registo sobre serialização determinística sem o campo `mac`; `prev_mac` corrente a revisão anterior. Rollback e fork detetados. Nenhum campo `map`, nenhum metadata fora do MAC.

**P3.4 — Wraps da VMK**
`wrap_vmk` para senha, backup e cada dispositivo, com AAD por dispositivo e `vault_id`. Trocar senha re-embrulha só o wrap de senha; rekey completo gera nova VMK e novas RK. Teste: wrap de dispositivo A não abre em B.

**P3.5 — TOTP/HOTP**
`hotp`/`totp` conforme RFC 4226/6238, SHA-256, 30 s, 6–8 dígitos, janela ±1, comparação em tempo constante sem saída antecipada. Base32 RFC 4648 estrito apenas na importação/exportação; segredo guardado como bytes cifrados. Relógio sempre injetado.

**P3.6 — Higiene de memória**
`Zeroizing`/`mlock` para VMK, RK, KEK e segredos; `Drop` explícito onde o SO suportar. Nenhuma chave em `String`.

**P3.7 — Vetores e fuzz**
Known-answer tests RFC 4226 Appendix D e RFC 6238 Appendix B; propriedades de AAD, nonce e MAC; fuzz de decrypt com chave/nonce/AAD arbitrários: ou plaintext autenticado ou `DomainError`, nunca panic.

### DoD — P3

- [ ] Vetores RFC passam exactamente, incluindo 8 dígitos.
- [ ] Reutilizar nonce com a mesma chave é impossível por construção (RNG injetado e teste de unicidade).
- [ ] `prev_mac` deteta rollback de uma revisão anterior num teste com servidor hostil simulado.
- [ ] Rekey completo invalida wraps antigos; troca de senha não invalida wraps de dispositivo.
- [ ] Nenhuma chave aparece em logs, traces ou mensagens de erro.

---

## P4 — Domínio puro do cofre

**Objetivo:** regras de negócio determinísticas, sem I/O, antes de qualquer integração.

### Passos

**P4.1 — Estado e comandos**
`Vault`, `Record`, `Group`, `OtpConfig`; comandos `CreateVault`, `UpsertRecord`, `MoveGroup`, `DeleteRecord`, `AddOtp`, `GeneratePassword`, `RevokeDevice`. Todos os tipos imutáveis.

**P4.2 — `apply(state, cmd, ctx)`**
Assinatura `Result<(Vault, Vec<Effect>), DomainError>`. Efeitos descrevem `LocalWriteRequested`, `SyncQueued`, `AuditRecorded`, `ClipboardClearScheduled`. Nenhum efeito é executado aqui.

**P4.3 — Revisão e conflitos**
`rev = max(local, remote) + 1`; LWW determinístico por `(rev, device_id)`; conflito preservado como `Record.conflict_of`, nunca descartado. UI recebe ambos os registos.

**P4.4 — Correspondência de origem**
Apenas `Origin` exata. Pedido com origem diferente devolve `domain.origin_mismatch` com `retryable: false` e não preenche. Teste com sufixo, subdomínio, porta diferente e esquema diferente.

**P4.5 — Gerador e força**
Gerador no Core com regras por site injetadas; medidor de força local, aviso não-bloqueante, aceitação explícita quando fraca. Nunca bloquear silenciosamente.

**P4.6 — Propriedades**
`proptest`: aplicar o mesmo comando duas vezes ao mesmo estado dá mesmo resultado e mesmos efeitos; todos os efeitos têm `trace_id`; nenhum comando produz estado com `mac` inválido.

**P4.7 — Validação da frase-mestre**
Frase escolhida pelo utilizador com espaços U+0020 significativos: sem `trim`, sem colapso e sem normalização Unicode silenciosa. Exigir pelo menos um dígito decimal (categoria `Nd`), uma letra maiúscula (`Lu`) e um caracter não alfanumérico e não espaço. Validar antes do KDF; falha devolve `input.phrase_requirements_unmet` com o requisito em falta no campo `fields`. Exemplo aceite: «Na minha casa todo mundo é bamba, 123 @ samba». Medidor local não-bloqueante; frase fraca só avança com aceitação explícita (ADR-002).

### DoD — P4

- [ ] Testes de domínio não abrem socket, ficheiro, relógio real nem RNG real.
- [ ] Conflito preservado é observável no estado devolvido.
- [ ] Quatro variações de domínio hostil são rejeitadas com o mesmo `code`.
- [ ] Gerador com o mesmo `Rng` semeado produz a mesma sequência.
- [ ] Exemplo da ADR-002 é aceite; faltas de número, maiúscula ou símbolo são rejeitadas; dois espaços consecutivos são distintos de um espaço.

---

## P5 — Portas e adaptadores

**Objetivo:** ligar o domínio ao mundo sem inverter dependências.

### Passos

**P5.1 — Traits das portas**
`Clock`, `Rng`, `SecureStore`, `VaultCache`, `VaultTransport`, `Logger`, `UiBridge` em `core/src/ports/`. Nenhuma trait menciona crate concreta.

**P5.2 — Fakes determinísticos**
`FakeClock`, `SeededRng`, `MemoryStore`, `MemoryTransport`, `CapturingLogger` em `core/src/ports/fakes.rs`, disponíveis também para testes de adaptadores.

**P5.3 — Keystore e secure memory**
Adaptadores para Android StrongBox, iOS Secure Enclave/Keychain, Linux TPM/secret-service opcional. Chave de dispositivo nunca sai do hardware; wrap é assinado por dispositivo enrolado.

**P5.4 — Cache local cifrada**
SQLite local com uma tabela de envelopes opacos; chave derivada da chave do dispositivo; schema versionado; nenhum plaintext em repouso.

**P5.5 — Transporte e IPC**
`VaultTransport` HTTPS protobuf; `UnixSocketServer` com verificação de UID/PID; `NativeMessagingHost` com verificação do ID da extensão. D-Bus apenas para ativação/polkit.

**P5.6 — Executor de efeitos**
`execute(effects, adapters) -> Result<Vec<Outcome>, DomainError>` fora do Core, com retry explícito e `Problem` por efeito falhado.

### DoD — P5

- [ ] `cargo tree -p core` não contém `axum`, `rusqlite`, `tokio`, `serde_json`, nenhum SDK de SO.
- [ ] Teste de domínio troca qualquer adaptador por fake sem alterar uma linha do domínio.
- [ ] Ligação IPC de UID não autorizado é recusada com `auth.unauthorized`.
- [ ] Cache cifrada não contém nenhum campo em claro após um fluxo de escrita.

---

## P6 — Servidor self-hosted

**Objetivo:** blob store opaco com autenticação OPAQUE e nenhuma informação de domínio.

### Passos

**P6.1 — Esqueleto e health**
`server/` com `axum`, rota `/health` sem telemetria, configuração por ficheiro/env, TLS com `rustls`. Nenhuma dependência de proxy.

**P6.2 — OPAQUE**
Registo e login conforme RFC 9807 com KSF Argon2id e contexto `arcamea-auth-v1`. Servidor guarda apenas o registo OPAQUE; nunca recebe frase-mestre nem segredo derivado. Fixar crate que implemente a RFC final ou implementar contra vetores oficiais.

**P6.3 — Blob store**
SQLite com tabelas mínimas: `blobs(id, rev, payload, bucket)`, `devices(id, wrap, revoked_at)`, `opaque_records(account, record)`. Títulos, URLs, utilizadores e segredos TOTP são cifrotexto — o servidor não sabe quantos domínios existem.

**P6.4 — Endpoints e envelopes**
`PUT/GET /v1/blobs`, `POST /v1/sync`, `POST /v1/auth/register|login`, `POST /v1/devices`, `GET /health`. Protobuf `application/x-protobuf`; erros RFC 9457; `instance` é o path da rota.

**P6.5 — Servidor hostil em teste**
Adaptador de transporte que reescreve payloads, troca ordem de lotes, devolve revisão antiga e inventa campos desconhecidos. Todas as tentativas devem falhar no cliente com `code` do catálogo.

### DoD — P6

- [ ] Base de dados do servidor inspecionada após um fluxo completo contém só cifrotexto e hashes opacos.
- [ ] Nenhum log do servidor contém origem, título, utilizador ou segredo.
- [ ] OPAQUE com credencial errada devolve o mesmo Problem para utilizador inexistente e senha errada.
- [ ] Cliente rejeita blob modificado, reordenado ou com campo desconhecido.

---

## P7 — Sync, offline e sessões

**Objetivo:** sincronizar sem confiar no servidor e permitir uso offline com limites honestos.

### Passos

**P7.1 — Lote de sincronização**
`SyncBatch { from_rev, records, checkpoint }`; push e pull em lote; ordenação determinística por `(rev, record_id)`.

**P7.2 — Deteção de rollback/fork**
Verificar `prev_mac` contra a cadeia local; divergência gera `vault.integrity_failed` e nunca aplica o lote. Checkpoint assinado opcional fora do servidor.

**P7.3 — Conflitos**
`vault.conflict_preserved` com as duas versões; UI apresenta ambas; nenhuma escolha automática silenciosa.

**P7.4 — Fila offline**
Leitura, fill, geração e TOTP funcionam offline com cache cifrada. Escritas em fila com limite; se excedido, `sync.offline_unavailable` com `retryable: true`. Contagem visível na UI.

**P7.5 — Sessão e expiração**
Sessão local 12–24 h configurável; reautenticação com chave de hardware + biometria. Operações sensíveis (enrolar, rekey, recuperar) exigem online.

**P7.6 — Testes de estado**
Cenários: servidor devolve revisão antiga; dois dispositivos escrevem em paralelo; dispositivo fica offline por 30 minutos; fila atinge limite; sessão expira durante fill.

### DoD — P7

- [ ] Rollback e fork são detetados e apresentados com texto do catálogo, não com stack trace.
- [ ] Conflito preservado sobrevive a reinício do cliente.
- [ ] Offline é um estado visível e normal, não um erro genérico.
- [ ] Nenhuma escrita sensível acontece com sessão expirada.

---

## P8 — Extensão Firefox

**Objetivo:** preenchimento anti-phishing com popup na linguagem visual já aprovada (`docs/dossie/propostas/03-plugin.html`).

### Passos

**P8.1 — MV3 e popup**
Manifest MV3; popup 330 px com tokens CSS extraídos da proposta; oito ecrãs implementados: principal, sugestão no campo, interceptar senha, gerador, 2FA, cofre bloqueado, domínio não correspondente, preferências.

**P8.2 — NativeMessaging**
Host Rust com verificação do ID da extensão; JSON UTF-8 com prefixo 32-bit little-endian; protobuf em base64 dentro do envelope; `trace_id` propagado no envelope.

**P8.3 — Origem exata e gesto**
Content script deteta campos mas **não decide**. Envia `origin` exata; Core revalida no momento do fill; exige `event.isTrusted`/gesto do utilizador. Sempre que a origem não corresponde, mostrar o ecrã "Site não correspondente".

**P8.4 — Guardar e gerar**
Interceptar submit para sugerir guardar, com escolha de grupo e botão "Agora não". Gerador corre no Core; popup mostra resultado e cópia com limpeza automática.

**P8.5 — Código 2FA e clipboard**
`GetOtp(origin)` com dígitos Georgia, numeração tabular e anel de tempo; cópia com contagem visível e restauro do conteúdo anterior.

**P8.6 — Testes de browser**
Playwright: domínio parecido recusado; fill automático nunca acontece; popup com cofre bloqueado não mostra campo de frase-mestre; clipboard limpo após o prazo; nenhum segredo no DOM além do tempo necessário.

### DoD — P8

- [ ] Os oito ecrãs da proposta existem e usam os mesmos tokens de cor/tipografia/sombra.
- [ ] Teste de phishing com `banco.pt.seguro-login.com` termina sem preenchimento e com `domain.origin_mismatch`.
- [ ] Extensão não contém lógica de cripto nem chaves.
- [ ] axe-core no popup: zero violações de nível A/AA.

---

## P9 — WebApp

**Objetivo:** UI fina servida pelo self-hosted, pareada com o agente local, com os nove ecrãs aprovados.

### Passos

**P9.1 — Base TypeScript**
Vite + TypeScript `strict`; módulos DOM puros para render; estado local mínimo; nenhuma biblioteca de UI. `biome` para lint/format.

**P9.2 — Design tokens**
CSS custom properties extraídas de `docs/dossie/propostas/01-webapp.html`: papel `#f2efe9`, painel `#fffdfa`, terracota `#955b3b`, texto `#26221f`, verde de confiança; escala tipográfica de quatro níveis; sombras em três níveis. Contraste AA verificado por teste automatizado.

**P9.3 — Ecrãs 01–09**
Criar cofre, cópia de segurança, desbloqueio, cofre e categorias, detalhe, gerador, códigos 2FA, dispositivos, estados e segurança. Cada ecrã termina com rodapé factual do catálogo — nunca texto ad hoc.

**P9.4 — Pareamento com agente**
WebApp envia pedidos ao agente local autenticado; operações sensíveis não correm no browser. Decisão browser-only fica registada como **não implementada** no MVP (decisão em aberto da arquitetura).

**P9.5 — Acessibilidade e responsividade**
Breakpoints 1000 px e 620 px já validados na proposta; foco visível; botões são `<button type="button">`; TOTP com unidade explícita ("18 s restantes"); sem promessa impossível como "impedir capturas".

### DoD — P9

- [ ] Nove ecrãs renderizam e mapeiam para os mesmos `code`s de erro que a extensão e o mobile.
- [ ] Playwright + axe: zero violações A/AA; navegação por teclado completa.
- [ ] Nenhuma chave, wrap ou plaintext é enviado para o servidor pela WebApp.
- [ ] Texto de segurança dos rodapés vem de `messages.pt.json`.
- [ ] Ecrã 01 usa «frase-mestre», mostra as três regras e o exemplo rotulado; os espaços não são removidos nem normalizados.

---

## P10 — Mobile nativo

**Objetivo:** Android e iOS com o mesmo Core via UniFFI e os dez ecrãs da proposta mobile.

### Passos

**P10.1 — UniFFI**
Gerar bindings Kotlin/Swift a partir das traits expostas pelo Core; `Secret<T>` cruza a FFI como handle opaco; `trace_id` é parâmetro explícito do contexto.

**P10.2 — Android**
Kotlin nativo; `AutofillService` e `CredentialProvider`; StrongBox quando disponível; gate biométrico obrigatório para desbloquear wrap de dispositivo; sem WebView.

**P10.3 — iOS**
Swift nativo; `AutoFillCredentialProvider`; Keychain/Secure Enclave com ACL biométrica; App Group para store cifrado; sem WebView.

**P10.4 — Interface e estados**
Dez ecrãs da proposta `02-mobile.html`, com folhas inferiores, chips de grupo, anéis de tempo nos dois cartões TOTP e trust line de privacidade por omissão.

**P10.5 — Offline e biometria**
Cache cifrada, fila de escritas, sessão expirável; falha biométrica oferece frase-mestre sem explicação de cripto; revogação exige frase-mestre.

**P10.6 — Testes**
Instrumentação de keystore em emulador; teste de autofill com origem hostil; teste de rotação e revogação; teste de acessibilidade com TalkBack/VoiceOver.

### DoD — P10

- [ ] Mesmos vetores dourados de cripto passam em Kotlin e Swift via UniFFI.
- [ ] Nenhum plaintext em heap gerível prolongado; segredos são `Secret<T>` e limpos no ponto de uso.
- [ ] Autofill recusa origem não exata e mostra o Problem traduzido.
- [ ] Dez ecrãs com contraste AA e alvos de toque adequados.
- [ ] Frase com acento, maiúscula Unicode e símbolo é aceite no Android e no iOS com os mesmos bytes.

---

## P11 — Cliente Linux

**Objetivo:** serviço local único, utilizável sem GNOME.

### Passos

**P11.1 — Daemon**
`arcamea-agent` como `systemd --user`; Unix socket protobuf length-prefixed; verificação de UID/PID no aceite; D-Bus apenas para ativação e polkit.

**P11.2 — CLI**
`clap` com comandos `vault`, `record`, `otp`, `sync`, `device`, `rekey`. Saída de erro sempre Problem Details em JSON quando `--json`, ou texto do catálogo quando interativo.

**P11.3 — Frontend opcional**
GNOME Shell extension opcional e secret-service integrado mas não obrigatório; nenhum deles contém lógica de domínio.

**P11.4 — FIDO2 opcional**
Chave física como fator adicional no desktop via `libfido2`, com `uv=required`, verificação de RP ID/origin e sign counter como bloqueante. Default: opcional (decisão em aberto).

**P11.5 — Testes**
Teste de socket com UID não autorizado; teste de CLI com erro de integridade; teste de FIDO2 com dispositivo simulado.

### DoD — P11

- [ ] Serviço arranca em Fedora/Ubuntu/Arch com um binário e uma unit.
- [ ] CLI e daemon usam o mesmo catálogo de Problems e o mesmo `trace_id`.
- [ ] Desinstalar a extensão GNOME não afeta o daemon nem a CLI.

---

## P12 — Dispositivos, recuperação e rotação

**Objetivo:** operações raras, com consequências ditas em voz alta.

### Passos

**P12.1 — Enrolamento**
Novo dispositivo gera par de chaves; pedido assinado por dispositivo já enrolado com biometria/PIN; dispositivo existente embrulha a VMK para a nova pública. Frase-mestre **não** é digitada no dispositivo novo.

**P12.2 — Frase de backup**
Gerada no cliente com ≥80 bits (6–7 palavras diceware ou Base32); mostrada uma vez; verificação por três palavras sorteadas; confirmação de que a chave abre o cabeçalho (*key commitment*). Independente da frase-mestre e não sujeita às regras de composição da ADR-002. Parâmetros KDF mais caros para backup.

**P12.3 — Revogação**
Revogar dispositivo exige confirmação tipada e mostra consequências; wrap marcado `revoked_at`; sessão do dispositivo terminada.

**P12.4 — Rotação**
Trocar senha re-embrulha apenas `wrapped_vmk_password`. Rekey de emergência gera nova VMK, novas RK_i e re-cifra registos; nunca é efeito colateral. Mostrar diff de alterações e pedir confirmação tipada.

**P12.5 — Decisão de duress**
Registar decisão explícita: PIN de emergência com cofre decoy fica **desligado** nesta fase, com risco residual documentado. Se aprovado, implementar local e silencioso, sem notificação externa, com teste de que nada é enviado ao servidor.

**P12.6 — Exercício de recuperação**
Simular perda de todos os dispositivos e recuperar apenas com frase de backup; simular dispositivo novo sem frase-mestre; simular rekey com 50 registos.

### DoD — P12

- [ ] Recuperação funciona sem qualquer dispositivo enrolado.
- [ ] Rekey invalida wraps antigos; troca de senha não invalida wraps de dispositivo.
- [ ] Revogação e rekey exigem confirmação tipada e geram evento de auditoria.
- [ ] Decisão sobre duress está registada em ADR ou em `docs/ameacas.md`, não apenas em conversa.

---

## P13 — Endurecimento, verificação e release

**Objetivo:** provar o sistema antes de o entregar.

### Passos

**P13.1 — Fuzz e auditoria**
60 s por target no CI noturno; auditoria independente do Core e do protocolo; todas as descobertas com dono e estado.

**P13.2 — Builds reprodutíveis**
Duas builds com o mesmo `SOURCE_DATE_EPOCH` e digest de base produzem o mesmo hash; publicar SBOM CycloneDX; assinar artefactos com minisign.

**P13.3 — Benchmarks**
Unlock ≤1 s, fill ≤100 ms, sync ≤200 ms por lote de 50, servidor <10 ms/op, TOTP ≤5 ms. Resultados versionados em `docs/benchmarks.md` com hardware declarado.

**P13.4 — Drill de migração**
Abrir um cofre criado com a versão 1 do formato, migrar no unlock, verificar MACs e escrever um registo. Cliente antigo recusa escrever num formato mais novo.

**P13.5 — Runbooks**
`docs/runbooks/`: rodar servidor, backup da DB, rotação de chaves, resposta a rollback detetado, recuperação sem dispositivos, rotação de dependências comprometidas.

**P13.6 — Checklist de release**
Verificar dez passos do CI, ADRs, catálogo de Problems, vetores dourados, SBOM, assinatura, notas de versão e ausência de segredos em logs de demonstração.

### DoD — P13

- [ ] Auditoria entregue e achados críticos fechados.
- [ ] Builds reprodutíveis idênticos em duas máquinas.
- [ ] Metas de performance medidas e publicadas, com desvio explicado se não atingidas.
- [ ] Drill de migração passa sem perda de registos nem conflito silencioso.
- [ ] Runbooks revisados por quem os executou uma vez.

---

## Apêndice A — Catálogo de Problems (RFC 9457)

|`code`|Status|Título|Detalhe (resumo)|UI — próximo gesto|`retryable`|
|---|---:|---|---|---|---|
|`input.invalid`|400|Pedido inválido|Um campo não cumpre o formato esperado.|Corrija o campo assinalado.|false|
|`input.phrase_requirements_unmet`|400|A frase não cumpre as regras|Falta pelo menos um número, uma maiúscula ou um símbolo.|Escreva uma frase com espaços e inclua os três elementos.|false|
|`domain.origin_mismatch`|400|Endereço não correspondente|O endereço pedido não é o guardado para esta entrada.|Não preencher; gerir origens no cofre.|false|
|`auth.invalid_credentials`|401|Não foi possível entrar|Credencial não aceite.|Tente novamente ou recupere com a frase.|true|
|`auth.unauthorized`|403|Ligação não autorizada|Esta ligação não tem permissão para pedir segredos.|Abra a app ou o agente autorizado.|false|
|`auth.device_not_enrolled`|403|Dispositivo não enrolado|Este dispositivo ainda não foi aprovado.|Aprove noutro dispositivo que já usa.|false|
|`auth.device_revoked`|403|Dispositivo revogado|O acesso deste dispositivo foi retirado.|Use outro dispositivo ou recupere a conta.|false|
|`device.enrollment_requires_approval`|409|Aprovação pendente|O enrolamento espera confirmação noutro dispositivo.|Confirme no dispositivo que já usa.|true|
|`vault.integrity_failed`|409|Alguém alterou este registo|O registo não passou a verificação de integridade.|Não use este registo; compare as versões.|false|
|`vault.conflict_preserved`|409|Duas versões guardadas|Foram encontradas duas versões da mesma entrada.|Escolha qual mantém; nenhuma foi apagada.|false|
|`vault.format_too_new`|422|Cofre de versão mais recente|Este cliente não pode escrever neste formato.|Atualize a aplicação antes de escrever.|false|
|`vault.kdf_params_weak`|422|Parâmetros de segurança fracos|O cabeçalho pede parâmetros abaixo do mínimo.|Não abra este cofre; verifique a origem do ficheiro.|false|
|`otp.clock_skew`|422|Relógio fora da janela|O relógio local difere do esperado para este código.|Ajuste a hora ou tente no próximo período.|true|
|`sync.offline_unavailable`|503|Sem ligação e fila cheia|As alterações não cabem na fila offline.|Ligue-se à rede e tente de novo.|true|
|`clipboard.clear_failed`|500|Não foi possível limpar a área de transferência|A cópia permaneceu no clipboard.|Limpe manualmente e tente copiar de novo.|true|
|`rekey.confirmation_required`|428|Confirmação necessária|A rotação exige confirmação tipada.|Escreva o texto pedido para continuar.|false|

Regra: `detail` é sempre factual e verificável. Nunca "algo correu mal", nunca "seguro", nunca stack trace.

## Apêndice B — Checklist de instrumentação por função

- [ ] Nome do span: `arcamea.<modulo>.<funcao>`, sem nomes inventados.
- [ ] Campos presentes: `trace_id`, `op`, `outcome`, `duration_ms`.
- [ ] Campos contextuais quando aplicável: `vault_id_hash`, `record_id_hash`, `origin_hash`, `suite_id`, `rev`, `attempt`.
- [ ] `outcome` usa `ok`, `err:<code>`, `conflict`, `queued` ou `denied`.
- [ ] Nenhum campo contém senha, chave, nonce de decrypt, segredo TOTP, valor de campo ou token.
- [ ] Erro registado ao nível `warn`/`error` inclui `code` e `trace_id`.
- [ ] Operação sensível gera evento de auditoria local.
- [ ] `trace_id` propaga na chamada seguinte.
- [ ] Teste cobre o caminho de erro com captura de logs.

## Apêndice C — Matriz de comandos de verificação

```
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo tree -p core            # revisão manual de dependências proibidas
cargo deny check
cargo audit
cargo fuzz run fuzz_envelope -- -max_total_time=60
biome check interfaces/webapp interfaces/firefox
vitest run
playwright test
axe-core (via Playwright, nas três propostas implementadas)
lint de spans (observability/)
validação de catálogo: problems.json ↔ DomainError ↔ messages.pt.json
vetores dourados (todas as plataformas alvo)
build reprodutível (duas builds, mesmo SOURCE_DATE_EPOCH)
```

## Apêndice D — Decisões em aberto e momento da decisão

|Decisão|Fase|Default|O que a mudança exige|
|---|---|---|---|
|WebApp browser-only aceite?|P9|Não; agente local obrigatório|ADR nova; revisão de ameaça; novo catálogo de erro para chaves non-extractable|
|Shamir 2-de-3 para recuperação familiar|P12|Desligado|ADR nova; novo formato de wrap; vetores dourados|
|FIDO2 obrigatório no desktop|P11|Opcional|ADR nova; fluxo de recuperação revisto|
|PIN de duress com cofre decoy|P12|Desligado|ADR nova; teste de silêncio de rede; documentação de limites|

## Apêndice E — Riscos residuais e fase de mitigação

|Risco|Mitigação parcial|Fase|Residual|
|---|---|---|---|
|Servidor devolve estado antigo|`prev_mac`, checkpoint assinado opcional|P3, P7|Rollback para estado que nenhum cliente viu|
|Browser hostil/sandbox escapado|Core decide fill; origem exata; gesto do utilizador|P4, P8|Malware com acesso ao processo do browser|
|Relógio local errado|desvio corrigível, janela curta, `otp.clock_skew`|P3, P10|Colisão de período continua possível|
|Coerção física|confirmação tipada, sem sinal externo de duress|P12|Não protege contra coerção continuada|
|Dependência comprometida|lockfile, `cargo deny`, `cargo audit`, SBOM, build reprodutível|P0, P13|Janela entre publicação e deteção|
|Erro humano na recuperação|verificação por três palavras e *key commitment*|P12|Perda da frase não é recuperável|
