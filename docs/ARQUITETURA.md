# ArcaMea — Arquitetura (v1)

> **Estado:** arquitetura em evolução; decisões parciais registadas na §11. Repositório iniciado em 2026-12-08.
> **Âmbito:** sistema auto-hospedado de geração e armazenamento ultra-seguro de senhas para 1–10 utilizadores, com WebApp, extensão Firefox, Android, iOS, cliente nativo Linux, provedor de 2FA e frase de backup por utilizador. Horizonte de vida: 10–20 anos. Ambiente assume-se hostil: host, cliente, SO, rede e base de dados.

---

## 1. Invariantes (o contrato do sistema)

Tudo o resto deriva destas cinco regras:

1. **O servidor nunca recebe chaves nem plaintext.** É um extensório de bytes opacos: cifrotexto, IDs aleatórios, um registo OPAQUE e metadados mínimos.
2. **Plaintext só existe no Core local**, e apenas durante o tempo necessário para preencher/revelar um campo. Nenhuma UI vê o cofre inteiro.
3. **Todas as interfaces são não-confiáveis**, incluindo o browser e a extensão. Comunicam com o Core por IPC autenticado, com pedidos explicitamente autorizados.
4. **Todo dado persistido é autenticado e versionado** (AEAD + corrente MAC por registo). Rollback do servidor é detetável pelos clientes.
5. **Cripto-agilidade desde o dia 1:** envelopes com `suite_id`, parâmetros KDF guardados no cabeçalho e migração no unlock. É isto que permite 10–20 anos de vida.

Assume-se explicitamente: host comprometido, SO hostil, base de dados roubada, rede observada, extensão/browser com bugs. O que não se consegue defender (malware no kernel, coerção física) fica documentado como risco residual, não escondido.

## 2. Arquitetura em camadas

```mermaid
flowchart LR
  subgraph UIs["Clientes - nao confiaveis"]
    WEB[WebApp]
    FF[Extensao Firefox]
    MOB[Android / iOS nativos]
    LIN[Frontend Linux<br/>GNOME / CLI / portal]
  end
  subgraph Disp["Dispositivo do utilizador"]
    IPC["IPC autenticado<br/>protobuf em Unix socket / NativeMessaging / FFI"]
    CORE["ArcaMea Core - Rust<br/>cripto + cofre + sync"]
    KS["Keystore / Secure Enclave / TPM<br/>chave do dispositivo"]
    CACHE[("Cache local cifrada")]
  end
  SRV["Servidor self-hosted<br/>OPAQUE + blob store"]
  WEB --> IPC
  FF --> IPC
  LIN --> IPC
  MOB --> CORE
  IPC --> CORE
  CORE <--> KS
  CORE <--> CACHE
  CORE -->|HTTPS: apenas cifrotexto| SRV
```

**Um único Core Rust** (memória segura, `zeroize`, `mlock`, sem coletor de lixo) é a peça central: a mesma implementação de criptografia, modelo de dados e sync compila para nativo Linux, Android/iOS (UniFFI → Kotlin/Swift) e, apenas se o modo browser-only for aprovado, WebAssembly para o WebApp. **Não há Capacitor/WebView próprio no mobile:** as apps são nativas. Isto evita a divergência de cripto entre plataformas e mantém o plaintext fora de um motor JS.

Cada frontend recebe **só o que pediu**: a extensão pede `FillRequest{origin, tipo_de_campo}` e recebe um valor; nunca recebe a chave nem a lista completa. O daemon local verifica a origem da ligação (ID da extensão no NativeMessaging, UID/PID no Unix socket, assinatura de app no mobile). D-Bus é usado apenas para ativação do serviço e polkit; o tráfego de dados usa protobuf em Unix socket (§7).

## 3. Chaves e unlock

```mermaid
flowchart TD
  MP[Frase-mestre] -->|Argon2id + salt| K1[KEK_senha]
  BK[Frase de backup - 80+ bits] -->|Argon2id + salt| K2[KEK_backup]
  DV[Chave do dispositivo em hardware] -->|X25519 + HKDF| K3[KEK_dispositivo]
  K1 --> W1[W_senha]
  K2 --> W2[W_backup]
  K3 --> W3[W_dispositivo_n]
  W1 --> VMK[VMK - 256 bit aleatoria]
  W2 --> VMK
  W3 --> VMK
  VMK -->|HKDF com label| RK[RK_i por registo]
  RK -->|XChaCha20-Poly1305| F[Campos cifrados + MAC]
  VMK --> PK[pk_vault publica]
```

- **VMK** por cofre; **RK_i** aleatória por registo, embrulhada pela VMK. Cada campo é cifrado com a sua RK e com AAD canónico `(vault_id, record_id, field, versão, suite)`. Isto permite rotação granular e impede "trocar" um campo por outro.
- **Argon2id** com parâmetros guardados no cabeçalho (alvo ~0,5–1,5 s no dispositivo; perfis desktop/mobile distintos). Argon2id é memory-hard, o que é o correto contra atacantes com GPUs/ASICs.
- **XChaCha20-Poly1305** como suíte por omissão: nonce de 192 bits (elimina risco prático de reutilização), constante em todas as plataformas, incluindo mobile sem AES-NI. AES-256-GCM fica reservado como suíte alternativa futura.
- **Autenticação ao servidor:** OPAQUE (RFC 9807) com Argon2id como KSF e contexto `arcamea-auth-v1`; a entrada é um segredo de 256 bits derivado da frase-mestre com label distinto. O servidor nunca vê a frase nem o segredo derivado; mesmo DB roubado não dá offline attack viável desde que a frase tenha entropia suficiente. A frase-mestre é escolhida pelo utilizador: uma frase com espaços, com pelo menos um número, uma letra maiúscula e um caracter especial; os espaços são significativos e preservados bytes-para-bytes (ADR-002).
- **Rotação — distinção importante:** trocar a frase-mestre só re-embrulha `W_senha` (barato, VMK intacta). Suspeita de compromisso exige **rekey completo**: nova VMK, novas RK_i, re-cifrar todos os registos — porque um atacante com a VMK antiga e os velhos `W_i` ainda consegue abrir os registos antigos. Um botão "rekey de emergência" explícito, não uma operação silenciosa.

### Fluxos principais

- **Novo dispositivo:** gera par de chaves → pedido assinado por um dispositivo já enrolado (com biometria/PIN local) → esse dispositivo embrulha a VMK para a chave pública do novo → servidor guarda `W_dispositivo_n`. A frase-mestre **não é digitada no novo dispositivo**.
- **Preenchimento:** a extensão deteta o formulário → pede ao agente com `origin` exata (scheme+host+porta) → agente procura no índice local, exige confirmação salvo allowlist → devolve só o valor → clipboard limpo automaticamente. Matching é exato, nunca fuzzy (anti-phishing).
- **Recuperação:** sem nenhum dispositivo enrolado, usa-se a frase de backup para reconstruir a VMK via `W_backup` e enrolar um dispositivo novo.

## 4. Cofre, sync e offline

- Registos têm `record_id` aleatório, `rev` (contador de Lamport), `device_id`, `prev_mac`, `mac`. Cada atualização corrente o MAC anterior: forks e rollback são detetados.
- Servidor guarda blobs por ID opaco, com tamanhos preenchidos até buckets fixos (ex.: 4/16/64 KiB, ver §7) e pedidos em lote. Títulos, URLs, utilizadores, notas e segredos TOTP **todos cifrados** — o servidor não sabe quantos domínios existem nem o que mudou.
- Conflitos: LWW determinístico por `(rev, device_id)`, mas com **cópia de conflito preservada** e apresentada na UI — nunca se descarta um segredo silenciosamente.
- **Offline:** a cache local cifrada permite ler, preencher, gerar e calcular TOTP offline. Escritas ficam em fila com limite. A sessão local expira por política (ex.: 12–24 h), obrigando a reautenticação com chave de hardware + biometria; operações sensíveis (enrolamento, rekey, recuperação) exigem online. Isto dá um "pequeno período offline coerente" e limita a janela de exposição se um dispositivo for roubado.
- Risco honesto: um servidor malicioso pode fazer rollback para um estado que nenhum cliente vivo viu. Deteção completa exigiria um checkpoint assinado guardado fora do servidor (outro dispositivo do utilizador ou ficheiro exportado) — fica como opção, não como default.

## 5. 2FA e backup

- **Como provedor:** TOTP (RFC 6238, SHA-256, 30 s, 6–8 dígitos), HOTP com contador e códigos de backup, tudo como campos cifrados do Core. O código é gerado no cliente; o relógio é local, com desvio corrigível pelo utilizador — nunca confio no tempo do servidor. A extensão e o daemon Linux expõem `GetOtp(origin)` para preenchimento.
- **Como utilizador de 2FA:** dia-a-dia = chave enrolada em hardware (Secure Enclave/StrongBox/TPM) + biometria/PIN; a frase-mestre é recuperação, não fator diário. FIDO2/WebAuthn com chave física fica como fator opcional (útil no desktop Linux via `libfido2`).
- **Frase de backup por utilizador:** gerada no cliente com ≥80 bits (6–7 palavras diceware ou Base32 aleatória), mostrada uma única vez, guardada no servidor apenas como `W_backup`. É independente da frase-mestre escolhida pelo utilizador e não está sujeita às regras de composição desta; é rotacionável. Opcional: dividir o segredo de recuperação em Shamir 2-de-3 para recuperação familiar — decisão em aberto.

## 6. Interfaces

| Superfície | Modelo | Notas de segurança |
|---|---|---|
| WebApp | UI fina servida pelo self-hosted | Prefere parear com agente local; modo browser-only com WebCrypto (chaves non-extractable) + WebAuthn, explicitamente marcado como de maior risco — decisão em aberto |
| Firefox | WebExtension + NativeMessaging | Conteúdo da página é hostil; Core decide o que preencher; intercepta submit para sugerir guardar; geração de senha sempre no Core (CSPRNG); JSON apenas na fronteira do browser (§7) |
| Android | Kotlin nativo + UniFFI, Autofill/Credential Provider | StrongBox quando disponível, gate biométrico; sem WebView/Capacitor |
| iOS | Swift nativo + UniFFI, AutoFill Credential Provider | Keychain/Secure Enclave com ACL biométrica, App Group para partilhar store cifrado; sem WebView/Capacitor |
| Linux | Serviço `systemd --user` + Unix socket protobuf, D-Bus só para ativação/polkit; frontend GNOME Shell opcional | Core e CLI não dependem de GNOME; funciona em Fedora/Ubuntu/Arch com um binário; secret-service integrado mas opcional |

## 7. Formato de fio e serialização (protobuf)

**Decisão:** protobuf é o formato canónico único — no fio e no formato persistido. CBOR fica descartado; não existem duas codificações a manter. Protobuf é dados estruturados **binários**: não é texto, mas também não é cifrado por si só — todo `payload` continua dentro de AEAD.

### Fronteiras (exceções impostas por protocolos externos)

| Canal | Formato | Motivo |
|---|---|---|
| Cliente ↔ servidor | protobuf em HTTPS (`application/x-protobuf`); prefixo de comprimento em streams | Evitar gRPC-Web (exige proxy); uma mensagem por operação, em lote |
| Core ↔ frontend local | protobuf com prefixo de comprimento em Unix socket | D-Bus fica só para ativação e polkit; o type system do D-Bus é incompatível com "só binário" |
| Firefox NativeMessaging | JSON UTF-8 obrigatório, prefixo de 32-bit little-endian; protobuf em base64 dentro dele | Protocolo imposto pelo browser; mensagens são pequenas (`FillRequest`/`Response`), dados pesados ficam no Core |
| Autofill Android/iOS | Objetos do SO (`AssistStructure`, `Credential`, `CredentialIdentity`) | API nativa; protobuf começa dentro do nosso processo |
| WebAuthn/FIDO2 | API do browser/SO | Idem |

### Regras de segurança do protobuf

1. **Padding obrigatório:** protobuf é variável e reintroduziria o canal lateral de tamanho. Toda mensagem usa `Envelope { version, kind, payload: bytes, pad: bytes }`, serializado deterministicamente e preenchido até buckets fixos (4/16/64 KiB), com `pad` validado como bytes zero.
2. **Bytes canónicos para MAC/AAD:** o mesmo message admite várias codificações válidas. Sem `map` (usar `repeated Entry` ordenado por chave); campos desconhecidos **rejeitados** em mensagens assinadas; MAC sobre os bytes exatos da serialização determinística; field numbers nunca reutilizados; campos removidos marcados `reserved`.
3. **Versionamento rígido:** cliente com versão inferior recusa escrever num formato mais novo — nunca re-serializa silenciosamente. Negociação explícita no cabeçalho do cofre.
4. **Higiene de logs:** os `Debug` gerados são limpos antes de qualquer log; nada de payloads decodificados no servidor.

### Performance

Ganhos reais: compacidade, ausência de ambiguidade de parser, tipos gerados em Rust/Kotlin/Swift/JS, sem armadilhas de Unicode ou precisão de números. O gargalo do sistema é TLS + Argon2id + AEAD, não a serialização — protobuf não é uma otimização mágica de velocidade.

## 8. Servidor e longevidade

Servidor: um binário Rust, SQLite só com cifrotexto, endpoints mínimos (OPAQUE register/login, put/get de blobs, enrolamento, health), sem telemetria e sem logs com dados sensíveis. Pode correr em LAN/Tailscale sem exposição pública.

Para 10–20 anos: especificação do formato em protobuf publicada e versionada (§7), vetores de teste, builds reproduzíveis e assinados, dependências mínimas, fuzz/auditoria independente, exportação portátil cifrada. Simétrica de 256 bits já é quantum-resistente; a agilidade de suítes deixa espaço para migrar PAKE/assinaturas depois, sem mudar o formato.

## 9. Performance

Alvos (metas, não medições): unlock ≤1 s, autofill a quente ≤100 ms, sync em lote ≤200 ms, servidor <10 ms/oper.

## 10. Riscos residuais

Malware com acesso a kernel/memória do cliente pode ler plaintext no momento do preenchimento; biometria pode ser coagida; servidor pode negar serviço; sandbox do browser pode ser escapado; colisão de relógio afeta TOTP. Para cada um há mitigação parcial (higiene de memória, confirmação explícita, alertas de rollback, limites de sessão), mas a arquitetura não promete segurança absoluta onde o próprio host é hostil.

## 11. Decisões

### Tomadas
- **Mobile/desktop:** implementação nativa (Kotlin + Swift + Rust Core); Ionic Capacitor/PWA descartado. Motivo: o plaintext não pode viver num WebView, e os providers de Autofill e o keystore gating continuam a exigir código nativo de qualquer forma.
- **Serialização:** protobuf como formato único, com `Envelope` preenchido, serialização determinística e regras da §7. Sem CBOR, sem JSON no nosso protocolo; JSON apenas na fronteira obrigatória do NativeMessaging do Firefox.
- **Sequência executável:** o índice é `docs/implementation-plan/README.md` e a ordem detalhada por fase está em [`docs/implementation-plan/PLANO.md`](implementation-plan/PLANO.md); as assinaturas partilhadas estão em `docs/implementation-plan/CONTRATOS.md`.

### Em aberto
1. Grau de autonomia do WebApp: agente local obrigatório ou modo browser-only aceite? (default proposto: agente local para operações sensíveis)
2. Recuperação familiar com Shamir 2-de-3: sim ou não? (default proposto: desligado)
3. FIDO2 como fator obrigatório no desktop ou apenas opcional? (default proposto: opcional)
4. Mitigação de coerção/duress: PIN de emergência com cofre alternativo e check-in opcional? (proposta local-first em `docs/dossie/10-sintese-ui-e-fatores-humanos.md`; nenhuma das referências analisadas implementa isto)

### Referências
- Dossiê técnico e de fatores humanos: `docs/dossie/INDICE.md`. Briefings por ecrã em `docs/dossie/briefings/`; propostas completas (WebApp, mobile, plugin) em `docs/dossie/propostas/`.
