# CONTRATOS — interface partilhada entre fases

Este ficheiro é o contrato público fixado em **P0**. As fases P1–P13
implementam comportamento **dentro** destas assinaturas. Nenhuma fase pode
alterar assinatura, nome de módulo, nome de crate, código de erro, mensagem
protobuf ou regra de frase-mestre aqui registada sem uma **ADR nova** que
substitua explicitamente esta decisão. Mudanças aditivas (nova variante de
`DomainError`, novo campo protobuf) também exigem ADR e actualização de
`problems.json`, `messages/messages.pt.json`, destes contratos e dos scripts
de verificação.

## 1. Crates do workspace

| Pacote Cargo | Nome da biblioteca | Caminho público | Depende de |
|---|---|---|---|
| `core` | `arcamea_core` | `arcamea_core::*` | só `thiserror`, `tracing`, `zeroize`, `sha2` |
| `proto` | `arcamea_proto` | `arcamea_proto::arcamea::*` | `prost`; `prost-build` + `protoc-bin-vendored` no build |
| `observability` | `arcamea_observability` | `arcamea_observability::*` | `arcamea_core`, `serde`, `serde_json`, `tracing`, `tracing-subscriber` |
| `keystore` | `arcamea_keystore` | `adapters/keystore` | porta `SecureStore`; único crate com `unsafe` permitido (ADR-001 §8) |
| `sqlite-cache` | `arcamea_sqlite_cache` | `adapters/sqlite-cache` | porta `VaultCache` |
| `transport-http` | `arcamea_transport_http` | `adapters/transport-http` | porta `VaultTransport` |
| `ipc-unix` | `arcamea_ipc_unix` | `adapters/ipc-unix` | porta `UiBridge` |
| `server` | `arcamea_server` | `server` | `core`, `proto`, `observability` |
| `linux-interface` | `arcamea_linux_interface` | `interfaces/linux` | `core`, `proto`, `observability` |
| `firefox-host` | `arcamea_firefox_host` | `interfaces/firefox-host` | `core`, `proto`, `observability` |

Direcção obrigatória: **adaptador → porta → Core**. `cargo tree -p core`
não pode conter `axum`, `rusqlite`, `tokio`, `serde_json`, SDK de SO nem
código de UI. Toolchain: Rust `1.100.0`, edição 2024, `resolver = "3"`.

## 2. Módulos e tipos do Core

```rust
arcamea_core::error::{DomainError, ALL_CODES}
arcamea_core::secret::Secret<T>
arcamea_core::ids::{VaultId, RecordId, DeviceId, Rev, SuiteId, Origin}
arcamea_core::ports::{
    Clock, Rng, SecureStore, VaultCache, VaultTransport, Logger, UiBridge,
    LogEvent, FillRequest,
}
arcamea_core::ports::fakes::{
    FakeClock, SeededRng, MemoryStore, MemoryTransport, CapturingLogger,
    CapturedLog, SilentUi,
}
```

### `DomainError`

Enum fechado, `Copy + Clone + Debug + Eq + Hash + thiserror::Error`, sem
campos sensíveis. `Display` devolve exactamente o código. API:

```rust
pub fn code(&self) -> &'static str;
pub fn status(&self) -> u16;
pub fn retryable(&self) -> bool;
pub fn title_key(&self) -> &'static str;   // chave em messages.pt.json
pub fn detail_key(&self) -> &'static str;  // chave em messages.pt.json
pub const ALL_CODES: [&str; 16];
```

Os 16 códigos, com `status` e `retryable`, são a fonte canónica do Apêndice A
de `PLANO.md`, replicada em `observability/problems.json` e
`messages/messages.pt.json`. `title_key()` e `detail_key()` devolvem o mesmo
código. Nenhum erro fora do catálogo pode ser criado por fases seguintes:
novos códigos exigem ADR nova.

### `Secret<T>`

```rust
pub struct Secret<T: Zeroize> { /* privado */ }
impl<T: Zeroize> Secret<T> {
    pub fn new(value: T) -> Self;
    pub fn expose(&self) -> &T;
}
```

`Debug` imprime sempre `[REDACTED]`; `Drop` chama `zeroize()`. Não existe
`Clone`, `Display` nem conversão implícita para o valor. Frase-mestre, VMK,
RK, wraps abertos, segredos TOTP, valores de campo, códigos 2FA e tokens
OPAQUE cruzam fronteiras como `Secret<T>` ou handle opaco.

### Identificadores e `Origin`

```rust
VaultId::parse(&str) -> Result<VaultId, DomainError>   // 32 hex, 128 bits
RecordId::parse(&str) -> Result<RecordId, DomainError>
DeviceId::parse(&str) -> Result<DeviceId, DomainError>
VaultId::as_bytes(&self) -> &[u8; 16]                  // idem RecordId/DeviceId
VaultId::hash_hex(&self) -> String                     // SHA-256, 16 bytes hex
Origin::parse(&str) -> Result<Origin, DomainError>
Origin::scheme(&self) -> &str
Origin::host(&self) -> &str
Origin::port(&self) -> u16                             // porta efetiva
Origin::hash_hex(&self) -> String                      // scheme|host|port
Rev::new(u64) / Rev::get(&self) -> u64 / Rev::next(&self) -> Result<Rev, DomainError>
SuiteId::new(u16) / SuiteId::get(&self) -> u16
```

`Debug` de identificadores e de `Origin` mostra apenas o hash truncado.
`Origin` valida `http` ou `https` minúsculos, host ASCII minúsculo sem
utilizador/caminho/consulta/fragmento/ponto final, porta explícita 1–65535
sem zeros à esquerda ou porta por omissão do esquema. Igualdade é exata
`scheme + host + port`: `https://banco.pt` não corresponde a
`https://banco.pt.seguro-login.com`, a outra porta ou a outro esquema.

## 3. Portas (traits do Core)

```rust
pub trait Clock { fn now_unix_ms(&self) -> i64; }
pub trait Rng { fn fill_bytes(&mut self, out: &mut [u8]); }
pub trait SecureStore {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, DomainError>;
    fn put(&mut self, key: &str, value: &[u8]) -> Result<(), DomainError>;
    fn delete(&mut self, key: &str) -> Result<(), DomainError>;
}
pub trait VaultCache {
    fn get_blob(&self, id: &[u8]) -> Result<Option<Vec<u8>>, DomainError>;
    fn put_blob(&mut self, id: &[u8], blob: &[u8]) -> Result<(), DomainError>;
}
pub trait VaultTransport {
    fn send(&mut self, envelope: &[u8]) -> Result<Vec<u8>, DomainError>;
}
pub trait Logger { fn log(&self, event: &LogEvent<'_>) -> Result<(), DomainError>; }
pub trait UiBridge {
    fn request_fill(&mut self, request: &FillRequest<'_>)
        -> Result<Option<Secret<Vec<u8>>>, DomainError>;
}
```

`LogEvent<'a>` tem `trace_id`, `op`, `outcome` e `fields: &'a [(&'a str, &'a str)]`;
`FillRequest<'a>` tem `trace_id`, `origin: &'a Origin` e `field_name`. Ambos
só transportam texto já seguro para logs. As fases P3–P12 recebem estas
portas por parâmetro; não as alteram nem criam dependências concretas no Core.

## 4. Observabilidade

```rust
pub const PROBLEM_CONTENT_TYPE: &str = "application/problem+json";
pub enum CatalogError { Malformed(String), UnknownCode(String) }
pub struct Problem {
    pub problem_type: String, // "type" no JSON
    pub title: String,
    pub status: u16,
    pub detail: String,
    pub instance: String,
    pub code: String,
    pub trace_id: String,
    pub retryable: bool,
    pub fields: BTreeMap<String, serde_json::Value>,
}
impl Problem {
    pub fn from_domain(error: &DomainError, trace_id: impl Into<String>,
                       instance: impl Into<String>) -> Result<Self, CatalogError>;
    pub fn with_field(mut self, key: impl Into<String>,
                      value: impl Into<serde_json::Value>) -> Self;
}
pub fn init_json_logger() -> Result<(), Box<dyn StdError + Send + Sync>>;
pub struct AuditEvent { /* trace_id, op, outcome, três hashes opcionais */ }
impl AuditEvent {
    pub fn new(trace_id: impl Into<String>, op: impl Into<String>,
               outcome: impl Into<String>) -> Self;
    pub fn with_vault_id_hash(self, hash: impl Into<String>) -> Self;
    pub fn with_record_id_hash(self, hash: impl Into<String>) -> Self;
    pub fn with_origin_hash(self, hash: impl Into<String>) -> Self;
}
pub fn emit_audit(event: &AuditEvent);
#[macro_export] macro_rules! arcamea_span; // arcamea.<modulo>.<funcao>
```

Extension members permitidos em `Problem`: **exactamente** `code`, `trace_id`,
`retryable`, `fields` além dos campos RFC 9457. `title`, `detail`, `status` e
`retryable` vêm sempre de `observability/problems.json`; a UI usa
`messages/messages.pt.json`. Erros HTTP usam `Content-Type:
application/problem+json`; IPC, NativeMessaging e FFI serializam o mesmo
objecto. Nenhuma resposta inclui stack trace, SQL, caminho interno ou nome de
crate.

Spans: `arcamea.<modulo>.<funcao>`, com `trace_id`, `op`, `outcome` e
`duration_ms`; `outcome` é `ok`, `err:<code>`, `conflict`, `queued` ou
`denied`. `scripts/check_spans.py` falha se uma função pública de `core/src`
ou `server/src` não tiver span. `arcamea_span!` está em
`arcamea_observability`; o Core usa `info_span!` directamente para não
puxar `serde_json` para a sua árvore de dependências.

## 5. Contrato protobuf

Ficheiro único: `proto/arcamea.proto`, pacote `arcamea.v1`, gerado em
`arcamea_proto::arcamea`. Mensagens: `Envelope`, `KdfParams`, `DeviceWrap`,
`VaultHeader`, `Field`, `Record`, `SyncBatch`; enum `Kind`. `VaultHeader`
mantém `reserved 10, 11`; `Record` mantém `reserved 8`. É proibido `map` em
mensagens assinadas: usar `repeated Field` ordenado por `name`. Field numbers
nunca são reutilizados. `payload` é sempre cifrotexto; `pad` é validado como
zeros até buckets de 4/16/64 KiB. O canonizador explícito e os vetores
dourados pertencem a P1; até lá este é apenas o contrato de nomes e campos.

## 6. Frase-mestre — regra partilhada (ADR-002)

A frase escolhida pelo utilizador chama-se **frase-mestre**; a frase de
backup é distinta, gerada pelo cliente com ≥80 bits, mostrada uma vez e
verificada por amostra (P12). A frase-mestre é validada **no cliente, antes
de qualquer KDF ou envio**:

- bytes UTF-8 exatos; espaços U+0020 são significativos e não são
  aparados, colapsados, convertidos nem normalizados;
- pelo menos um dígito decimal (categoria Unicode `Nd`);
- pelo menos uma letra maiúscula (categoria Unicode `Lu`);
- pelo menos um caracter não alfabético, não dígito e não espaço
  (por exemplo `@`, `,`, `!`, `#`);
- acentos e símbolos são aceites; não há conversão para ASCII;
- falta de qualquer requisito devolve `input.phrase_requirements_unmet`
  com o requisito em falta em `Problem.fields`, sem logs com o valor;
- o exemplo aceite é «Na minha casa todo mundo é bamba, 123 @ samba»,
  apresentado na UI precedido de «Ex.:» e nunca usado como valor por
  omissão.

Estas regras são um mínimo, não prova de entropia. O medidor de força é
local e não bloqueante; frase fraca só avança com aceitação explícita.
A implementação do validador pertence a P4; P0 apenas fixa o contrato.

## 7. Verificação e disciplina

| Comando | O que protege |
|---|---|
| `cargo fmt --all -- --check` | formato |
| `cargo clippy --workspace --all-targets -- -D warnings` | lints de ADR-001 (sem `unwrap`, `expect`, `panic` em `Result`; `unsafe` só no keystore) |
| `cargo test --workspace` | comportamento e redação |
| `python3 scripts/check_catalog.py` | `DomainError` ↔ `problems.json` ↔ `messages.pt.json` |
| `python3 scripts/check_spans.py` | spans em funções públicas |
| `bash scripts/repro-build.sh` | duas builds com o mesmo `SOURCE_DATE_EPOCH` |
| `cargo tree -p core` | revisão manual das dependências proibidas |

O `.github/workflows/ci.yml` executa os dez portos de `STACK.md` §5 por
ordem. Portos cujos alvos só existem em fases seguintes falham alto — nunca
`continue-on-error`. A discipline de commits segue os IDs `Pn.m` do
`PLANO.md`.
