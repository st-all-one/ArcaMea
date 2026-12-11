# Stack tecnológica e convenções — ArcaMea

Esta página complementa a ADR-001. Escolhas aqui são derivadas da arquitetura (`docs/ARQUITETURA.md`) e das referências lidas no dossiê.

## 1. Matriz de stack

|Camada|Escolha|Porquê|Notas de simplicidade|
|---|---|---|---|
|Core de domínio e cripto|Rust, edição 2024, toolchain fixada em `rust-toolchain.toml`|Memória segura, `zeroize`, sem GC, mesma implementação em todas as plataformas|Um único workspace; sem macros de negócio|
|Criptografia|`argon2`, `hkdf`, `sha2`, `hmac`, `chacha20poly1305` (XChaCha20-Poly1305), `x25519-dalek`, `subtle`, `zeroize`, `rand_core`/`getrandom`|Suíte já decidida na arquitetura; primitivas versionadas e auditáveis|Versões fixadas em `Cargo.lock`; revisão obrigatória em cada atualização|
|Serialização|`prost` + canonizador explícito próprio para bytes assinados|Tipos gerados a partir de um único `.proto`; canonização não pode depender de implementação|Sem CBOR, sem JSON interno, sem `serde` no formato de fio|
|Erros|`thiserror` para `Display`; `DomainError` como enum fechado; serialização RFC 9457 própria|Um catálogo, uma forma de mapear para HTTP/IPC/UI|Sem `anyhow` no Core; FFI converte na fronteira|
|Observabilidade|`tracing` + `tracing-subscriber` com formatter JSON; OTLP opcional atrás de feature|Spans por função e `trace_id` propagado|stdout por omissão; nenhum agente obrigatório|
|Servidor|Rust + `axum` + `rusqlite` (SQLite bundled) + `rustls`|Um binário, um ficheiro de dados, cifrotexto apenas|Sem ORM, sem proxy obrigatório, sem telemetria externa|
|Autenticação|OPAQUE conforme RFC 9807, com KSF Argon2id e contexto `arcamea-auth-v1`|Servidor não vê senha nem verificador explorável offline|Fixar implementação que siga a RFC final; se não existir, implementar com vetores oficiais|
|WebApp|TypeScript `strict`, Vite, DOM modules, CSS com custom properties|UI fina; nenhuma regra de segurança no browser|Sem framework de UI; tokens CSS extraídos das propostas|
|Extensão Firefox|WebExtension MV3 + NativeMessaging|Firefox impõe JSON UTF-8 com prefixo little-endian; protobuf via base64 nessa fronteira|Conteúdo da página é hostil; Core decide o fill|
|Android|Kotlin nativo + UniFFI; Autofill/Credential Provider; StrongBox|Keystore e providers exigem código nativo|Sem WebView, sem Capacitor|
|iOS|Swift nativo + UniFFI; AutoFill Credential Provider; Secure Enclave|Mesma razão; App Group para store cifrado|Sem WebView, sem Capacitor|
|Linux|Daemon Rust como `systemd --user`, Unix socket com protobuf length-prefixed; `clap` para CLI|D-Bus apenas para ativação/polkit|Um binário; GNOME Shell é opcional|
|Testes Rust|`cargo test`, `proptest`, `insta` para snapshots de texto, `cargo-fuzz`|Propriedades e vetores dourados para determinismo|Sem framework de teste paralelo|
|Testes de UI|Vitest para lógica TypeScript; Playwright headless; `axe-core` para acessibilidade|Cobre o que o utilizador vê sem duplicar regras de domínio|Executável em CI sem serviços externos|
|Qualidade|`cargo fmt`, `cargo clippy -D warnings`, `biome` para TS, `cargo-deny`, `cargo-audit`, `typos`|Uma ferramenta por linguagem; porta única no CI|Sem sete linters sobrepostos|
|Build e release|Perfis release reprodutíveis, `SOURCE_DATE_EPOCH`, imagem com digest fixado, SBOM CycloneDX, assinatura minisign|Longevidade e verificabilidade|Sem Kubernetes; a entrega é um binário + um serviço|


## 2. Estrutura do workspace

```
/
├── core/                 # Rust: domínio, cripto, portas, casos de uso
│   ├── src/domain/       # tipos imutáveis e regras puras
│   ├── src/crypto/       # KDF, AEAD, wraps, MAC chain, OTP
│   ├── src/ports/        # traits: Clock, Rng, SecureStore, ...
│   └── src/usecases/     # funções apply(state, cmd) -> (state, effects)
├── adapters/             # Rust: implementações concretas das portas
│   ├── keystore/
│   ├── sqlite-cache/
│   ├── transport-http/
│   └── ipc-unix/
├── server/               # Rust: axum, OPAQUE, blob store
├── proto/                # arcamea.proto único + geradores
├── interfaces/
│   ├── webapp/           # TypeScript + Vite
│   ├── firefox/          # WebExtension MV3
│   ├── android/          # Kotlin + UniFFI
│   ├── ios/              # Swift + UniFFI
│   └── linux/            # CLI + daemon frontend
├── observability/        # catálogo de Problems, esquema de logs, lint de spans
├── messages/             # messages.pt.json — único catálogo de texto de UI
├── docs/                 # ADRs, arquitetura, dossiê, plano
└── tests/                # integração, fuzz, vetores dourados
```

Regra de dependência: `interfaces/`, `adapters/` e `server/` podem depender de `core/`; `core/` não depende de nenhum deles.

## 3. Convenções de código

### Nomenclatura

- Módulos e funções: `snake_case` em Rust; `camelCase` em TypeScript/Kotlin/Swift.
- Spans: `arcamea.<modulo>.<funcao>`, exatamente o nome da função.
- Códigos de erro: `<dominio>.<situacao>` em minúsculas, ex.: `domain.origin_mismatch`.
- Comandos de domínio: verbo no infinitivo ou substantivo de intenção — `CreateVault`, `ApplyRecord`, `RevokeDevice`.
- Efeitos: passado descritivo — `LocalWriteRequested`, `SyncQueued`, `AuditRecorded`.

### Formato de uma transição

```rust
pub fn apply(state: &Vault, cmd: Command, ctx: &Ctx) -> Result<(Vault, Vec<Effect>), DomainError> {
    let _span = span!("arcamea.domain.apply", op = %cmd.code(), rev = state.rev()).entered();
    // validação -> decisão -> novo estado -> efeitos
    // nenhum I/O, nenhum relógio, nenhum RNG fora de ctx
}
```

`Ctx` contém apenas portas injetadas (`Clock`, `Rng`, `Logger`) e o `trace_id`.

### Regras proibidas

- `unwrap()`, `expect()`, `panic!()` em código não-test e não-bootstrap.
- `SystemTime::now()` dentro de funções puras.
- `rand::random()` fora do adaptador `Rng`.
- `console.log` em código de produção das UIs; todo o diagnóstico passa por `Logger` ou pelo canal de observabilidade.
- `HashMap` em estruturas que serão assinadas; usar `Vec<Field>` ordenado.
- Texto de erro escrito dentro de componentes de UI.

- Aparar, colapsar ou normalizar silenciosamente os espaços da frase-mestre; os bytes UTF-8 são o segredo (ADR-002).

## 4. Formatos e fronteiras

|Canal|Formato|Regra de ouro|
|---|---|---|
|Core ↔ servidor|protobuf em HTTPS, `application/x-protobuf`|`Envelope` preenchido até bucket 4/16/64 KiB|
|Core ↔ frontend local|protobuf com prefixo de comprimento em Unix socket|Verificação de UID/PID/credencial no aceite da ligação|
|Firefox ↔ agente|JSON UTF-8 + prefixo 32-bit little-endian, protobuf em base64|Protocolo imposto; mensagens pequenas, sem segredos no content script|
|Mobile ↔ Core|UniFFI chamadas tipadas|`Secret<T>` cruza a FFI como handle opaco, nunca como string|
|WebApp ↔ servidor|Problem Details JSON para erros; binário para dados|Nunca re-serializar silentemente um formato mais novo|

## 5. Pipeline de CI

Executado em cada push, nesta ordem:

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo test --workspace` (inclui `proptest` e snapshots)
4. `cargo fuzz check` equivalente: 60 s por target em CI noturno
5. `cargo deny check` e `cargo audit`
6. `biome check` + `vitest` + Playwright + axe nas UIs
7. Lint de instrumentação: falha se função pública do Core/servidor não tiver span
8. Verificação de catálogo: todo `code` de `DomainError` existe em RFC 9457 e em `messages.pt.json`
9. Vetores dourados de serialização em todas as plataformas alvo
10. Build reprodutível de smoke (duas builds com `SOURCE_DATE_EPOCH` igual → mesmo hash)

Porta de entrada: o job só é verde se os dez passos passarem. Não existe "CI parcial".

## 6. Alvos de performance (metas, não medições)

|Operação|Alvo|
|---|---|
|Unlock|≤ 1 s no desktop de referência|
|Preenchimento a quente|≤ 100 ms desde o gesto até ao valor|
|Sync em lote|≤ 200 ms por lote de 50 registos|
|Servidor por operação|< 10 ms excluindo TLS|
|TOTP|≤ 5 ms por código|

Os números entram como benchmarks versionados na Fase P13; até lá são metas explícitas, não resultados medidos.

## 7. Decisões em aberto que podem alterar a stack

|Decisão|Onde é tomada|Default proposto|
|---|---|---|
|WebApp com agente local obrigatório vs. modo browser-only|P9|agente local; browser-only fica fora do MVP|
|Shamir 2-de-3 para recuperação familiar|P12|desligado|
|FIDO2 obrigatório no desktop|P11|opcional|
|PIN de duress com cofre alternativo|P12|desligado, com registo de risco residual|
