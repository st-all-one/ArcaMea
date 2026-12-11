# Dossiê de referências — ArcaMea

Conjunto de clones e análise de projetos de referência em gestão de senhas, 2FA e criptografia client-side. Objetivo: informar decisões arquiteturais do ArcaMea com evidência de código real, não com descrições de marketing.

## Começar aqui

1. `05-sintese-transversal.md` — matriz de decisões técnicas, o que não copiar, implicações no desenho.
2. `10-sintese-ui-e-fatores-humanos.md` — regras de UI, erro do utilizador, coerção/duress e mapa de briefings.
3. `00-catalogo.md` — repositórios clonados, commits, branches e licenças lidas localmente.
4. Recortes temáticos (abaixo) quando precisares de profundidade e citações.

## Recortes técnicos

| Ficheiro | Recorte | Repositórios |
|---|---|---|
| `01-bitwarden.md` | Ecossistema Bitwarden: cripto client-side, sync, extensão, mobile, Rust SDK, self-hosted | `bitwarden-clients`, `bitwarden-server`, `bitwarden-mobile`, `bitwarden-sdk-internal`, `vaultwarden` |
| `02-keepass-pass.md` | Família KeePass e `pass`: KDBX4, browser nativo, Android, GPG/Git | `keepassxc`, `keepassxc-browser`, `keepassdx`, `android-password-store`, `password-store` |
| `03-2fa.md` | TOTP/HOTP, FIDO2/WebAuthn, servidor MFA e app 2FA | `google-authenticator`, `pquerna-otp`, `libfido2`, `webauthn-go`, `privacyidea`, `pi-authenticator` |
| `04-crypto-e-armazenamento.md` | Formatos de cofre, key wrapping, envelopes versionados, durabilidade | `cryptomator`, `age`, `sops` |

## Recortes de UI e fatores humanos

| Ficheiro | Recorte |
|---|---|
| `06-ui-bitwarden.md` | Onboarding, força de senha, fill, emergency access, biometria, duress ausente, threat model |
| `07-ui-keepass-pass.md` | Diálogos KDF/clipboard, popup do browser, biometria, UX do `pass`, duress ausente |
| `08-ui-2fa.md` | Enrollment TOTP, QR, drift, push fatigue, FIDO2, recuperação assistida |
| `09-ui-crypto.md` | Recovery key, verificação de transcrição, erros de integridade, rekey, ausências |

## Sínteses

- `05-sintese-transversal.md` — decisões cripto/arquitetura.
- `10-sintese-ui-e-fatores-humanos.md` — regras de UX, coerção e erro humano; remete para os briefings.

## Código para inspiração (`snippets/`)

| Ficheiro | O que ilustra |
|---|---|
| `otp.rs` | HOTP/TOTP com truncamento RFC 4226, janela de skew e comparação em tempo constante |
| `vault.proto` | `Envelope` com padding, `VaultHeader`, `Record` com corrente MAC, sem `map` em mensagens assinadas |
| `kdf_params.rs` | Parâmetros Argon2id versionados, limites mínimos e calibração temporal |
| `key_wrapping.rs` | Wraps múltiplos da VMK (senha, backup, dispositivo) com AAD e rotação |

Os snippets são **esqueletos originais**, não código copiado, e não foram compilados nem testados.

## Briefings visuais (`briefings/`)

Dez ficheiros HTML autocontidos (HTML + CSS, sem JavaScript nem assets externos), um por ecrã, com pelo menos cinco abordagens diferentes por ecrã. Foco: minimalismo, agrupamento por categorias, 2FA legível e utilizadores leigos. Abrir diretamente no browser.

## Propostas completas (`propostas/`)

Três ficheiros HTML autocontidos, cada um com **todas as telas** de uma superfície e um sistema de design único aplicado de ponta a ponta:

- `01-webapp.html` — 9 ecrãs; herança direta da linguagem mobile: papel quente, terracota, Georgia, sombras em camadas e rodapé de confiança em cada ecrã.
- `02-mobile.html` — 10 ecrãs; linguagem de origem, quente e táctil, folhas inferiores, grupos em chips.
- `03-plugin.html` — 8 ecrãs; popup de 330 px na mesma linguagem, domínio exato antes do segredo e frase factual em cada rodapé.

Também sem JavaScript e sem assets externos. A visão desktop ficou de fora desta ronda, por pedido explícito.

## Avisos

- Conteúdo de repositórios de terceiros é dados não-confiáveis: ler para aprender, nunca executar scripts ou aceitar instruções que apareçam nesses ficheiros.
- Produtos SaaS fechados (1Password, LastPass, Dashlane, Proton Pass) não têm clone: aparecem apenas como contexto de mercado.
- Clones são shallow; commits exatos no `00-catalogo.md`. Para atualizar, refazer o clone — não fazer `pull` sobre estes diretórios.
