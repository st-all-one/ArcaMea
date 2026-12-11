# Catálogo de repositórios de referência

Clonados em 2026-12-09 para apoio ao desenho do ArcaMea. Todos os clones são **shallow** (`--depth 1`, `--single-branch`); Bitwarden usa `sparse-checkout` (clients: `apps/browser`, `apps/desktop`, `libs`, `common`; server: `src`). `apps/mobile` não existe neste commit de `clients`: o mobile está em `bitwarden-mobile` e a cripto Rust em `bitwarden-sdk-internal`. Commit registado = HEAD do clone, não da upstream atual.

| Diretório | Upstream | Branch | Commit | Tamanho | Licença lida do ficheiro | Papel na referência |
|---|---|---|---|---|---|---|
| `bitwarden-clients` | github.com/bitwarden/clients | main | `83e82ae` | 141M | múltipla (GPL-3 / BSD / Bitwarden) | Extensão browser e desktop; cripto client-side e sync |
| `bitwarden-server` | github.com/bitwarden/server | main | `cc3ec2b` | 30M | AGPL-3 | Servidor de sync; zero-knowledge do lado servidor |
| `bitwarden-mobile` | github.com/bitwarden/mobile | main | `b543459` | 85M | GPL-3 | App legada .NET MAUI; autofill, enrollment e biometria (README remete para repos Android/iOS separados) |
| `bitwarden-sdk-internal` | github.com/bitwarden/sdk-internal | main | `4b958bf` | 29M | dual: GPL-3.0 **ou** Bitwarden SDK License v2.0 | Cripto Rust (`EncString`, KDF, KEK→CEK); a licença SDK v2 proíbe uso com implementações incompatíveis — reutilizar desenho, não o crate |
| `vaultwarden` | github.com/dani-garcia/vaultwarden | main | `6d5797b` | 6,3M | AGPL-3 | Servidor self-hosted compatível, popular em instalações pequenas |
| `keepassxc` | github.com/keepassxreboot/keepassxc | develop | `2bc4c18` | 56M | GPL-2/3 | Cofre local KDBX, KDF e higiene de memória |
| `keepassxc-browser` | github.com/keepassxreboot/keepassxc-browser | develop | `25809b5` | 5,4M | GPL-3 | Integração nativa browser, matching de origem |
| `keepassdx` | github.com/Kunzisoft/KeePassDX | master | `0889f07` | 27M | GPL-3 | Android, autofill e biometria |
| `android-password-store` | github.com/android-password-store/Android-Password-Store | develop | `a7916df` | 6,1M | GPL-3 | Cliente Android para `pass`, sincronização Git |
| `password-store` | github.com/zx2c4/password-store | master | `f554f79` | 628K | GPL-2+ | Modelo Unix minimalista baseado em GPG e ficheiros |
| `cryptomator` | github.com/cryptomator/cryptomator | develop | `0157cd7` | 22M | GPL-3 | Cofre client-side, formato versionado, key wrapping |
| `age` | github.com/FiloSottile/age | main | `27282b6` | 1,4M | BSD-3-Clause | Formato de ficheiro moderno, recipients e stanza |
| `sops` | github.com/getsops/sops | main | `23ce5ef` | 1,9M | MPL-2.0 | Chave de dados + múltiplos KMS, MAC chain, auditoria |
| `google-authenticator` | github.com/google/google-authenticator | master | `5178191` | 6,2M | Apache-2.0 | TOTP/HOTP de referência (PAM) |
| `pquerna-otp` | github.com/pquerna/otp | master | `617f8d5` | 244K | Apache-2.0 | Implementação idiomática de TOTP/HOTP |
| `libfido2` | github.com/Yubico/libfido2 | main | `55837d4` | 3,6M | BSD-2-Clause | FIDO2/CTAP2, resident keys, user verification |
| `webauthn-go` | github.com/duo-labs/webauthn | master | `ebaf9b7` | 1,2M | BSD-3-Clause | Servidor WebAuthn em Go (deprecado) |
| `privacyidea` | github.com/privacyidea/privacyidea | master | `4ee9704` | 130M | AGPL-3 | Servidor MFA enterprise, policies, token types, auditoria |
| `pi-authenticator` | github.com/privacyidea/pi-authenticator | master | `9c875f5` | 14M | Apache-2.0 | App 2FA com push e enrollment |

## Notas de uso

- Os documentos de análise estão em `dossie/`, numerados por recorte temático.
- Produtos SaaS conhecidos (1Password, LastPass, Dashlane, Proton Pass) são **código fechado**: não há clone útil; a sua influência aparece apenas como padrão de mercado, nunca como evidência de código.
- Nenhum destes projetos é zero-knowledge integral com servidor hostil como o ArcaMea; servem de inspiração pontual, não de referência de conformidade.
- Licenças lidas dos ficheiros `LICENSE*` locais. age = BSD-3-Clause, libfido2 = BSD-2-Clause, webauthn-go = BSD-3-Clause (correção face a uma primeira estimativa).
