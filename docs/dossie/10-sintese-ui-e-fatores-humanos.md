# Síntese — UI, erro do utilizador e coerção

Cruza os quatro recortes de fatores humanos (`06-ui-bitwarden.md`, `07-ui-keepass-pass.md`, `08-ui-2fa.md`, `09-ui-crypto.md`). Citações completas estão nesses ficheiros; aqui ficam as regras de desenho derivadas.

## 1. Regras extraídas com evidência

| Tema | Evidência nos recortes | Regra para o ArcaMea |
|---|---|---|
| Anti-phishing | Bitwarden revalida a origem no momento do fill e usa `event.isTrusted`; KeePassXC aceita sufixo de host e duplo-clique autoriza | Origem **exata**, revalidação viva, gesto explícito do utilizador, nunca autorização por duplo-clique |
| Fill por omissão | Bitwarden desliga fill por omissão e rejeita reprompt em fill automático | Preenchimento **nunca** automático; cada preenchimento é uma ação visível do utilizador |
| Força da senha | Cryptomator usa aviso não-bloqueante com mínimo 8; Bitwarden usa zxcvbn local e diálogo de aceitação para senha fraca/exosta | Medidor local, aviso claro, aceitação explícita quando fraca — nunca bloqueio silencioso nem "parece seguro" |
| Backup | Cryptomator valida CRC e assinatura da config mas **não verifica transcrição** na criação; age mostra a frase só no terminal | Mostrar uma vez, exigir verificação curta (ex.: 3 palavras sorteadas), confirmar que a chave abre o cofre (*key commitment*) |
| Recuperação | Bitwarden emergency access tem atraso, notificação, revoke e fingerprint; privacyIDEA tem token de visualização única e `timeShift` | Atraso + notificação + verificação por dispositivo enrolado; sem código único que desative todos os fatores |
| Clipboard | KeePassXC 10 s, KeePassDX 20 s, `pass` 45 s | Contagem visível, limpeza automática, restauro do conteúdo anterior, aviso explícito ao copiar |
| Screenshot | KeePassXC/KeePassDX bloqueiam por omissão; Bitwarden desktop permite por omissão | Bloqueio por omissão, sem opt-out fácil em cofre aberto |
| Biometria | KeePassDX avisa que ainda é preciso lembrar a credencial mas usa `setConfirmationRequired(false)`; Bitwarden invalida biometria e exige senha-mestre | Biometria só desembrulha chave do dispositivo; revogação exige frase-mestre; confirmação de utilizador obrigatória |
| KDF | KeePassXC faz benchmark com *Cancel* por omissão; KeePassDX ajusta parâmetros silenciosamente | Mostrar parâmetros e impacto, nunca ajustar em silêncio, validar limites mínimos |
| Relógio | Bitwarden diagnostica desvio >15 s; privacyIDEA tem `timeShift` | Janela curta, desvio aprendido no cliente, nunca confiar no servidor |
| FIDO2 | Bitwarden registra com `UserVerification=Discouraged`; libfido2 mostra retries e exige PIN/UV | `uv=required`, `rk` quando apropriado, explicação clara de perda e recuperação |
| Erros de integridade | sops falha fechado com valor observado/calculado, mas expõe `--ignore-mac` | Falha fechada, mensagem legível ("alguém alterou este registo"), sem escape hatch na UI |
| Rotação | sops mostra diff e pede `y/n` na troca de chaves | Diff de altersações + confirmação tipada em operações de rekey/revogação |

## 2. Coerção e duress — lacuna sistemática

Nos quatro recortes, **nenhum** clone continha duress PIN, cofre oculto, modo viagem ou negação plausível. Isto é uma oportunidade de desenho, mas também um aviso: funcionalidades de duress são fracas se o adversário souber que existem e podem ser usadas para punir o utilizador.

Proposta para o ArcaMea (todas as decisões são `[INFERENCE]`):

1. **Duress local e silencioso:** um PIN alternativo que desbloqueia um cofre "decoy" com entradas plausíveis criadas pelo próprio utilizador. Nunca sinalizar na UI que o modo duress está ativo; nunca notificar o servidor.
2. **Sem confirmação externa de duress:** nenhum email/SMS/push que traia o utilizador perante quem o coagiu.
3. **Check-in opcional:** se o utilizador não confirmar presença em N dias, um accesso de emergência pré-autorizado só pode ser ativado após atraso adicional e notificação aos dispositivos enrolados. Útil para 1–10 utilizadores, mas é uma decisão em aberto.
4. **Limites honestos:** documentar que duress não protege contra malware com acesso à memória, nem contra coerção continuada; a funcionalidade existe para reduzir dano, não para garantir segurança.

## 3. Checklist de erro do utilizador

- [ ] A UI mostra sempre o domínio exato e o esquema antes de preencher.
- [ ] Gerar senha é um botão grande; copiar tem feedback visível e contagem decrescente.
- [ ] A frase de backup é mostrada uma única vez, com verificação por amostra.
- [ ] Categorias/grupos são criados por arrastar ou por um menu simples — nunca por sintaxe.
- [ ] TOTP aparece em dígitos grandes, com emissor e conta por baixo, e um anel de tempo.
- [ ] Erros de sync dizem o que aconteceu e o que fazer, sem stack traces.
- [ ] Offline é um estado normal e visível, não um erro.
- [ ] Revogar dispositivo e rekey pedem confirmação tipada e mostram consequências.
- [ ] Biometria falhada oferece PIN/frase-mestre sem explicação de cripto.
- [ ] A interface usa palavras de todos os dias: "Frase-mestre", "Grupos", "Copiar código", "Dispositivos".

## 4. Princípios para os briefings visuais

Os ficheiros em `briefings/` seguem estes princípios:

- **Minimalismo:** uma ação principal por ecrã, muito espaço em branco, sem painéis de configuração visíveis por omissão.
- **Agrupamento:** grupos e categorias são a estrutura central do cofre, com views alternativas (lista, cartões, grelha, linha temporal, busca, tabuleiro).
- **2FA legível:** código grande, emissor/identidade visíveis, tempo restante óbvio, cópia com um toque.
- **Intuitivo para leigos:** linguagem plain, ícones com etiqueta, nenhum termo como "AEAD", "nonce" ou "KDF" na UI.
- **Diferentes abordagens:** pelo menos cinco variações por ecrã, com estruturas realmente distintas — não apenas cores diferentes.

## 5. Mapa de briefings

| Ficheiro | Ecrã |
|---|---|
| `briefings/01-onboarding.html` | Criar cofre e frase-mestre |
| `briefings/02-backup.html` | Frase de backup e verificação |
| `briefings/03-unlock.html` | Desbloqueio e biometria |
| `briefings/04-cofre-categorias.html` | Cofre, grupos e categorias |
| `briefings/05-detalhe.html` | Detalhe de uma entrada |
| `briefings/06-gerador.html` | Gerador de senhas |
| `briefings/07-2fa.html` | TOTP/HOTP legível |
| `briefings/08-extensao-e-mobile.html` | Extensão Firefox e preenchimento mobile |
| `briefings/09-dispositivos-recuperacao.html` | Dispositivos e recuperação |
| `briefings/10-estados-e-seguranca.html` | Offline, conflitos, duress e segurança |

## 6. Limites

Todas as recomendações acima são inferência a partir de código e documentação lidos nos clones; nenhum produto analisado implementa as mitigações de coerção propostas. A ausência de uma funcionalidade num clone shallow não prova que ela não exista na versão atual do produto.
