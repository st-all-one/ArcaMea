# Plano de implementação — ArcaMea

Este diretório é a sequência executável do projeto. Transforma `docs/ARQUITETURA.md` e `docs/dossie/` em trabalho ordenado, com critérios de aceitação por fase.

## Documentos

| Ficheiro | O que contém |
|---|---|
| `ADR-001.md` | Decisão arquitetural fundacional: simplicidade, determinismo, programação funcional, inversão de dependência, instrumentação por função, logs estruturados e Problem Details (RFC 9457). |
| `ADR-002.md` | Política da frase-mestre: espaços significativos, número, maiúscula e símbolo; distinção face à frase de backup. |
| `STACK.md` | Stack tecnológica, fronteiras, convenções de código e pipelines. |
| `PLANO.md` | Ordem detalhada e sequencial das fases P0–P13, com passos técnicos, dependências e DoD por fase. |

## Como usar

1. Ler `ADR-001.md` e `ADR-002.md` antes de qualquer código: definem o que não é negociável.
2. Executar as fases **por ordem**. Uma fase só fecha quando o seu DoD estiver verde; a fase seguinte não começa com DoD aberto.
3. Qualquer alteração a uma decisão da ADR-001 exige uma ADR nova que a substitua — nunca uma edição silenciosa.
4. O `PLANO.md` é o único índice de sequência. Não criar planos paralelos em ficheiros avulsos.

## Estado

- **Estado atual:** plano proposto, ainda sem código de implementação no repositório.
- **Entrada:** especificações visuais em `docs/dossie/propostas/` e decisões técnicas em `docs/dossie/05-sintese-transversal.md`, `docs/dossie/10-sintese-ui-e-fatores-humanos.md` e `docs/ARQUITETURA.md`.
- **Fora de âmbito deste plano:** a visão desktop detalhada (por pedido explícito na ronda de design) e as quatro decisões em aberto listadas na §11 de `docs/ARQUITETURA.md`, que são tratadas como decisões a tomar nas fases indicadas no `PLANO.md`.

## Convenções

- IDs de fase: `P0`, `P1`, …; IDs de passo: `P0.1`, `P0.2`, …. Usar estes identificadores em commits, issues e relatórios.
- Todos os exemplos de erro seguem RFC 9457 (`application/problem+json`).
- Toda a mensagem de UI vem do catálogo único `messages.pt.json`; não existe texto de erro escrito diretamente no componente.
- Toda a fase inclui: implementação, testes, observabilidade, documentação e verificação. DoD sem uma destas cinco partes não está completo.

## Fonte da verdade

| Tema | Ficheiro de referência |
|---|---|
| Invariantes de segurança | `docs/ARQUITETURA.md` §1 |
| Hierarquia de chaves e sync | `docs/ARQUITETURA.md` §§3–4 |
| Formato de fio | `docs/ARQUITETURA.md` §7 e `docs/dossie/snippets/vault.proto` |
| Textos e comportamento humano | `docs/dossie/10-sintese-ui-e-fatores-humanos.md` e `docs/dossie/propostas/` |
| Decisões de engenharia | ADR-001 e ADR-002 |
