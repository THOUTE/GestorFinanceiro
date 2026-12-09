# Novidades

Histórico de versões do Gestor Financeiro.

## [2.1.0] - 2026-12-09

### Novo
- A barra de título da janela acompanha o tema: mesma cor do fundo do app no tema claro e no escuro (Windows 11).
- Novo ícone do app, igual ao logo usado na interface.
- O ícone da janela muda de cor junto com a cor de destaque escolhida.

## [2.0.0] - 2026-12-09

Interface totalmente redesenhada, com visual moderno e minimalista.

### Novo
- Interface em HTML/CSS/JS numa janela nativa do Windows (pywebview), no lugar do Tkinter.
- Cards de resumo: saldo previsto, a receber, a pagar e progresso das contas quitadas.
- Tema claro e escuro, com 6 cores de destaque.
- Filtros por coluna com etiquetas removíveis, busca e filtro por tipo e categoria.
- Janelas de nova transação e de recorrência com máscara de valor em R$.
- Tela de recorrências com barra de parcelas e meses em destaque.
- Atalhos de teclado (`N`, `/`, `←` `→`, `Esc`).
- Script `build.bat` para gerar o executável com um clique.

### Alterado
- `financeiro.db` e `settings.json` agora ficam sempre na pasta do programa.
- Executável distribuído pela página de releases, e não mais dentro do repositório.
- README e manual reescritos, com capturas de tela.

### Compatibilidade
- Bancos de dados da versão 1.x continuam funcionando sem migração.

## [1.0.0] - 2025-11-14

Primeira versão pública, em Python + Tkinter.

- Login com usuário e senha.
- Lançamentos de receitas e despesas, com marcação de pago.
- Recorrências mensais com parcelas, meses específicos e projeções futuras.
- Filtros e ordenação por coluna.
- Personalização de cores da interface.

[2.1.0]: https://github.com/THOUTE/GestorFinanceiro/releases/tag/v2.1.0
[2.0.0]: https://github.com/THOUTE/GestorFinanceiro/releases/tag/v2.0.0
[1.0.0]: https://github.com/THOUTE/GestorFinanceiro/tree/e959048
