<div align="center">

# 💰 Gestor Financeiro

**Controle suas receitas, despesas e contas fixas num app simples, bonito e 100% offline.**

![Versão](https://img.shields.io/badge/vers%C3%A3o-2.1.0-5B5BD6)
![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?logo=windows&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Licença MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-green)

[**⬇️ Baixar para Windows**](https://github.com/THOUTE/GestorFinanceiro/releases/latest) ·
[Manual de uso](docs/MANUAL.md) ·
[Novidades](CHANGELOG.md)

<img src="docs/screenshots/lancamentos.png" alt="Tela de lançamentos do Gestor Financeiro" width="900">

</div>

---

## ✨ Recursos

- **Visão do mês num relance:** saldo previsto, quanto falta receber, quanto falta pagar e o progresso das contas quitadas.
- **Recorrências automáticas:** cadastre salário, aluguel, luz ou parcelamentos uma vez. O app lança tudo sozinho a cada mês e mostra as projeções dos meses futuros.
- **Parcelas e meses específicos:** recorrências com número de parcelas (ex.: 10/12) ou só em certos meses (ex.: IPVA de janeiro a março).
- **Marcar como pago com um clique**, editar, duplicar ou excluir pelo botão direito.
- **Filtros como numa planilha:** filtre e ordene qualquer coluna, busque pela descrição, filtre por tipo e categoria.
- **Tema claro e escuro**, com 6 cores de destaque. A barra de título e o ícone da janela acompanham o tema.
- **Atalhos de teclado** para quem gosta de agilidade.
- **Seus dados ficam no seu computador.** Nada é enviado para a internet, e cada usuário tem login com senha.

## 🖼️ Telas

| Tema escuro | Recorrências |
| :---: | :---: |
| <img src="docs/screenshots/lancamentos-escuro.png" alt="Tema escuro" width="440"> | <img src="docs/screenshots/recorrencias.png" alt="Tela de recorrências" width="440"> |
| **Nova transação** | **Filtro por coluna** |
| <img src="docs/screenshots/nova-transacao.png" alt="Janela de nova transação" width="440"> | <img src="docs/screenshots/filtro-coluna.png" alt="Filtro por coluna" width="440"> |

## ⬇️ Instalação

1. Baixe o `GestorFinanceiro.exe` na [página de releases](https://github.com/THOUTE/GestorFinanceiro/releases/latest).
2. Coloque o arquivo numa pasta só dele (ex.: `Documentos\GestorFinanceiro`). Os seus dados vão ficar salvos ao lado do `.exe`.
3. Dê dois cliques para abrir.

> **O Windows mostrou "O Windows protegeu o computador"?** Isso acontece com programas que não têm assinatura digital paga. Clique em **Mais informações → Executar assim mesmo**.

Na primeira vez, clique em **Criar conta**. Depois veja o [manual de uso](docs/MANUAL.md) para os primeiros passos.

## ⌨️ Atalhos

| Tecla | Ação |
| --- | --- |
| `N` | Nova transação (ou nova recorrência) |
| `/` ou `Ctrl+F` | Buscar |
| `←` `→` | Mês anterior / próximo |
| `Esc` | Fechar janelas e menus |
| Duplo clique | Editar |
| Botão direito na linha | Marcar como pago, editar, duplicar, excluir |
| Botão direito no título da coluna | Filtrar e ordenar a coluna |

## 💾 Seus dados

Tudo fica em dois arquivos **na mesma pasta do programa**:

| Arquivo | O que guarda |
| --- | --- |
| `financeiro.db` | Usuários, lançamentos e recorrências |
| `settings.json` | Tema e cor escolhidos |

- **Backup:** copie o `financeiro.db` para um pendrive ou para a nuvem.
- **Trocar de computador:** leve o `.exe` e o `financeiro.db` juntos para a mesma pasta.
- **Vindo da versão 1.x?** O banco antigo é compatível. Basta colocar o seu `financeiro.db` ao lado do novo `.exe`.

---

## 🛠️ Para desenvolvedores

### Rodar a partir do código

Requer **Python 3.10+** no Windows.

```bash
git clone https://github.com/THOUTE/GestorFinanceiro.git
cd GestorFinanceiro
pip install -r requirements.txt
python GestorFinanceiro.py
```

Para mexer no visual com as ferramentas do navegador (F12), abra no modo web:

```bash
python GestorFinanceiro.py --web
```

e acesse <http://localhost:8765>. Use `python GestorFinanceiro.py --debug` para abrir a janela nativa com o DevTools.

### Gerar o executável

Dê dois cliques em **`build.bat`** (ou rode-o no terminal). O executável fica em `dist\GestorFinanceiro.exe`.

### Como funciona

A lógica e o banco de dados são em **Python + SQLite**. A interface é **HTML/CSS/JavaScript** exibida numa janela nativa do Windows pelo [pywebview](https://pywebview.flowrl.com/), que usa o Edge WebView2 já incluso no Windows 10/11. O JavaScript chama os métodos da classe `Api` do Python.

```
GestorFinanceiro/
├── GestorFinanceiro.py    # backend: banco, recorrências e API para a interface
├── ui/
│   ├── index.html         # estrutura das telas
│   ├── styles.css         # design: cores, temas e componentes
│   └── app.js             # comportamento da interface
├── assets/
│   ├── icone.ico          # ícone do executável
│   └── icons/             # ícone da janela em cada cor de destaque
├── docs/
│   ├── MANUAL.md          # manual de uso
│   └── screenshots/       # imagens deste README
├── build.bat              # gera o .exe com PyInstaller
├── requirements.txt       # dependências Python
├── CHANGELOG.md           # histórico de versões
└── LICENSE                # licença MIT
```

### Contribuindo

Encontrou um problema ou tem uma ideia? Abra uma [issue](https://github.com/THOUTE/GestorFinanceiro/issues). Pull requests são bem-vindos.

---

## 💜 Apoie o projeto

Se o Gestor Financeiro foi útil para você, considere apoiar o desenvolvimento com um Pix. Qualquer valor faz diferença!

- **Chave Pix:** `71985386563`
- **Favorecido:** Davi Henrique

📲 Suporte pelo WhatsApp: (71) 98538-6563

## 📄 Licença

Distribuído sob a [licença MIT](LICENSE): você pode usar, copiar, modificar e redistribuir o código livremente, inclusive para fins comerciais, desde que mantenha o aviso de direitos autorais.
