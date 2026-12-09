# 📘 Manual do Gestor Financeiro

Simples, rápido e funcional. Este guia mostra como começar e como tirar o melhor do app.

**Sumário**

1. [Instalação](#1-instalação)
2. [Primeiro acesso](#2-primeiro-acesso)
3. [Cadastrando ganhos e gastos fixos](#3-cadastrando-ganhos-e-gastos-fixos)
4. [Lançamentos avulsos](#4-lançamentos-avulsos)
5. [Marcando como pago](#5-marcando-como-pago)
6. [Cartões de crédito](#6-cartões-de-crédito)
7. [Entendendo o saldo](#7-entendendo-o-saldo)
8. [Filtros e organização](#8-filtros-e-organização)
9. [Aparência](#9-aparência)
10. [Dúvidas frequentes](#10-dúvidas-frequentes)

---

## 1. Instalação

1. Baixe o `GestorFinanceiro.exe` na [página de releases](https://github.com/THOUTE/GestorFinanceiro/releases/latest).
2. Coloque-o numa pasta só dele. Seus dados (`financeiro.db`) serão criados nessa mesma pasta.
3. Dê dois cliques para abrir.

> ⚠️ Se aparecer o alerta **"O Windows protegeu o computador"**, clique em **Mais informações → Executar assim mesmo**.

## 2. Primeiro acesso

1. Clique em **Criar conta**.
2. Escolha um **nome de usuário e uma senha**. Anote para não esquecer: não há como recuperar a senha.
3. Entre normalmente.

Cada pessoa da casa pode ter o próprio usuário, com os dados separados.

## 3. Cadastrando ganhos e gastos fixos

Comece pelas **recorrências**: tudo que entra ou sai todo mês. O app lança essas contas sozinho, mês a mês.

1. Clique em **Recorrências** no menu lateral e depois em **Nova recorrência**.
2. Escolha **Despesa** ou **Receita** e digite o valor.
3. Preencha a descrição, a categoria e a data do primeiro lançamento.
4. Defina a duração:
   - **Sem prazo final** para contas contínuas (aluguel, luz, salário).
   - **Nº de parcelas** para parcelamentos (ex.: 12 parcelas do curso).
5. Opcional: marque **meses específicos** para contas que não são mensais (ex.: IPVA só em janeiro, fevereiro e março). Sem nenhum mês marcado, a conta é lançada todo mês.

Ideias do que cadastrar:

- 💡 Conta de luz e 🚿 água
- 🏠 Aluguel ou financiamento
- 🚗 Parcelas do carro ou da moto
- 📺 Internet e assinaturas
- 💼 Salário

> Os meses futuros mostram essas contas como **Previsto**, para você planejar com antecedência.

## 4. Lançamentos avulsos

Para gastos ou ganhos que acontecem uma vez só (uma compra, um freela):

- Clique em **Nova transação** (ou tecle **N**) na tela de **Lançamentos**.

Em qualquer lançamento, use o **botão direito** (ou os ícones que aparecem ao passar o mouse) para:

- ✏️ **Editar** (também com **duplo clique**)
- 👥 **Duplicar**
- ❌ **Excluir**

## 5. Marcando como pago

Clique no **círculo da coluna "Pago"**. Ele fica verde, e o item sai das contas pendentes.

Uma conta **Prevista** (de um mês futuro) também pode ser marcada: ela é lançada na hora como paga.

## 6. Cartões de crédito

A fatura do cartão muda todo mês, por isso o ajuste é manual:

1. Cadastre cada cartão como **recorrência de despesa** com valor de **R$ 1,00**.
2. Quando a fatura chegar, vá ao mês dela em **Lançamentos**, dê um **duplo clique** no cartão (ou botão direito → **Editar**) e coloque o valor real.

## 7. Entendendo o saldo

O card **Saldo previsto** mostra **receitas pendentes menos despesas pendentes** do período. Itens já marcados como pagos não entram na conta. Ele fica vermelho quando o saldo é negativo.

**Ajustando o saldo.** Exemplo: você recebeu R$ 1.000, mas só pagou R$ 500 das contas e quer que o saldo mostre o que sobrou:

1. Deixe o recebimento **desmarcado** (pendente).
2. **Edite** o valor dele para o que sobrou (R$ 500).

Pronto, saldo corrigido!

## 8. Filtros e organização

- **Clique no título de uma coluna** para ordenar. Clique de novo para inverter a ordem.
- **Clique com o botão direito no título** (ou no ícone de funil) para **filtrar**: marque só os valores que quer ver.
- Use a **busca**, os botões **Todos / Receitas / Despesas** e a lista de **categorias**.
- Os filtros ativos aparecem como etiquetas. Clique no **×** para remover um, ou em **Limpar filtros**.

Tudo isso funciona também na tela de **Recorrências**.

**Atalhos úteis:** `N` nova transação · `/` buscar · `←` `→` trocar de mês · `Esc` fechar.

## 9. Aparência

Em **Aparência**, no menu lateral, escolha o tema **claro** ou **escuro** e uma das 6 cores de destaque.

## 10. Dúvidas frequentes

**Editar ou excluir um lançamento muda os outros meses?**
Não. Editar, duplicar ou excluir um lançamento afeta **só aquele mês**. Excluir uma ocorrência de recorrência impede que ela seja recriada naquele mês, e os outros continuam.

**E se eu editar a recorrência em si?**
Editar ou excluir uma regra na tela de **Recorrências** recria (ou apaga) os lançamentos **pendentes** dela. Os que já foram **pagos** ficam como estão.

**Onde ficam meus dados? Como faço backup?**
No arquivo `financeiro.db`, na mesma pasta do programa. Copie esse arquivo para fazer backup ou para levar para outro computador.

**Esqueci minha senha.**
Não há recuperação de senha. Crie um novo usuário.

---

📲 **Suporte:** WhatsApp (71) 98538-6563
