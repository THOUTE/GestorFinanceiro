/* =====================================================================
   Gestor Financeiro — interface
   ===================================================================== */
"use strict";

/* ---------------------------------------------------------------------
   Ponte com o Python (pywebview ou modo --web)
   --------------------------------------------------------------------- */
const bridgeReady = new Promise((resolve) => {
  if (window.pywebview && window.pywebview.api) return resolve("pywebview");
  window.addEventListener("pywebviewready", () => resolve("pywebview"));
  if (location.protocol.startsWith("http")) setTimeout(() => resolve("http"), 250);
});

const api = new Proxy({}, {
  get: (_, name) => async (...args) => {
    const mode = await bridgeReady;
    const res = mode === "pywebview"
      ? await window.pywebview.api[name](...args)
      : await fetch(`/api/${name}`, { method: "POST", body: JSON.stringify(args) }).then((r) => r.json());
    if (!res || !res.ok) throw new Error((res && res.error) || "Falha de comunicação.");
    return res.data;
  },
});

/* ---------------------------------------------------------------------
   Ícones (traços no estilo Lucide)
   --------------------------------------------------------------------- */
const ICONS = {
  logo: '<path d="M3 17l5-5 4 4 8-8"/><path d="M14 8h6v6"/>',
  transfer: '<path d="M8 3 4 7l4 4"/><path d="M4 7h16"/><path d="m16 21 4-4-4-4"/><path d="M20 17H4"/>',
  repeat: '<path d="m17 2 4 4-4 4"/><path d="M3 11v-1a4 4 0 0 1 4-4h14"/><path d="m7 22-4-4 4-4"/><path d="M21 13v1a4 4 0 0 1-4 4H3"/>',
  sliders: '<path d="M21 4h-7M10 4H3M21 12h-9M8 12H3M21 20h-5M12 20H3"/><path d="M14 2v4M8 10v4M16 18v4"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  chevronLeft: '<path d="m15 18-6-6 6-6"/>',
  chevronRight: '<path d="m9 18 6-6-6-6"/>',
  chevronDown: '<path d="m6 9 6 6 6-6"/>',
  arrowUp: '<path d="M12 19V5M5 12l7-7 7 7"/>',
  arrowDown: '<path d="M12 5v14M19 12l-7 7-7-7"/>',
  arrowUpRight: '<path d="M7 17 17 7M8 7h9v9"/>',
  arrowDownLeft: '<path d="M17 7 7 17M16 17H7V8"/>',
  scale: '<path d="M12 3v18M5 21h14M3 7h18M6 7l-3 7a3 3 0 0 0 6 0L6 7ZM18 7l-3 7a3 3 0 0 0 6 0l-3-7Z"/>',
  checkCircle: '<circle cx="12" cy="12" r="9"/><path d="m8.5 12 2.5 2.5 4.5-5"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  x: '<path d="M18 6 6 18M6 6l12 12"/>',
  pencil: '<path d="M17 3a2.85 2.85 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/>',
  copy: '<rect x="8" y="8" width="13" height="13" rx="2"/><path d="M4 16a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2"/>',
  trash: '<path d="M3 6h18M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>',
  filter: '<path d="M22 3H2l8 9.46V19l4 2v-8.54L22 3z"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  calendar: '<rect x="3" y="4" width="18" height="18" rx="2"/><path d="M16 2v4M8 2v4M3 10h18"/>',
  inbox: '<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>',
  alert: '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4M12 17h.01"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 16v-4M12 8h.01"/>',
  sortAZ: '<path d="m3 16 4 4 4-4M7 20V4M20 8h-5M15 10V6.5a2.5 2.5 0 0 1 5 0V10M15 14h5l-5 6h5"/>',
  sortZA: '<path d="m3 8 4-4 4 4M7 4v16M20 8h-5M15 10V6.5a2.5 2.5 0 0 1 5 0V10M15 14h5l-5 6h5"/>',
  infinity: '<path d="M12 12c-2-2.67-4-4-6-4a4 4 0 1 0 0 8c2 0 4-1.33 6-4Zm0 0c2 2.67 4 4 6 4a4 4 0 0 0 0-8c-2 0-4 1.33-6 4Z"/>',
};
const icon = (name, cls = "") => `<svg class="i ${cls}" viewBox="0 0 24 24" aria-hidden="true">${ICONS[name] || ""}</svg>`;
const hydrateIcons = (root = document) => root.querySelectorAll("[data-icon]:empty").forEach((el) => { el.innerHTML = icon(el.dataset.icon); });

/* ---------------------------------------------------------------------
   Utilidades
   --------------------------------------------------------------------- */
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const MESES = ["Janeiro", "Fevereiro", "Março", "Abril", "Maio", "Junho", "Julho", "Agosto", "Setembro", "Outubro", "Novembro", "Dezembro"];
const MESES_CURTOS = ["Jan", "Fev", "Mar", "Abr", "Mai", "Jun", "Jul", "Ago", "Set", "Out", "Nov", "Dez"];
const DIAS = ["dom", "seg", "ter", "qua", "qui", "sex", "sáb"];

const brl = new Intl.NumberFormat("pt-BR", { style: "currency", currency: "BRL" });
const num2 = new Intl.NumberFormat("pt-BR", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const money = (v) => brl.format(v || 0);
const moneyParts = (v) => {
  const s = num2.format(Math.abs(v || 0));
  const [int, cents] = s.split(",");
  return `${v < 0 ? "−" : ""}<span class="cur">R$</span>${int}<span class="cents">,${cents}</span>`;
};
const parseISO = (s) => { const [y, m, d] = s.split("-").map(Number); return new Date(y, m - 1, d); };
const toISO = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
const fmtBR = (iso) => iso.split("-").reverse().join("/");
const plural = (n, s) => `${n} ${s}${n === 1 ? "" : "s"}`;
const cleanDesc = (d) => String(d || "").replace(/^\[R\]\s*/, "");
const isRecurring = (r) => !!r.recorrencia_id || /^\[R\]/.test(r.descricao || "");

const catColor = (name) => {
  let h = 0;
  for (const ch of String(name)) h = (h * 31 + ch.charCodeAt(0)) % 360;
  return `hsl(${h} 62% 52%)`;
};

/* ---------------------------------------------------------------------
   Estado
   --------------------------------------------------------------------- */
const now = new Date();
const state = {
  settings: { theme: "light", accent: "iris" },
  meta: { username: "", categorias: [], anos: [] },
  view: "tx",
  ano: now.getFullYear(),
  mes: now.getMonth() + 1,
  tipo: "Todos",
  categoria: "Todas",
  search: "",
  rows: [],
  tx: { sort: { col: "data", dir: "asc" }, filters: {} },
  rec: { rows: [], search: "", sort: { col: "descricao", dir: "asc" }, filters: {} },
};

/* ---------------------------------------------------------------------
   Toasts
   --------------------------------------------------------------------- */
function toast(msg, type = "ok") {
  const el = document.createElement("div");
  el.className = `toast ${type === "error" ? "error" : ""}`;
  el.innerHTML = `<span class="t-icon">${icon(type === "error" ? "x" : "check")}</span>${esc(msg)}`;
  $("#toast-root").appendChild(el);
  setTimeout(() => { el.classList.add("out"); setTimeout(() => el.remove(), 220); }, 2600);
}
const fail = (e) => toast(e.message || String(e), "error");

/* ---------------------------------------------------------------------
   Modais
   --------------------------------------------------------------------- */
const modalStack = [];
function openModal(html, { size = "", onMount } = {}) {
  closeMenus();
  const overlay = document.createElement("div");
  overlay.className = "overlay";
  overlay.innerHTML = `<div class="modal ${size}" role="dialog" aria-modal="true">${html}</div>`;
  $("#modal-root").appendChild(overlay);
  hydrateIcons(overlay);
  const modal = overlay.firstElementChild;
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    modalStack.splice(modalStack.indexOf(close), 1);
    overlay.classList.add("closing");
    setTimeout(() => overlay.remove(), 160);
  };
  overlay.addEventListener("mousedown", (e) => { if (e.target === overlay) close(); });
  $$("[data-close]", overlay).forEach((b) => b.addEventListener("click", close));
  modalStack.push(close);
  onMount && onMount(modal, close);
  const first = modal.querySelector("[autofocus], input:not([type=hidden]), button.btn--primary");
  first && setTimeout(() => first.focus(), 30);
  return close;
}

function confirmDialog({ title, message = "", confirmText = "Confirmar", cancelText = "Cancelar", danger = false }) {
  return new Promise((resolve) => {
    let result = false;
    openModal(`
      <div class="confirm-body">
        <div class="confirm-icon ${danger ? "danger" : "info"}">${icon(danger ? "trash" : "info")}</div>
        <h2 class="modal-title">${esc(title)}</h2>
        ${message ? `<p>${esc(message)}</p>` : ""}
      </div>
      <div class="modal-foot">
        <button class="btn btn--ghost" data-close>${esc(cancelText)}</button>
        <button class="btn ${danger ? "btn--danger" : "btn--primary"}" data-ok>${esc(confirmText)}</button>
      </div>`, {
      size: "modal--sm",
      onMount(modal, close) {
        $("[data-ok]", modal).addEventListener("click", () => { result = true; close(); });
        const obs = new MutationObserver(() => { if (!modal.isConnected) { obs.disconnect(); resolve(result); } });
        obs.observe($("#modal-root"), { childList: true });
      },
    });
  });
}

/* ---------------------------------------------------------------------
   Menus de contexto e popovers
   --------------------------------------------------------------------- */
function closeMenus() { $("#menu-root").innerHTML = ""; $$("tr.is-selected").forEach((tr) => tr.classList.remove("is-selected")); }

function placeFloating(el, x, y) {
  const { innerWidth: W, innerHeight: H } = window;
  const r = el.getBoundingClientRect();
  el.style.left = `${Math.min(x, W - r.width - 8)}px`;
  el.style.top = `${y + r.height > H - 8 ? Math.max(8, y - r.height) : y}px`;
}

function contextMenu(x, y, items) {
  closeMenus();
  const el = document.createElement("div");
  el.className = "menu";
  el.innerHTML = items.map((it, i) => it === "-" ? '<div class="menu-sep"></div>'
    : `<button class="menu-item ${it.danger ? "danger" : ""}" data-i="${i}">${icon(it.icon)}${esc(it.label)}</button>`).join("");
  $("#menu-root").appendChild(el);
  placeFloating(el, x, y);
  el.addEventListener("click", (e) => {
    const b = e.target.closest("[data-i]");
    if (!b) return;
    closeMenus();
    items[+b.dataset.i].action();
  });
}

document.addEventListener("mousedown", (e) => {
  if (!e.target.closest(".menu, .popover")) closeMenus();
});
window.addEventListener("resize", closeMenus);

/* ---------------------------------------------------------------------
   Tabela genérica com ordenação e filtros por coluna
   --------------------------------------------------------------------- */
/**
 * cols: [{ key, label, value(row) -> valor bruto p/ ordenar, text(row) -> texto p/ filtro,
 *          render(row) -> html, align, filterable, sortable, width }]
 */
function applyColumnFilters(rows, cols, filters) {
  const active = Object.entries(filters);
  if (!active.length) return rows;
  return rows.filter((r) => active.every(([k, set]) => set.has(cols.find((c) => c.key === k).text(r))));
}

function sortRows(rows, cols, sort) {
  const col = cols.find((c) => c.key === sort.col);
  if (!col) return rows;
  const dir = sort.dir === "desc" ? -1 : 1;
  return [...rows].sort((a, b) => {
    const va = col.value(a), vb = col.value(b);
    if (typeof va === "number" && typeof vb === "number") return (va - vb) * dir;
    return String(va).localeCompare(String(vb), "pt-BR", { numeric: true }) * dir;
  });
}

function renderTableHead(cols, tableState) {
  return `<thead><tr>${cols.map((c) => {
    const sorted = tableState.sort.col === c.key;
    const filtered = !!tableState.filters[c.key];
    const cls = [c.align || "", sorted ? "is-sorted" : ""].join(" ");
    const label = c.sortable === false
      ? `<span>${esc(c.label)}</span>`
      : `<button class="th-sort" data-sort="${c.key}">${esc(c.label)}${sorted ? icon(tableState.sort.dir === "asc" ? "arrowUp" : "arrowDown") : ""}</button>`;
    const filter = c.filterable ? `<button class="th-filter ${filtered ? "is-on" : ""}" data-filter="${c.key}" title="Filtrar">${icon("filter")}</button>` : "";
    return `<th class="${cls}" ${c.width ? `style="width:${c.width}"` : ""} data-col="${c.key}"><span class="th-inner">${label}${filter}</span></th>`;
  }).join("")}</tr></thead>`;
}

function bindTableHead(container, cols, tableState, allRowsFn, rerender) {
  $$("[data-sort]", container).forEach((b) => b.addEventListener("click", () => {
    const k = b.dataset.sort;
    tableState.sort = tableState.sort.col === k ? { col: k, dir: tableState.sort.dir === "asc" ? "desc" : "asc" } : { col: k, dir: "asc" };
    rerender();
  }));
  const openFilter = (key, anchor) => {
    const col = cols.find((c) => c.key === key);
    if (!col || !col.filterable) return;
    // Valores disponíveis considerando os outros filtros (igual planilhas)
    const others = Object.fromEntries(Object.entries(tableState.filters).filter(([k]) => k !== key));
    const subset = applyColumnFilters(allRowsFn(), cols, others);
    const values = [...new Set(subset.map(col.text))];
    filterPopover(anchor, col, values, tableState, rerender);
  };
  $$("[data-filter]", container).forEach((b) => b.addEventListener("click", (e) => { e.stopPropagation(); openFilter(b.dataset.filter, b); }));
  $$("th[data-col]", container).forEach((th) => th.addEventListener("contextmenu", (e) => {
    e.preventDefault();
    openFilter(th.dataset.col, th.querySelector("[data-filter]") || th);
  }));
}

function filterPopover(anchor, col, values, tableState, rerender) {
  closeMenus();
  const numeric = values.every((v) => !isNaN(parseFloat(String(v).replace(/[^\d,-]/g, "").replace(",", "."))));
  const sortVals = (dir) => values.sort((a, b) => {
    if (col.sortText) return (col.sortText(a) - col.sortText(b)) * dir;
    return String(a).localeCompare(String(b), "pt-BR", { numeric: true }) * dir;
  });
  sortVals(1);
  const current = tableState.filters[col.key];
  const checked = new Set(current ? [...current] : values);

  const el = document.createElement("div");
  el.className = "popover";
  el.innerHTML = `
    <div class="pop-title">Filtrar por ${esc(col.label.toLowerCase())}</div>
    <div class="pop-sort">
      <button class="btn btn--secondary btn--sm" data-s="asc">${icon("sortAZ")}${numeric ? "Menor" : "A → Z"}</button>
      <button class="btn btn--secondary btn--sm" data-s="desc">${icon("sortZA")}${numeric ? "Maior" : "Z → A"}</button>
    </div>
    <input class="input pop-search" placeholder="Buscar valores…">
    <div class="pop-links"><button class="link" data-all>Selecionar tudo</button><button class="link" data-none>Limpar</button></div>
    <div class="pop-list"></div>
    <div class="pop-foot"><button class="btn btn--ghost btn--sm" data-cancel>Cancelar</button><button class="btn btn--primary btn--sm" data-apply>Aplicar</button></div>`;
  $("#menu-root").appendChild(el);

  const list = $(".pop-list", el);
  const draw = () => {
    const q = $(".pop-search", el).value.toLowerCase();
    list.innerHTML = values.filter((v) => String(v).toLowerCase().includes(q)).map((v) => `
      <label class="pop-opt"><input type="checkbox" value="${esc(v)}" ${checked.has(v) ? "checked" : ""}><span class="box">${icon("check")}</span><span class="t">${esc(v || "(vazio)")}</span></label>`).join("");
  };
  draw();
  list.addEventListener("change", (e) => { const v = e.target.value; e.target.checked ? checked.add(v) : checked.delete(v); });
  $(".pop-search", el).addEventListener("input", draw);
  $("[data-all]", el).addEventListener("click", () => { values.forEach((v) => checked.add(v)); draw(); });
  $("[data-none]", el).addEventListener("click", () => { checked.clear(); draw(); });
  $$("[data-s]", el).forEach((b) => b.addEventListener("click", () => {
    tableState.sort = { col: col.key, dir: b.dataset.s };
    sortVals(b.dataset.s === "asc" ? 1 : -1);
    draw();
    rerender(true);
  }));
  $("[data-cancel]", el).addEventListener("click", closeMenus);
  $("[data-apply]", el).addEventListener("click", () => {
    if (checked.size === 0 || values.every((v) => checked.has(v))) delete tableState.filters[col.key];
    else tableState.filters[col.key] = new Set(checked);
    closeMenus();
    rerender();
  });

  const r = anchor.getBoundingClientRect();
  placeFloating(el, r.left - 8, r.bottom + 6);
  setTimeout(() => $(".pop-search", el).focus(), 20);
}

function renderChips(container, cols, tableState, rerender) {
  container.innerHTML = Object.entries(tableState.filters).map(([k, set]) => {
    const col = cols.find((c) => c.key === k);
    const label = set.size === 1 ? [...set][0] || "(vazio)" : `${set.size} selecionados`;
    return `<span class="chip">${esc(col.label)}: ${esc(label)}<button data-rm="${k}" title="Remover filtro">${icon("x")}</button></span>`;
  }).join("");
  $$("[data-rm]", container).forEach((b) => b.addEventListener("click", () => { delete tableState.filters[b.dataset.rm]; rerender(); }));
}

/* ---------------------------------------------------------------------
   Tema
   --------------------------------------------------------------------- */
function applyTheme() {
  document.documentElement.dataset.theme = state.settings.theme;
  document.documentElement.dataset.accent = state.settings.accent;
}

async function saveSettings(patch) {
  Object.assign(state.settings, patch);
  applyTheme();
  try { state.settings = await api.save_settings(patch); } catch (e) { fail(e); }
}

const ACCENTS = [
  ["iris", "#5B5BD6", "Íris"], ["blue", "#0A84FF", "Azul"], ["violet", "#8E4EC6", "Violeta"],
  ["teal", "#0D9488", "Turquesa"], ["orange", "#F76B15", "Laranja"], ["graphite", "#1C2024", "Grafite"],
];

function openSettings() {
  const draw = (modal) => {
    $$(".theme-opt", modal).forEach((b) => b.classList.toggle("is-on", b.dataset.theme === state.settings.theme));
    $$(".swatch", modal).forEach((b) => b.classList.toggle("is-on", b.dataset.accent === state.settings.accent));
  };
  openModal(`
    <div class="modal-head">
      <div><h2 class="modal-title">Aparência</h2><p class="modal-sub">Personalize o visual do app.</p></div>
      <button class="icon-btn" data-close>${icon("x")}</button>
    </div>
    <div class="modal-body">
      <div class="setting-group">
        <div class="setting-label">Tema</div>
        <div class="theme-options">
          <button class="theme-opt" data-theme="light"><div class="theme-preview light"><i></i><i></i></div><span>Claro</span></button>
          <button class="theme-opt" data-theme="dark"><div class="theme-preview dark"><i></i><i></i></div><span>Escuro</span></button>
        </div>
      </div>
      <div class="setting-group">
        <div class="setting-label">Cor de destaque</div>
        <div class="swatches">
          ${ACCENTS.map(([k, c, n]) => `<button class="swatch" data-accent="${k}" style="--sw:${c}" title="${n}">${icon("check")}</button>`).join("")}
        </div>
      </div>
    </div>
    <div class="modal-foot"><button class="btn btn--primary" data-close>Pronto</button></div>`, {
    onMount(modal) {
      draw(modal);
      $$(".theme-opt", modal).forEach((b) => b.addEventListener("click", async () => { await saveSettings({ theme: b.dataset.theme }); draw(modal); }));
      $$(".swatch", modal).forEach((b) => b.addEventListener("click", async () => { await saveSettings({ accent: b.dataset.accent }); draw(modal); }));
    },
  });
}

/* ---------------------------------------------------------------------
   Autenticação
   --------------------------------------------------------------------- */
let authMode = "login";
function setAuthMode(mode) {
  authMode = mode;
  const reg = mode === "register";
  $("#auth-title").textContent = reg ? "Criar sua conta" : "Bem-vindo de volta";
  $("#auth-sub").textContent = reg ? "Leva menos de um minuto." : "Entre para acompanhar suas finanças.";
  $("#auth-submit").textContent = reg ? "Criar conta" : "Entrar";
  $("#auth-switch-text").textContent = reg ? "Já tem uma conta?" : "Ainda não tem conta?";
  $("#auth-switch").textContent = reg ? "Entrar" : "Criar conta";
  $("#auth-confirm-wrap").hidden = !reg;
  $("#auth-error").textContent = "";
  $("#auth-user").focus();
}

function showAuth() {
  $("#app-view").hidden = true;
  $("#auth-view").hidden = false;
  $("#auth-pass").value = "";
  $("#auth-confirm").value = "";
  setAuthMode("login");
}

async function submitAuth(e) {
  e.preventDefault();
  const user = $("#auth-user").value.trim();
  const pass = $("#auth-pass").value;
  const err = $("#auth-error");
  const card = $(".auth-card");
  const shake = (msg) => { err.textContent = msg; card.classList.remove("shake"); void card.offsetWidth; card.classList.add("shake"); };
  if (!user || !pass) return shake("Preencha usuário e senha.");
  const btn = $("#auth-submit");
  btn.disabled = true;
  try {
    if (authMode === "register") {
      if (pass !== $("#auth-confirm").value) return shake("As senhas não coincidem.");
      await api.register(user, pass);
      toast("Conta criada! Entrando…");
    }
    await api.login(user, pass);
    await enterApp();
  } catch (ex) {
    shake(ex.message);
  } finally {
    btn.disabled = false;
  }
}

async function enterApp() {
  $("#auth-view").hidden = true;
  $("#app-view").hidden = false;
  await refreshMeta();
  $("#user-name").textContent = state.meta.username;
  $("#user-avatar").textContent = (state.meta.username || "?").slice(0, 1);
  switchView("tx");
}

/* ---------------------------------------------------------------------
   Navegação
   --------------------------------------------------------------------- */
function switchView(view) {
  state.view = view;
  $$(".nav-item[data-view]").forEach((b) => b.classList.toggle("is-active", b.dataset.view === view));
  $("#view-tx").hidden = view !== "tx";
  $("#view-rec").hidden = view !== "rec";
  $(".main").scrollTop = 0;
  if (view === "tx") loadTransactions();
  else loadRecurrences();
}

/* ---------------------------------------------------------------------
   Lançamentos
   --------------------------------------------------------------------- */
async function refreshMeta() {
  state.meta = await api.get_meta();
  const anos = new Set(state.meta.anos.map(Number));
  anos.add(state.ano);
  const sorted = [...anos].sort((a, b) => b - a);
  $("#year-select").innerHTML = sorted.map((a) => `<option value="${a}" ${a === state.ano ? "selected" : ""}>${a}</option>`).join("");
  const cats = state.meta.categorias;
  if (state.categoria !== "Todas" && !cats.includes(state.categoria)) state.categoria = "Todas";
  $("#cat-filter").innerHTML = `<option value="Todas">Todas as categorias</option>` +
    cats.map((c) => `<option ${c === state.categoria ? "selected" : ""}>${esc(c)}</option>`).join("");
}

function renderMonths() {
  const isThisYear = state.ano === now.getFullYear();
  $("#months").innerHTML = ["Ano", ...MESES_CURTOS].map((m, i) => `
    <button class="month ${state.mes === i ? "is-active" : ""} ${isThisYear && i === now.getMonth() + 1 ? "is-now" : ""}" data-m="${i}" role="tab">${m}</button>`).join("");
  $("#period-title").innerHTML = state.mes ? `${MESES[state.mes - 1]} <span class="dim">${state.ano}</span>` : `Ano de ${state.ano}`;
}

async function loadTransactions() {
  renderMonths();
  try {
    state.rows = await api.get_transactions({ ano: state.ano, mes: state.mes });
  } catch (e) { fail(e); state.rows = []; }
  renderTransactions();
}

const TX_COLS = [
  {
    key: "pago", label: "Pago", width: "64px", align: "center",
    value: (r) => (r.pago ? 1 : 0), text: (r) => (r.virtual ? "Previsto" : r.pago ? "Pago" : "Pendente"), filterable: true,
    render: (r) => `<button class="check ${r.pago ? "is-on" : ""} ${r.virtual ? "is-virtual" : ""}" data-act="toggle" title="${r.pago ? "Marcar como pendente" : "Marcar como pago"}">${icon("check")}</button>`,
  },
  {
    key: "data", label: "Data", width: "120px",
    value: (r) => r.data, text: (r) => fmtBR(r.data), filterable: true,
    sortText: (t) => Number(t.split("/").reverse().join("")),
    render: (r) => { const d = parseISO(r.data); return `<span class="date num"><b>${String(d.getDate()).padStart(2, "0")}</b>${MESES_CURTOS[d.getMonth()].toLowerCase()}${state.mes ? ` · ${DIAS[d.getDay()]}` : ""}</span>`; },
  },
  {
    key: "descricao", label: "Descrição",
    value: (r) => cleanDesc(r.descricao).toLowerCase(), text: (r) => cleanDesc(r.descricao), filterable: true,
    render: (r) => {
      const pos = r.tipo === "Receita";
      const sub = r.virtual ? `${icon("clock")}Previsto · recorrente` : isRecurring(r) ? `${icon("repeat")}Recorrente` : (pos ? "Receita" : "Despesa");
      return `<div class="cell-desc">
        <span class="tx-icon ${pos ? "pos" : "neg"}">${icon(pos ? "arrowDownLeft" : "arrowUpRight")}</span>
        <span class="cell-desc-text"><span class="cell-title" title="${esc(cleanDesc(r.descricao))}">${esc(cleanDesc(r.descricao))}</span><span class="cell-sub">${sub}</span></span>
      </div>`;
    },
  },
  {
    key: "categoria", label: "Categoria", width: "190px",
    value: (r) => (r.categoria || "").toLowerCase(), text: (r) => r.categoria || "", filterable: true,
    render: (r) => (r.categoria ? `<span class="badge cat-badge" style="--cat:${catColor(r.categoria)}"><span class="dot"></span>${esc(r.categoria)}</span>` : `<span style="color:var(--text-3)">—</span>`),
  },
  {
    key: "tipo", label: "Tipo", width: "120px",
    value: (r) => r.tipo, text: (r) => r.tipo, filterable: true,
    render: (r) => `<span class="badge ${r.tipo === "Receita" ? "badge--pos" : "badge--neg"}"><span class="dot"></span>${r.tipo}</span>`,
  },
  {
    key: "valor", label: "Valor", width: "150px", align: "right",
    value: (r) => (r.tipo === "Receita" ? 1 : -1) * r.valor, text: (r) => num2.format(r.valor), filterable: true,
    sortText: (t) => Number(String(t).replace(/\./g, "").replace(",", ".")),
    render: (r) => `<span class="amount ${r.tipo === "Receita" ? "pos" : "neg"}">${r.tipo === "Receita" ? "+" : "−"} ${money(r.valor)}</span>`,
  },
  {
    key: "acoes", label: "", width: "116px", align: "right", sortable: false,
    render: () => `<span class="row-actions">
      <button class="icon-btn" data-act="edit" title="Editar">${icon("pencil")}</button>
      <button class="icon-btn" data-act="dup" title="Duplicar">${icon("copy")}</button>
      <button class="icon-btn danger" data-act="del" title="Excluir">${icon("trash")}</button></span>`,
  },
];

function txBaseRows() {
  const q = state.search.trim().toLowerCase();
  return state.rows.filter((r) =>
    (state.tipo === "Todos" || r.tipo === state.tipo) &&
    (state.categoria === "Todas" || r.categoria === state.categoria) &&
    (!q || cleanDesc(r.descricao).toLowerCase().includes(q)));
}

function renderTransactions() {
  const base = txBaseRows();
  const rows = sortRows(applyColumnFilters(base, TX_COLS, state.tx.filters), TX_COLS, state.tx.sort);
  renderKPIs(rows);

  const wrap = $("#tx-table");
  if (!rows.length) {
    const filtered = base.length !== state.rows.length || Object.keys(state.tx.filters).length;
    wrap.innerHTML = `<div class="empty">
      <div class="empty-art">${icon(filtered ? "search" : "inbox")}</div>
      <h3>${filtered ? "Nada encontrado" : "Nenhum lançamento neste período"}</h3>
      <p>${filtered ? "Tente ajustar ou limpar os filtros aplicados." : "Adicione uma receita ou despesa para começar a acompanhar seu saldo."}</p>
      ${filtered ? `<button class="btn btn--secondary" data-empty="clear">${icon("x")}Limpar filtros</button>` : `<button class="btn btn--primary" data-empty="new">${icon("plus")}Nova transação</button>`}
    </div>`;
    $("[data-empty]", wrap).addEventListener("click", (e) => (e.currentTarget.dataset.empty === "new" ? openTxModal() : clearTxFilters()));
  } else {
    const pagos = rows.filter((r) => r.pago).length;
    const previstos = rows.filter((r) => r.virtual).length;
    wrap.innerHTML = `<table class="table">${renderTableHead(TX_COLS, state.tx)}<tbody>${rows.map((r, i) => `
      <tr data-i="${i}" class="${r.pago ? "is-paid" : ""} ${r.virtual ? "is-virtual" : ""}" style="animation-delay:${Math.min(i, 20) * 12}ms">
        ${TX_COLS.map((c) => `<td class="${c.align || ""}">${c.render(r)}</td>`).join("")}
      </tr>`).join("")}</tbody></table>
      <div class="table-foot"><span><b>${rows.length}</b> lançamento${rows.length > 1 ? "s" : ""} · ${pagos} pago${pagos === 1 ? "" : "s"}${previstos ? ` · ${previstos} previsto${previstos > 1 ? "s" : ""}` : ""}</span><span>Clique direito numa linha para mais opções</span></div>`;
    bindTableHead(wrap, TX_COLS, state.tx, txBaseRows, renderTransactions);
    const tbody = $("tbody", wrap);
    tbody.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-act]");
      const tr = e.target.closest("tr");
      if (!tr) return;
      const row = rows[+tr.dataset.i];
      if (btn) return rowAction(btn.dataset.act, row, btn);
    });
    tbody.addEventListener("dblclick", (e) => {
      const tr = e.target.closest("tr");
      if (tr && !e.target.closest("[data-act]")) rowAction("edit", rows[+tr.dataset.i]);
    });
    tbody.addEventListener("contextmenu", (e) => {
      const tr = e.target.closest("tr");
      if (!tr) return;
      e.preventDefault();
      const row = rows[+tr.dataset.i];
      contextMenu(e.clientX, e.clientY, [
        { icon: "checkCircle", label: row.pago ? "Marcar como pendente" : "Marcar como pago", action: () => rowAction("toggle", row) },
        "-",
        { icon: "pencil", label: "Editar", action: () => rowAction("edit", row) },
        { icon: "copy", label: "Duplicar", action: () => rowAction("dup", row) },
        "-",
        { icon: "trash", label: "Excluir", danger: true, action: () => rowAction("del", row) },
      ]);
      tr.classList.add("is-selected");
    });
  }

  renderChips($("#active-chips"), TX_COLS, state.tx, renderTransactions);
  const anyFilter = state.tipo !== "Todos" || state.categoria !== "Todas" || state.search || Object.keys(state.tx.filters).length;
  $("#btn-clear").hidden = !anyFilter;
}

function renderKPIs(rows) {
  let rec = 0, desp = 0, recN = 0, despN = 0, pagos = 0;
  for (const r of rows) {
    if (r.pago) { pagos++; continue; }
    if (r.tipo === "Receita") { rec += r.valor; recN++; } else { desp += r.valor; despN++; }
  }
  const saldo = rec - desp;
  const pct = rows.length ? Math.round((pagos / rows.length) * 100) : 0;
  $("#kpis").innerHTML = `
    <div class="kpi kpi--hero ${saldo < 0 ? "is-neg" : ""}">
      <div class="kpi-head"><span class="kpi-label">Saldo previsto</span><span class="kpi-icon">${icon("scale")}</span></div>
      <div class="kpi-value">${moneyParts(saldo)}</div>
      <div class="kpi-meta">Receitas menos despesas ainda pendentes</div>
    </div>
    <div class="kpi">
      <div class="kpi-head"><span class="kpi-label">A receber</span><span class="kpi-icon pos">${icon("arrowDownLeft")}</span></div>
      <div class="kpi-value">${moneyParts(rec)}</div>
      <div class="kpi-meta">${plural(recN, "receita")} pendente${recN === 1 ? "" : "s"}</div>
    </div>
    <div class="kpi">
      <div class="kpi-head"><span class="kpi-label">A pagar</span><span class="kpi-icon neg">${icon("arrowUpRight")}</span></div>
      <div class="kpi-value">${moneyParts(desp)}</div>
      <div class="kpi-meta">${plural(despN, "despesa")} pendente${despN === 1 ? "" : "s"}</div>
    </div>
    <div class="kpi">
      <div class="kpi-head"><span class="kpi-label">Concluído</span><span class="kpi-icon acc">${icon("checkCircle")}</span></div>
      <div class="kpi-value num">${pct}<span class="cents">%</span></div>
      <div class="progress"><span style="width:${pct}%"></span></div>
      <div class="kpi-meta">${pagos} de ${rows.length} quitados</div>
    </div>`;
}

async function rowAction(act, row, btn) {
  try {
    if (act === "toggle") {
      btn && btn.classList.add("pop");
      await api.toggle_paid(row);
      if (row.virtual) toast("Projeção lançada como paga");
      await loadTransactions();
    } else if (act === "edit") {
      if (row.virtual) {
        const ok = await confirmDialog({ title: "Lançar esta projeção?", message: "Esta é uma ocorrência futura de uma recorrência. Para editá-la, ela será lançada agora como transação.", confirmText: "Lançar e editar" });
        if (!ok) return;
        const id = await api.realize_virtual(row);
        await loadTransactions();
        const fresh = state.rows.find((r) => r.id === id);
        return fresh && openTxModal(fresh);
      }
      openTxModal(row);
    } else if (act === "dup") {
      await api.duplicate_transaction(row);
      toast("Transação duplicada");
      await refreshMeta();
      await loadTransactions();
    } else if (act === "del") {
      const desc = cleanDesc(row.descricao);
      const opts = row.virtual
        ? { title: "Remover projeção?", message: `"${desc}" não será criada em ${fmtBR(row.data)}. As demais ocorrências continuam.`, confirmText: "Remover" }
        : row.recorrencia_id
          ? { title: "Excluir esta ocorrência?", message: `"${desc}" é recorrente. Apenas o lançamento de ${fmtBR(row.data)} será excluído; os outros meses não mudam.`, confirmText: "Excluir ocorrência" }
          : { title: "Excluir transação?", message: `"${desc}" (${money(row.valor)}) será excluída permanentemente.`, confirmText: "Excluir" };
      if (!(await confirmDialog({ ...opts, danger: true }))) return;
      await api.delete_transaction(row);
      toast("Excluído");
      await refreshMeta();
      await loadTransactions();
    }
  } catch (e) { fail(e); }
}

function clearTxFilters() {
  state.tipo = "Todos";
  state.categoria = "Todas";
  state.search = "";
  state.tx.filters = {};
  state.tx.sort = { col: "data", dir: "asc" };
  $("#search").value = "";
  $("#cat-filter").value = "Todas";
  $$("#tipo-filter button").forEach((b) => b.classList.toggle("is-active", b.dataset.value === "Todos"));
  renderTransactions();
}

/* ---------- Campo de valor com máscara (centavos) ---------- */
function bindMoneyInput(input, initial) {
  let cents = Math.round((initial || 0) * 100);
  const draw = () => { input.value = num2.format(cents / 100); };
  const toEnd = () => input.setSelectionRange(input.value.length, input.value.length);
  input.addEventListener("input", () => {
    const digits = input.value.replace(/\D/g, "").replace(/^0+/, "").slice(0, 12);
    cents = Number(digits || 0);
    draw();
    toEnd();
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Delete") { e.preventDefault(); cents = 0; draw(); }
    else if (["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) { e.preventDefault(); toEnd(); }
  });
  input.addEventListener("click", toEnd);
  input.addEventListener("paste", (e) => {
    e.preventDefault();
    const t = (e.clipboardData.getData("text") || "").replace(/[^\d,.]/g, "");
    const v = parseFloat(t.includes(",") ? t.replace(/\./g, "").replace(",", ".") : t);
    if (!isNaN(v)) { cents = Math.round(v * 100); draw(); }
  });
  input.addEventListener("focus", () => setTimeout(toEnd));
  draw();
  return () => cents / 100;
}

function typeToggleHTML(tipo) {
  return `<div class="type-toggle">
    <button type="button" data-tipo="Despesa" class="${tipo === "Despesa" ? "is-active" : ""}">${icon("arrowUpRight")}Despesa</button>
    <button type="button" data-tipo="Receita" class="${tipo === "Receita" ? "is-active" : ""}">${icon("arrowDownLeft")}Receita</button>
  </div>`;
}

function bindTypeToggle(modal, initial, onChange) {
  let tipo = initial;
  $$(".type-toggle button", modal).forEach((b) => b.addEventListener("click", () => {
    tipo = b.dataset.tipo;
    $$(".type-toggle button", modal).forEach((x) => x.classList.toggle("is-active", x === b));
    onChange && onChange(tipo);
  }));
  return () => tipo;
}

function openTxModal(row = null) {
  const editing = !!row;
  const defDate = state.mes && (state.ano !== now.getFullYear() || state.mes !== now.getMonth() + 1)
    ? toISO(new Date(state.ano, state.mes - 1, 1)) : toISO(now);
  const d = row || { tipo: "Despesa", descricao: "", valor: 0, categoria: "", data: defDate, pago: false };
  const tipo0 = d.tipo;

  openModal(`
    <form>
      <div class="modal-head">
        <div><h2 class="modal-title">${editing ? "Editar transação" : "Nova transação"}</h2>
        <p class="modal-sub">${editing ? "Altere os dados do lançamento." : "Registre uma receita ou despesa avulsa."}</p></div>
        <button type="button" class="icon-btn" data-close>${icon("x")}</button>
      </div>
      <div class="modal-body">
        ${typeToggleHTML(tipo0)}
        <div class="amount-field ${tipo0 === "Receita" ? "pos" : "neg"}"><span class="cur">R$</span><input id="f-valor" inputmode="numeric" autocomplete="off" autofocus></div>
        <div class="form" style="margin-top:14px">
          <label class="field"><span class="field-label">Descrição</span><input class="input" id="f-desc" placeholder="Ex.: Mercado, Salário, Conta de luz" value="${esc(d.descricao)}"></label>
          <div class="grid-2">
            <label class="field"><span class="field-label">Categoria</span><input class="input" id="f-cat" list="cat-list" placeholder="Ex.: Moradia" value="${esc(d.categoria)}"></label>
            <label class="field"><span class="field-label">Data</span><input class="input" id="f-data" type="date" value="${d.data}"></label>
          </div>
          <label class="switch"><span><span class="field-label" style="color:var(--text)">Já foi pago / recebido</span><br><span class="field-hint">Itens pagos não entram no saldo previsto.</span></span>
            <input type="checkbox" id="f-pago" ${d.pago ? "checked" : ""}><span class="switch-track"></span></label>
          <p class="form-error" id="f-err"></p>
        </div>
        <datalist id="cat-list">${state.meta.categorias.map((c) => `<option value="${esc(c)}">`).join("")}</datalist>
      </div>
      <div class="modal-foot">
        <button type="button" class="btn btn--ghost" data-close>Cancelar</button>
        <button type="submit" class="btn btn--primary">${editing ? "Salvar alterações" : "Adicionar"}</button>
      </div>
    </form>`, {
    onMount(modal, close) {
      const getValor = bindMoneyInput($("#f-valor", modal), d.valor);
      const field = $(".amount-field", modal);
      const getTipo = bindTypeToggle(modal, tipo0, (t) => { field.classList.toggle("pos", t === "Receita"); field.classList.toggle("neg", t !== "Receita"); });
      $("form", modal).addEventListener("submit", async (e) => {
        e.preventDefault();
        const payload = {
          tipo: getTipo(), valor: getValor(), descricao: $("#f-desc", modal).value.trim(),
          categoria: $("#f-cat", modal).value.trim(), data: $("#f-data", modal).value, pago: $("#f-pago", modal).checked,
        };
        const err = $("#f-err", modal);
        if (!payload.valor) return (err.textContent = "Informe um valor maior que zero.");
        if (!payload.descricao) return (err.textContent = "A descrição é obrigatória."), $("#f-desc", modal).focus();
        if (!payload.data) return (err.textContent = "Escolha uma data.");
        try {
          if (editing) await api.update_transaction(row.id, payload);
          else await api.add_transaction(payload);
          close();
          toast(editing ? "Alterações salvas" : "Transação adicionada");
          await refreshMeta();
          await loadTransactions();
        } catch (ex) { err.textContent = ex.message; }
      });
    },
  });
}

/* ---------------------------------------------------------------------
   Recorrências
   --------------------------------------------------------------------- */
const recProgress = (r) => (r.ocorrencias > 0 ? Math.min(1, r.executadas / r.ocorrencias) : null);
const recActive = (r) => r.ocorrencias === 0 || r.executadas < r.ocorrencias;

const REC_COLS = [
  {
    key: "descricao", label: "Descrição",
    value: (r) => r.descricao.toLowerCase(), text: (r) => r.descricao, filterable: true,
    render: (r) => {
      const pos = r.tipo === "Receita";
      return `<div class="cell-desc">
        <span class="tx-icon ${pos ? "pos" : "neg"}">${icon("repeat")}</span>
        <span class="cell-desc-text"><span class="cell-title">${esc(r.descricao)}</span>
        <span class="cell-sub">${r.categoria ? `<span class="badge cat-badge" style="--cat:${catColor(r.categoria)};height:20px;padding:0 7px;font-size:11.5px"><span class="dot"></span>${esc(r.categoria)}</span>` : "Sem categoria"}</span></span>
      </div>`;
    },
  },
  {
    key: "tipo", label: "Tipo", width: "110px",
    value: (r) => r.tipo, text: (r) => r.tipo, filterable: true,
    render: (r) => `<span class="badge ${r.tipo === "Receita" ? "badge--pos" : "badge--neg"}"><span class="dot"></span>${r.tipo}</span>`,
  },
  {
    key: "inicio", label: "Início", width: "110px",
    value: (r) => r.data_inicio, text: (r) => fmtBR(r.data_inicio), filterable: true,
    sortText: (t) => Number(t.split("/").reverse().join("")),
    render: (r) => `<span class="date num">${fmtBR(r.data_inicio)}</span>`,
  },
  {
    key: "meses", label: "Frequência", width: "160px", sortable: false,
    value: (r) => r.meses.length, text: (r) => (r.meses.length ? r.meses.map((m) => MESES_CURTOS[m - 1]).join(", ") : "Todo mês"),
    render: (r) => (r.meses.length
      ? `<div class="month-chips">${r.meses.map((m) => `<span>${MESES_CURTOS[m - 1]}</span>`).join("")}</div>`
      : `<span class="badge">${icon("calendar")}Todo mês</span>`),
  },
  {
    key: "parcelas", label: "Parcelas", width: "200px",
    value: (r) => (r.ocorrencias ? r.executadas / r.ocorrencias : -1), text: (r) => (r.ocorrencias ? (recActive(r) ? "Em andamento" : "Concluída") : "Sem fim"), filterable: true,
    render: (r) => {
      const p = recProgress(r);
      if (p === null) return `<span class="badge badge--outline">${icon("infinity")}Sem prazo · ${r.executadas} lançada${r.executadas === 1 ? "" : "s"}</span>`;
      return `<div class="parcelas"><div class="progress"><span style="width:${p * 100}%;${p >= 1 ? "background:var(--pos)" : ""}"></span></div><span class="lbl">${r.executadas}/${r.ocorrencias}</span></div>`;
    },
  },
  {
    key: "valor", label: "Valor", width: "140px", align: "right",
    value: (r) => r.valor, text: (r) => num2.format(r.valor), filterable: true,
    sortText: (t) => Number(String(t).replace(/\./g, "").replace(",", ".")),
    render: (r) => `<span class="amount ${r.tipo === "Receita" ? "pos" : "neg"}">${r.tipo === "Receita" ? "+" : "−"} ${money(r.valor)}</span>`,
  },
  {
    key: "acoes", label: "", width: "116px", align: "right", sortable: false,
    render: () => `<span class="row-actions">
      <button class="icon-btn" data-act="edit" title="Editar">${icon("pencil")}</button>
      <button class="icon-btn" data-act="dup" title="Duplicar">${icon("copy")}</button>
      <button class="icon-btn danger" data-act="del" title="Excluir">${icon("trash")}</button></span>`,
  },
];

async function loadRecurrences() {
  try { state.rec.rows = await api.list_recurrences(); } catch (e) { fail(e); state.rec.rows = []; }
  renderRecurrences();
}

function recBaseRows() {
  const q = state.rec.search.trim().toLowerCase();
  return state.rec.rows.filter((r) => !q || r.descricao.toLowerCase().includes(q) || (r.categoria || "").toLowerCase().includes(q));
}

function renderRecurrences() {
  const all = state.rec.rows;
  const ativas = all.filter(recActive);
  const mesAtual = now.getMonth() + 1;
  const noMes = ativas.filter((r) => !r.meses.length || r.meses.includes(mesAtual));
  const fixRec = noMes.filter((r) => r.tipo === "Receita").reduce((s, r) => s + r.valor, 0);
  const fixDesp = noMes.filter((r) => r.tipo === "Despesa").reduce((s, r) => s + r.valor, 0);
  $("#rec-kpis").innerHTML = `
    <div class="kpi"><div class="kpi-head"><span class="kpi-label">Receitas fixas · ${MESES[mesAtual - 1].toLowerCase()}</span><span class="kpi-icon pos">${icon("arrowDownLeft")}</span></div>
      <div class="kpi-value">${moneyParts(fixRec)}</div><div class="kpi-meta">${plural(noMes.filter((r) => r.tipo === "Receita").length, "entrada")} recorrente${noMes.filter((r) => r.tipo === "Receita").length === 1 ? "" : "s"}</div></div>
    <div class="kpi"><div class="kpi-head"><span class="kpi-label">Despesas fixas · ${MESES[mesAtual - 1].toLowerCase()}</span><span class="kpi-icon neg">${icon("arrowUpRight")}</span></div>
      <div class="kpi-value">${moneyParts(fixDesp)}</div><div class="kpi-meta">${plural(noMes.filter((r) => r.tipo === "Despesa").length, "conta")} recorrente${noMes.filter((r) => r.tipo === "Despesa").length === 1 ? "" : "s"}</div></div>
    <div class="kpi"><div class="kpi-head"><span class="kpi-label">Recorrências ativas</span><span class="kpi-icon acc">${icon("repeat")}</span></div>
      <div class="kpi-value num">${ativas.length}<span class="cents"> / ${all.length}</span></div><div class="kpi-meta">${all.length - ativas.length} concluída${all.length - ativas.length === 1 ? "" : "s"}</div></div>`;

  const base = recBaseRows();
  const rows = sortRows(applyColumnFilters(base, REC_COLS, state.rec.filters), REC_COLS, state.rec.sort);
  const wrap = $("#rec-table");
  if (!rows.length) {
    const filtered = all.length > 0;
    wrap.innerHTML = `<div class="empty">
      <div class="empty-art">${icon(filtered ? "search" : "repeat")}</div>
      <h3>${filtered ? "Nada encontrado" : "Nenhuma recorrência ainda"}</h3>
      <p>${filtered ? "Tente ajustar ou limpar os filtros." : "Cadastre salário, aluguel, luz, internet ou parcelamentos — eles serão lançados automaticamente todo mês."}</p>
      ${filtered ? "" : `<button class="btn btn--primary" data-empty>${icon("plus")}Nova recorrência</button>`}
    </div>`;
    const b = $("[data-empty]", wrap);
    b && b.addEventListener("click", () => openRecModal());
  } else {
    wrap.innerHTML = `<table class="table">${renderTableHead(REC_COLS, state.rec)}<tbody>${rows.map((r, i) => `
      <tr data-i="${i}" class="${recActive(r) ? "" : "is-paid"}" style="animation-delay:${Math.min(i, 20) * 12}ms">${REC_COLS.map((c) => `<td class="${c.align || ""}">${c.render(r)}</td>`).join("")}</tr>`).join("")}</tbody></table>
      <div class="table-foot"><span><b>${rows.length}</b> recorrência${rows.length > 1 ? "s" : ""}</span><span>Duplo clique para editar</span></div>`;
    bindTableHead(wrap, REC_COLS, state.rec, recBaseRows, renderRecurrences);
    const tbody = $("tbody", wrap);
    tbody.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-act]"), tr = e.target.closest("tr");
      if (btn && tr) recAction(btn.dataset.act, rows[+tr.dataset.i]);
    });
    tbody.addEventListener("dblclick", (e) => {
      const tr = e.target.closest("tr");
      if (tr && !e.target.closest("[data-act]")) recAction("edit", rows[+tr.dataset.i]);
    });
    tbody.addEventListener("contextmenu", (e) => {
      const tr = e.target.closest("tr");
      if (!tr) return;
      e.preventDefault();
      const row = rows[+tr.dataset.i];
      contextMenu(e.clientX, e.clientY, [
        { icon: "pencil", label: "Editar", action: () => recAction("edit", row) },
        { icon: "copy", label: "Duplicar", action: () => recAction("dup", row) },
        "-",
        { icon: "trash", label: "Excluir", danger: true, action: () => recAction("del", row) },
      ]);
      tr.classList.add("is-selected");
    });
  }
  renderChips($("#rec-chips"), REC_COLS, state.rec, renderRecurrences);
  $("#rec-clear").hidden = !(state.rec.search || Object.keys(state.rec.filters).length);
}

async function recAction(act, row) {
  try {
    if (act === "edit") return openRecModal(row);
    if (act === "dup") {
      await api.duplicate_recurrence(row.id);
      toast("Recorrência duplicada");
      return loadRecurrences();
    }
    if (act === "del") {
      const ok = await confirmDialog({
        title: "Excluir recorrência?",
        message: `A regra "${row.descricao}" e todos os lançamentos PENDENTES dela serão apagados.\nLançamentos já pagos continuam no histórico.`,
        confirmText: "Excluir recorrência", danger: true,
      });
      if (!ok) return;
      await api.delete_recurrence(row.id);
      toast("Recorrência excluída");
      await refreshMeta();
      loadRecurrences();
    }
  } catch (e) { fail(e); }
}

function openRecModal(row = null) {
  const editing = !!row;
  const d = row || { tipo: "Despesa", descricao: "", valor: 0, categoria: "", data_inicio: toISO(now), ocorrencias: 0, meses: [] };
  const meses = new Set(d.meses);
  const semFim = d.ocorrencias === 0;

  openModal(`
    <form>
      <div class="modal-head">
        <div><h2 class="modal-title">${editing ? "Editar recorrência" : "Nova recorrência"}</h2>
        <p class="modal-sub">Lançada automaticamente nos meses escolhidos.</p></div>
        <button type="button" class="icon-btn" data-close>${icon("x")}</button>
      </div>
      <div class="modal-body">
        ${typeToggleHTML(d.tipo)}
        <div class="amount-field ${d.tipo === "Receita" ? "pos" : "neg"}"><span class="cur">R$</span><input id="r-valor" inputmode="numeric" autocomplete="off" autofocus></div>
        <div class="form" style="margin-top:14px">
          <label class="field"><span class="field-label">Descrição</span><input class="input" id="r-desc" placeholder="Ex.: Aluguel, Netflix, Salário" value="${esc(d.descricao)}"></label>
          <div class="grid-2">
            <label class="field"><span class="field-label">Categoria</span><input class="input" id="r-cat" list="rcat-list" placeholder="Ex.: Moradia" value="${esc(d.categoria)}"></label>
            <label class="field"><span class="field-label">Primeiro lançamento</span><input class="input" id="r-data" type="date" value="${d.data_inicio}"></label>
          </div>
          <div class="grid-2" style="align-items:end">
            <label class="switch" style="height:40px"><span class="field-label" style="color:var(--text)">Sem prazo final</span>
              <input type="checkbox" id="r-semfim" ${semFim ? "checked" : ""}><span class="switch-track"></span></label>
            <label class="field" id="r-parc-wrap" ${semFim ? "hidden" : ""}><span class="field-label">Nº de parcelas</span><input class="input num" id="r-parc" type="number" min="1" value="${d.ocorrencias || 12}"></label>
          </div>
          <div class="field">
            <span class="field-label">Meses específicos <span style="font-weight:500;color:var(--text-3)">· nenhum marcado = todo mês</span></span>
            <div class="month-picker">${MESES_CURTOS.map((m, i) => `<button type="button" data-m="${i + 1}" class="${meses.has(i + 1) ? "is-on" : ""}">${m}</button>`).join("")}</div>
          </div>
          ${editing ? `<div class="callout">${icon("alert")}<span>Ao salvar, os lançamentos <b>pendentes</b> desta recorrência serão recriados. Os já pagos não mudam.</span></div>` : ""}
          <p class="form-error" id="r-err"></p>
        </div>
        <datalist id="rcat-list">${state.meta.categorias.map((c) => `<option value="${esc(c)}">`).join("")}</datalist>
      </div>
      <div class="modal-foot">
        <button type="button" class="btn btn--ghost" data-close>Cancelar</button>
        <button type="submit" class="btn btn--primary">${editing ? "Salvar alterações" : "Criar recorrência"}</button>
      </div>
    </form>`, {
    size: "modal--md",
    onMount(modal, close) {
      const getValor = bindMoneyInput($("#r-valor", modal), d.valor);
      const field = $(".amount-field", modal);
      const getTipo = bindTypeToggle(modal, d.tipo, (t) => { field.classList.toggle("pos", t === "Receita"); field.classList.toggle("neg", t !== "Receita"); });
      $("#r-semfim", modal).addEventListener("change", (e) => { $("#r-parc-wrap", modal).hidden = e.target.checked; });
      $$(".month-picker button", modal).forEach((b) => b.addEventListener("click", () => {
        const m = +b.dataset.m;
        meses.has(m) ? meses.delete(m) : meses.add(m);
        b.classList.toggle("is-on", meses.has(m));
      }));
      $("form", modal).addEventListener("submit", async (e) => {
        e.preventDefault();
        const err = $("#r-err", modal);
        const payload = {
          tipo: getTipo(), valor: getValor(), descricao: $("#r-desc", modal).value.trim(), categoria: $("#r-cat", modal).value.trim(),
          data_inicio: $("#r-data", modal).value, ocorrencias: $("#r-semfim", modal).checked ? 0 : parseInt($("#r-parc", modal).value, 10),
          meses: [...meses],
        };
        if (!payload.valor) return (err.textContent = "Informe um valor maior que zero.");
        if (!payload.descricao) return (err.textContent = "A descrição é obrigatória.");
        if (!payload.data_inicio) return (err.textContent = "Escolha a data do primeiro lançamento.");
        if (!$("#r-semfim", modal).checked && !(payload.ocorrencias > 0)) return (err.textContent = "Informe o número de parcelas.");
        try {
          await api.save_recurrence(payload, editing ? row.id : null);
          close();
          toast(editing ? "Recorrência atualizada" : "Recorrência criada");
          await refreshMeta();
          loadRecurrences();
        } catch (ex) { err.textContent = ex.message; }
      });
    },
  });
}

/* ---------------------------------------------------------------------
   Eventos globais
   --------------------------------------------------------------------- */
function bindUI() {
  $("#auth-form").addEventListener("submit", submitAuth);
  $("#auth-switch").addEventListener("click", () => setAuthMode(authMode === "login" ? "register" : "login"));

  $$(".nav-item[data-view]").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
  $("#btn-settings").addEventListener("click", openSettings);
  $("#btn-logout").addEventListener("click", async () => { await api.logout(); showAuth(); });

  $("#months").addEventListener("click", (e) => {
    const b = e.target.closest("[data-m]");
    if (!b) return;
    state.mes = +b.dataset.m;
    loadTransactions();
  });
  const setYear = (y) => { state.ano = y; refreshMeta().then(loadTransactions); };
  $("#year-select").addEventListener("change", (e) => setYear(+e.target.value));
  $("#year-prev").addEventListener("click", () => setYear(state.ano - 1));
  $("#year-next").addEventListener("click", () => setYear(state.ano + 1));

  $("#btn-new-tx").addEventListener("click", () => openTxModal());
  $("#btn-new-rec").addEventListener("click", () => openRecModal());
  $("#btn-clear").addEventListener("click", clearTxFilters);
  $("#rec-clear").addEventListener("click", () => { state.rec.search = ""; state.rec.filters = {}; $("#rec-search").value = ""; renderRecurrences(); });

  let t;
  $("#search").addEventListener("input", (e) => { clearTimeout(t); t = setTimeout(() => { state.search = e.target.value; renderTransactions(); }, 120); });
  $("#rec-search").addEventListener("input", (e) => { state.rec.search = e.target.value; renderRecurrences(); });
  $("#cat-filter").addEventListener("change", (e) => { state.categoria = e.target.value; renderTransactions(); });
  $("#tipo-filter").addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    state.tipo = b.dataset.value;
    $$("#tipo-filter button").forEach((x) => x.classList.toggle("is-active", x === b));
    renderTransactions();
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if ($("#menu-root").children.length) return closeMenus();
      if (modalStack.length) return modalStack[modalStack.length - 1]();
    }
    const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName);
    if (typing || modalStack.length || $("#app-view").hidden) return;
    if (e.key === "n" || e.key === "N") { e.preventDefault(); state.view === "tx" ? openTxModal() : openRecModal(); }
    else if (e.key === "/" || (e.ctrlKey && e.key.toLowerCase() === "f")) { e.preventDefault(); $(state.view === "tx" ? "#search" : "#rec-search").focus(); }
    else if (state.view === "tx" && e.key === "ArrowLeft" && state.mes > 0) { state.mes--; loadTransactions(); }
    else if (state.view === "tx" && e.key === "ArrowRight" && state.mes < 12) { state.mes++; loadTransactions(); }
  });
  // Bloqueia o menu padrão do navegador fora das tabelas
  document.addEventListener("contextmenu", (e) => { if (!e.target.closest("input, textarea")) e.preventDefault(); });
}

/* ---------------------------------------------------------------------
   Início
   --------------------------------------------------------------------- */
(async function init() {
  hydrateIcons();
  bindUI();
  try { state.settings = await api.get_settings(); } catch { /* usa padrão */ }
  api.get_app_info().then((info) => $$(".app-version").forEach((el) => { el.textContent = `v${info.version}`; })).catch(() => {});
  applyTheme();
  showAuth();
})();
