"""
Gestor Financeiro — backend Python + interface web (pywebview).

A interface fica em ui/ (HTML/CSS/JS) e conversa com a classe Api abaixo.
O banco de dados (financeiro.db) é o mesmo da versão anterior: seus dados
continuam funcionando sem migração manual.

Uso:
    python GestorFinanceiro.py          -> abre o app numa janela nativa
    python GestorFinanceiro.py --web    -> modo de desenvolvimento no navegador
"""
import hashlib
import json
import os
import sqlite3
import sys
import threading
from datetime import datetime

from dateutil.relativedelta import relativedelta

APP_NAME = "Gestor Financeiro"
APP_VERSION = "2.1.0"
DATE_FMT = "%Y-%m-%d %H:%M:%S"


# ---------------------------------------------------------------------------
# Caminhos
# ---------------------------------------------------------------------------
def resource_path(*parts):
    """Arquivos empacotados (ui/). Funciona no .exe do PyInstaller."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, *parts)


def data_dir():
    """Pasta onde ficam financeiro.db e settings.json (ao lado do .exe/.py)."""
    custom = os.environ.get("GF_DATA_DIR")
    if custom:
        os.makedirs(custom, exist_ok=True)
        return custom
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


DB_FILE = os.path.join(data_dir(), "financeiro.db")
SETTINGS_FILE = os.path.join(data_dir(), "settings.json")

DEFAULT_SETTINGS = {"theme": "light", "accent": "iris"}


def parse_dt(value):
    return datetime.strptime(value, DATE_FMT)


# ---------------------------------------------------------------------------
# Barra de título e ícone da janela (Windows)
# ---------------------------------------------------------------------------
# Cores da barra de título por tema: iguais ao fundo do app, para a barra
# "sumir" no design. Mantém a barra nativa (encaixe, redimensionar etc.).
TITLEBAR = {
    "light": {"caption": "#F5F6F8", "text": "#5A6270", "border": "#E1E4E8", "dark": False},
    "dark":  {"caption": "#0B0D10", "text": "#A2AAB6", "border": "#22272E", "dark": True},
}


class WindowChrome:
    """Pinta a barra de título nativa e troca o ícone da janela (Windows 10/11)."""

    DWMWA_USE_IMMERSIVE_DARK_MODE = 20
    DWMWA_BORDER_COLOR = 34
    DWMWA_CAPTION_COLOR = 35
    DWMWA_TEXT_COLOR = 36

    def __init__(self, title):
        self.title = title
        self.hwnd = None
        self._icons = []  # mantém os ícones carregados vivos

    def _find_hwnd(self):
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        pid, found = os.getpid(), []

        @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        def callback(hwnd, _):
            owner = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
            if owner.value == pid and user32.IsWindowVisible(hwnd):
                buf = ctypes.create_unicode_buffer(256)
                user32.GetWindowTextW(hwnd, buf, 256)
                if buf.value == self.title:
                    found.append(hwnd)
                    return False
            return True

        user32.EnumWindows(callback, 0)
        return found[0] if found else None

    @staticmethod
    def _colorref(hex_color):
        r, g, b = (int(hex_color[i:i + 2], 16) for i in (1, 3, 5))
        return r | (g << 8) | (b << 16)

    def apply(self, theme="light", accent="iris"):
        if sys.platform != "win32":
            return
        try:
            import ctypes
            from ctypes import wintypes
            self.hwnd = self.hwnd or self._find_hwnd()
            if not self.hwnd:
                return
            dwm = ctypes.windll.dwmapi
            colors = TITLEBAR.get(theme, TITLEBAR["light"])

            def set_attr(attr, value):
                val = wintypes.DWORD(value)
                dwm.DwmSetWindowAttribute(wintypes.HWND(self.hwnd), attr, ctypes.byref(val), ctypes.sizeof(val))

            set_attr(self.DWMWA_USE_IMMERSIVE_DARK_MODE, 1 if colors["dark"] else 0)
            # As três abaixo só existem no Windows 11; no 10 são ignoradas.
            set_attr(self.DWMWA_CAPTION_COLOR, self._colorref(colors["caption"]))
            set_attr(self.DWMWA_TEXT_COLOR, self._colorref(colors["text"]))
            set_attr(self.DWMWA_BORDER_COLOR, self._colorref(colors["border"]))
            self._set_icon(accent)
        except Exception:  # noqa: BLE001 - visual apenas, nunca derruba o app
            pass

    def _set_icon(self, accent):
        import ctypes
        path = resource_path("assets", "icons", f"{accent}.ico")
        if not os.path.exists(path):
            return
        user32 = ctypes.windll.user32
        user32.LoadImageW.restype = ctypes.c_void_p
        user32.LoadImageW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
        user32.SendMessageW.restype = ctypes.c_void_p
        user32.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
        try:
            dpi = user32.GetDpiForWindow(ctypes.c_void_p(self.hwnd)) or 96
        except AttributeError:
            dpi = 96
        IMAGE_ICON, LR_LOADFROMFILE, WM_SETICON = 1, 0x10, 0x80
        icons = []
        for which, base in ((0, 16), (1, 32)):  # ICON_SMALL (barra de título), ICON_BIG (Alt+Tab/barra de tarefas)
            size = round(base * dpi / 96)
            hicon = user32.LoadImageW(None, path, IMAGE_ICON, size, size, LR_LOADFROMFILE)
            if hicon:
                user32.SendMessageW(ctypes.c_void_p(self.hwnd), WM_SETICON, ctypes.c_void_p(which), ctypes.c_void_p(hicon))
                icons.append(hicon)
        if icons:
            user32.DestroyIcon.argtypes = [ctypes.c_void_p]
            for old in self._icons:
                user32.DestroyIcon(ctypes.c_void_p(old))
            self._icons = icons


# ---------------------------------------------------------------------------
# Banco de dados
# ---------------------------------------------------------------------------
def criar_tabelas(conn):
    c = conn.cursor()
    c.execute("CREATE TABLE IF NOT EXISTS usuarios (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash BLOB NOT NULL, salt BLOB NOT NULL)")
    c.execute("""
        CREATE TABLE IF NOT EXISTS transacoes (
            id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, tipo TEXT NOT NULL,
            descricao TEXT NOT NULL, valor REAL NOT NULL, categoria TEXT, data TEXT NOT NULL,
            recorrencia_id INTEGER, quitado INTEGER DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES usuarios (id),
            FOREIGN KEY (recorrencia_id) REFERENCES recorrencias (id) ON DELETE SET NULL)
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS recorrencias (
            id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, descricao TEXT NOT NULL,
            valor REAL NOT NULL, tipo TEXT NOT NULL, categoria TEXT, data_inicio TEXT NOT NULL,
            ocorrencias INTEGER NOT NULL, ocorrencias_executadas INTEGER DEFAULT 0, ultima_execucao TEXT,
            meses_selecionados TEXT,
            FOREIGN KEY (user_id) REFERENCES usuarios (id))
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS recorrencia_exclusoes (
            id INTEGER PRIMARY KEY, recorrencia_id INTEGER NOT NULL, user_id INTEGER NOT NULL, data_excluida TEXT NOT NULL,
            FOREIGN KEY (recorrencia_id) REFERENCES recorrencias (id) ON DELETE CASCADE,
            FOREIGN KEY (user_id) REFERENCES usuarios (id))
    """)
    # Migrações de bancos antigos (ignoradas se a coluna já existir)
    for sql in (
        "ALTER TABLE transacoes ADD COLUMN recorrencia_id INTEGER REFERENCES recorrencias(id) ON DELETE SET NULL",
        "ALTER TABLE transacoes ADD COLUMN quitado INTEGER DEFAULT 0",
        "ALTER TABLE recorrencias ADD COLUMN data_inicio TEXT NOT NULL DEFAULT '2025-01-01'",
        "ALTER TABLE recorrencias ADD COLUMN ocorrencias INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE recorrencias ADD COLUMN ocorrencias_executadas INTEGER DEFAULT 0",
        "ALTER TABLE recorrencias ADD COLUMN meses_selecionados TEXT",
    ):
        try:
            c.execute(sql)
        except sqlite3.OperationalError:
            pass
    conn.commit()


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000)


def _months_set(meses_str):
    return {int(m) for m in meses_str.split(",")} if meses_str else None


class ApiError(Exception):
    pass


# ---------------------------------------------------------------------------
# API exposta para a interface
# ---------------------------------------------------------------------------
class Api:
    def __init__(self):
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(DB_FILE, check_same_thread=False)
        criar_tabelas(self._conn)
        self._uid = None
        self._username = None
        self._chrome = None  # WindowChrome, definido em main()

    # ---- utilidades -------------------------------------------------------
    def _call(self, fn, *args):
        """Executa com lock e devolve {ok, data|error} para o JS."""
        with self._lock:
            try:
                return {"ok": True, "data": fn(*args)}
            except ApiError as e:
                self._conn.rollback()
                return {"ok": False, "error": str(e)}
            except Exception as e:  # noqa: BLE001
                self._conn.rollback()
                return {"ok": False, "error": f"Erro inesperado: {e}"}

    def _require_user(self):
        if self._uid is None:
            raise ApiError("Sessão expirada. Faça login novamente.")

    @staticmethod
    def _parse_valor(value):
        try:
            valor = float(str(value).replace(".", "").replace(",", ".")) if isinstance(value, str) and "," in value else float(value)
        except (TypeError, ValueError):
            raise ApiError("Informe um valor numérico válido.")
        if valor <= 0:
            raise ApiError("O valor precisa ser maior que zero.")
        return round(valor, 2)

    @staticmethod
    def _parse_date(value):
        try:
            return datetime.strptime(value[:10], "%Y-%m-%d")
        except (TypeError, ValueError):
            raise ApiError("Data inválida.")

    # ---- autenticação -----------------------------------------------------
    def login(self, username, password):
        return self._call(self._login, (username or "").strip(), password or "")

    def _login(self, username, password):
        c = self._conn.cursor()
        row = c.execute("SELECT id, password_hash, salt FROM usuarios WHERE username = ?", (username,)).fetchone()
        if not row or hash_password(password, row[2]) != row[1]:
            raise ApiError("Usuário ou senha inválidos.")
        self._uid, self._username = row[0], username
        self._processar_recorrencias()
        return {"username": username}

    def register(self, username, password):
        return self._call(self._register, (username or "").strip(), password or "")

    def _register(self, username, password):
        if not username or not password:
            raise ApiError("Usuário e senha não podem estar vazios.")
        c = self._conn.cursor()
        if c.execute("SELECT 1 FROM usuarios WHERE username = ?", (username,)).fetchone():
            raise ApiError("Esse nome de usuário já existe.")
        salt = os.urandom(16)
        c.execute("INSERT INTO usuarios (username, password_hash, salt) VALUES (?, ?, ?)", (username, hash_password(password, salt), salt))
        self._conn.commit()
        return True

    def logout(self):
        with self._lock:
            self._uid = self._username = None
        return {"ok": True, "data": True}

    # ---- informações do app ----------------------------------------------
    def get_app_info(self):
        return {"ok": True, "data": {"name": APP_NAME, "version": APP_VERSION}}

    # ---- preferências -----------------------------------------------------
    def get_settings(self):
        try:
            with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
                saved = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            saved = {}
        settings = dict(DEFAULT_SETTINGS)
        settings.update({k: saved[k] for k in DEFAULT_SETTINGS if k in saved})
        return {"ok": True, "data": settings}

    def save_settings(self, settings):
        current = self.get_settings()["data"]
        current.update({k: v for k, v in (settings or {}).items() if k in DEFAULT_SETTINGS})
        with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(current, f, indent=4)
        if self._chrome:
            self._chrome.apply(current["theme"], current["accent"])
        return {"ok": True, "data": current}

    # ---- recorrências: geração --------------------------------------------
    def _processar_recorrencias(self):
        """Cria as transações recorrentes vencidas até hoje (lógica original)."""
        c = self._conn.cursor()
        hoje = datetime.now()
        recs = c.execute("SELECT id, descricao, valor, tipo, categoria, data_inicio, ocorrencias, meses_selecionados FROM recorrencias WHERE user_id = ?", (self._uid,)).fetchall()
        for rec_id, desc, val, tipo, cat, start_str, total_runs, meses in recs:
            target_months = _months_set(meses)
            start_date = datetime.strptime(start_str, "%Y-%m-%d")
            existing = {parse_dt(r[0]).date() for r in c.execute("SELECT data FROM transacoes WHERE recorrencia_id = ? AND user_id = ?", (rec_id, self._uid))}
            excluded = {datetime.strptime(r[0], "%Y-%m-%d").date() for r in c.execute("SELECT data_excluida FROM recorrencia_exclusoes WHERE recorrencia_id = ? AND user_id = ?", (rec_id, self._uid))}

            to_create, due, run_count = [], start_date, 0
            while due <= hoje:
                if not target_months or due.month in target_months:
                    if total_runs > 0 and run_count >= total_runs:
                        break
                    if due.date() not in existing and due.date() not in excluded:
                        to_create.append(due.date())
                    run_count += 1
                due += relativedelta(months=1)

            for d in to_create:
                c.execute("INSERT INTO transacoes (user_id, tipo, descricao, valor, categoria, data, recorrencia_id, quitado) VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
                          (self._uid, tipo, f"[R] {desc}", val, cat, d.strftime("%Y-%m-%d 12:00:00"), rec_id))

            count, last = c.execute("SELECT COUNT(id), MAX(data) FROM transacoes WHERE recorrencia_id = ?", (rec_id,)).fetchone()
            last_exec = parse_dt(last).strftime("%Y-%m-%d") if last else None
            c.execute("UPDATE recorrencias SET ultima_execucao = ?, ocorrencias_executadas = ? WHERE id = ?", (last_exec, count or 0, rec_id))
        self._conn.commit()

    def _projecoes_futuras(self, view_start, view_end):
        """Transações recorrentes futuras ainda não lançadas (somente exibição)."""
        c = self._conn.cursor()
        hoje = datetime.now()
        out = []
        recs = c.execute("SELECT id, descricao, valor, tipo, categoria, data_inicio, ocorrencias, ocorrencias_executadas, meses_selecionados FROM recorrencias WHERE user_id = ?", (self._uid,)).fetchall()
        for rec_id, desc, val, tipo, cat, start_str, total_runs, runs_done, meses in recs:
            if total_runs > 0 and runs_done is not None and runs_done >= total_runs:
                continue
            target_months = _months_set(meses)
            excluded = {datetime.strptime(r[0], "%Y-%m-%d").date() for r in c.execute("SELECT data_excluida FROM recorrencia_exclusoes WHERE recorrencia_id = ? AND user_id = ?", (rec_id, self._uid))}
            existing = {parse_dt(r[0]).date() for r in c.execute("SELECT data FROM transacoes WHERE recorrencia_id = ? AND user_id = ?", (rec_id, self._uid))}

            due, run_count = datetime.strptime(start_str, "%Y-%m-%d"), 0
            while due < view_start:
                if not target_months or due.month in target_months:
                    if total_runs > 0 and run_count >= total_runs:
                        break
                    run_count += 1
                due += relativedelta(months=1)
            if total_runs > 0 and run_count >= total_runs:
                continue
            while due <= view_end:
                if not target_months or due.month in target_months:
                    if total_runs > 0 and run_count >= total_runs:
                        break
                    if due > hoje and due.date() not in excluded and due.date() not in existing:
                        out.append({
                            "id": None, "virtual": True, "pago": False,
                            "data": due.strftime("%Y-%m-%d"), "tipo": tipo,
                            "descricao": f"[R] {desc}", "valor": val,
                            "categoria": cat or "", "recorrencia_id": rec_id,
                        })
                    run_count += 1
                due += relativedelta(months=1)
        return out

    # ---- transações -------------------------------------------------------
    def get_meta(self):
        return self._call(self._get_meta)

    def _get_meta(self):
        self._require_user()
        c = self._conn.cursor()
        cats = [r[0] for r in c.execute("SELECT DISTINCT categoria FROM transacoes WHERE user_id = ? AND categoria IS NOT NULL AND categoria != '' UNION SELECT DISTINCT categoria FROM recorrencias WHERE user_id = ? AND categoria IS NOT NULL AND categoria != '' ORDER BY 1", (self._uid, self._uid))]
        anos = [r[0] for r in c.execute("SELECT DISTINCT strftime('%Y', data) FROM transacoes WHERE user_id = ? ORDER BY 1 DESC", (self._uid,))]
        atual = str(datetime.now().year)
        if atual not in anos:
            anos.append(atual)
        anos = sorted(anos, reverse=True)
        return {"username": self._username, "categorias": cats, "anos": anos}

    def get_transactions(self, filtros):
        return self._call(self._get_transactions, filtros or {})

    def _get_transactions(self, f):
        self._require_user()
        ano = int(f.get("ano") or datetime.now().year)
        mes = int(f.get("mes") or 0)
        query = "SELECT id, quitado, data, tipo, descricao, valor, categoria, recorrencia_id FROM transacoes WHERE user_id = ? AND strftime('%Y', data) = ?"
        params = [self._uid, str(ano)]
        if mes:
            query += " AND strftime('%m', data) = ?"
            params.append(f"{mes:02d}")
        rows = [{
            "id": r[0], "virtual": False, "pago": bool(r[1]), "data": r[2][:10], "tipo": r[3],
            "descricao": r[4], "valor": r[5], "categoria": r[6] or "", "recorrencia_id": r[7],
        } for r in self._conn.execute(query, params)]

        if mes:
            start = datetime(ano, mes, 1)
            end = start + relativedelta(months=1) - relativedelta(seconds=1)
        else:
            start, end = datetime(ano, 1, 1), datetime(ano, 12, 31, 23, 59, 59)
        if end > datetime.now():
            rows.extend(self._projecoes_futuras(start, end))
        return rows

    def _validar_transacao(self, d):
        descricao = (d.get("descricao") or "").strip()
        if not descricao:
            raise ApiError("A descrição é obrigatória.")
        tipo = d.get("tipo")
        if tipo not in ("Receita", "Despesa"):
            raise ApiError("Tipo inválido.")
        valor = self._parse_valor(d.get("valor"))
        data = self._parse_date(d.get("data"))
        return descricao, tipo, valor, (d.get("categoria") or "").strip(), data

    def add_transaction(self, d):
        return self._call(self._add_transaction, d or {})

    def _add_transaction(self, d):
        self._require_user()
        descricao, tipo, valor, categoria, data = self._validar_transacao(d)
        c = self._conn.cursor()
        c.execute("INSERT INTO transacoes (user_id, tipo, descricao, valor, categoria, data, quitado) VALUES (?, ?, ?, ?, ?, ?, ?)",
                  (self._uid, tipo, descricao, valor, categoria, data.strftime("%Y-%m-%d 12:00:00"), 1 if d.get("pago") else 0))
        self._conn.commit()
        return c.lastrowid

    def update_transaction(self, tid, d):
        return self._call(self._update_transaction, tid, d or {})

    def _update_transaction(self, tid, d):
        self._require_user()
        descricao, tipo, valor, categoria, data = self._validar_transacao(d)
        self._conn.execute("UPDATE transacoes SET descricao=?, valor=?, categoria=?, tipo=?, data=?, quitado=? WHERE id=? AND user_id=?",
                          (descricao, valor, categoria, tipo, data.strftime("%Y-%m-%d 12:00:00"), 1 if d.get("pago") else 0, tid, self._uid))
        self._conn.commit()
        return True

    def _realizar_virtual(self, row, pago):
        data = self._parse_date(row.get("data"))
        c = self._conn.cursor()
        c.execute("INSERT INTO transacoes (user_id, tipo, descricao, valor, categoria, data, quitado, recorrencia_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                  (self._uid, row["tipo"], row["descricao"], float(row["valor"]), row.get("categoria") or "", data.strftime("%Y-%m-%d 12:00:00"), 1 if pago else 0, row.get("recorrencia_id")))
        self._conn.commit()
        return c.lastrowid

    def realize_virtual(self, row):
        """Lança uma projeção futura como transação real (para poder editá-la)."""
        return self._call(lambda r: (self._require_user(), self._realizar_virtual(r, False))[1], row or {})

    def toggle_paid(self, row):
        return self._call(self._toggle_paid, row or {})

    def _toggle_paid(self, row):
        self._require_user()
        if row.get("virtual"):
            self._realizar_virtual(row, True)
            return True
        self._conn.execute("UPDATE transacoes SET quitado = 1 - quitado WHERE id = ? AND user_id = ?", (row["id"], self._uid))
        self._conn.commit()
        return True

    def delete_transaction(self, row):
        return self._call(self._delete_transaction, row or {})

    def _delete_transaction(self, row):
        self._require_user()
        c = self._conn.cursor()
        rec_id = row.get("recorrencia_id")
        if rec_id:
            # Recorrente (real ou projeção): remove só esta ocorrência
            c.execute("INSERT INTO recorrencia_exclusoes (recorrencia_id, user_id, data_excluida) VALUES (?, ?, ?)",
                      (rec_id, self._uid, self._parse_date(row.get("data")).strftime("%Y-%m-%d")))
        if not row.get("virtual"):
            c.execute("DELETE FROM transacoes WHERE id = ? AND user_id = ?", (row["id"], self._uid))
        self._conn.commit()
        return True

    def duplicate_transaction(self, row):
        return self._call(self._duplicate_transaction, row or {})

    def _duplicate_transaction(self, row):
        self._require_user()
        desc = (row.get("descricao") or "").replace("[R] ", "")
        c = self._conn.cursor()
        c.execute("INSERT INTO transacoes (user_id, tipo, descricao, valor, categoria, data, quitado) VALUES (?, ?, ?, ?, ?, ?, 0)",
                  (self._uid, row["tipo"], f"[Cópia] {desc}", float(row["valor"]), row.get("categoria") or "", self._parse_date(row.get("data")).strftime("%Y-%m-%d 12:00:00")))
        self._conn.commit()
        return c.lastrowid

    # ---- recorrências: CRUD -----------------------------------------------
    def list_recurrences(self):
        return self._call(self._list_recurrences)

    def _list_recurrences(self):
        self._require_user()
        out = []
        for r in self._conn.execute("SELECT id, descricao, valor, tipo, categoria, data_inicio, ocorrencias, ocorrencias_executadas, meses_selecionados FROM recorrencias WHERE user_id = ? ORDER BY descricao COLLATE NOCASE", (self._uid,)):
            out.append({
                "id": r[0], "descricao": r[1], "valor": r[2], "tipo": r[3], "categoria": r[4] or "",
                "data_inicio": r[5], "ocorrencias": r[6], "executadas": r[7] or 0,
                "meses": sorted(_months_set(r[8]) or []),
            })
        return out

    def save_recurrence(self, d, rec_id=None):
        return self._call(self._save_recurrence, d or {}, rec_id)

    def _save_recurrence(self, d, rec_id):
        self._require_user()
        desc = (d.get("descricao") or "").strip()
        if not desc:
            raise ApiError("A descrição é obrigatória.")
        tipo = d.get("tipo")
        if tipo not in ("Receita", "Despesa"):
            raise ApiError("Tipo inválido.")
        valor = self._parse_valor(d.get("valor"))
        try:
            ocorrencias = int(d.get("ocorrencias") or 0)
            assert ocorrencias >= 0
        except (TypeError, ValueError, AssertionError):
            raise ApiError("Número de parcelas inválido.")
        inicio = self._parse_date(d.get("data_inicio")).strftime("%Y-%m-%d")
        meses = d.get("meses") or []
        meses_db = ",".join(str(int(m)) for m in sorted(meses)) if meses else None
        cat = (d.get("categoria") or "").strip()

        c = self._conn.cursor()
        if rec_id:
            # Recria apenas as pendentes; as já pagas ficam como estão
            c.execute("DELETE FROM transacoes WHERE recorrencia_id = ? AND user_id = ? AND quitado = 0", (rec_id, self._uid))
            c.execute("DELETE FROM recorrencia_exclusoes WHERE recorrencia_id = ? AND user_id = ?", (rec_id, self._uid))
            c.execute("UPDATE recorrencias SET descricao=?, valor=?, tipo=?, categoria=?, data_inicio=?, ocorrencias=?, meses_selecionados=? WHERE id=? AND user_id=?",
                      (desc, valor, tipo, cat, inicio, ocorrencias, meses_db, rec_id, self._uid))
        else:
            c.execute("INSERT INTO recorrencias (user_id, descricao, valor, tipo, categoria, data_inicio, ocorrencias, meses_selecionados) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                      (self._uid, desc, valor, tipo, cat, inicio, ocorrencias, meses_db))
        self._conn.commit()
        self._processar_recorrencias()
        return True

    def delete_recurrence(self, rec_id):
        return self._call(self._delete_recurrence, rec_id)

    def _delete_recurrence(self, rec_id):
        self._require_user()
        c = self._conn.cursor()
        c.execute("DELETE FROM transacoes WHERE recorrencia_id = ? AND user_id = ? AND quitado = 0", (rec_id, self._uid))
        c.execute("UPDATE transacoes SET recorrencia_id = NULL WHERE recorrencia_id = ? AND user_id = ? AND quitado = 1", (rec_id, self._uid))
        c.execute("DELETE FROM recorrencia_exclusoes WHERE recorrencia_id = ? AND user_id = ?", (rec_id, self._uid))
        c.execute("DELETE FROM recorrencias WHERE id = ? AND user_id = ?", (rec_id, self._uid))
        self._conn.commit()
        return True

    def duplicate_recurrence(self, rec_id):
        return self._call(self._duplicate_recurrence, rec_id)

    def _duplicate_recurrence(self, rec_id):
        self._require_user()
        c = self._conn.cursor()
        r = c.execute("SELECT descricao, valor, tipo, categoria, data_inicio, ocorrencias, meses_selecionados FROM recorrencias WHERE id=? AND user_id=?", (rec_id, self._uid)).fetchone()
        if not r:
            raise ApiError("Recorrência não encontrada.")
        c.execute("INSERT INTO recorrencias (user_id, descricao, valor, tipo, categoria, data_inicio, ocorrencias, meses_selecionados) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                  (self._uid, f"{r[0]} (Cópia)", *r[1:]))
        self._conn.commit()
        self._processar_recorrencias()
        return True


# ---------------------------------------------------------------------------
# Inicialização
# ---------------------------------------------------------------------------
def run_dev_server(api, port=8765):
    """Serve a interface no navegador (http://localhost:8765) para desenvolvimento."""
    from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
    from functools import partial

    class Handler(SimpleHTTPRequestHandler):
        def do_POST(self):
            name = self.path.rsplit("/", 1)[-1]
            args = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"[]")
            method = getattr(api, name, None)
            if name.startswith("_") or not callable(method):
                self.send_error(404)
                return
            body = json.dumps(method(*args)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", port), partial(Handler, directory=resource_path("ui")))
    print(f"Modo web: http://localhost:{port}  (dados em {data_dir()})")
    server.serve_forever()


def main():
    api = Api()
    if "--web" in sys.argv:
        run_dev_server(api)
        return
    import webview

    settings = api.get_settings()["data"]
    theme = settings["theme"]
    chrome = WindowChrome(APP_NAME)
    api._chrome = chrome
    window = webview.create_window(
        APP_NAME,
        url=resource_path("ui", "index.html"),
        js_api=api,
        width=1320, height=840, min_size=(1040, 660),
        background_color=TITLEBAR.get(theme, TITLEBAR["light"])["caption"],
    )
    window.events.shown += lambda: chrome.apply(settings["theme"], settings["accent"])
    webview.start(debug="--debug" in sys.argv)


if __name__ == "__main__":
    main()
