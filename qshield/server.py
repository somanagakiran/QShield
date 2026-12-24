"""
QShield server: the company dashboard, and (in app mode) the all-in-one console.

Two modes:
  - COMPANY mode (`guard.py server run`): dashboard only. Employees' agents report block
    events; admins see them. Can be exposed to the office network.
  - APP mode (`guard.py app`): everything in one place on this PC. Dashboard + this PC's agent
    + vault + protect/restore + browser extension + integrations + Quantum Lab, all
    in one sidebar console. Always bound to 127.0.0.1 (this computer only).

Agents report BLOCK EVENTS only: who, when, what type of secret, where. Never the secret.
Built only on Python's standard library: free, nothing to install.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import secrets
import sqlite3
import sys
import threading
import time
import zipfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

STATIC = Path(__file__).parent / "static"
PROJECT = Path(__file__).resolve().parent.parent
EXTENSION_DIR = PROJECT / "extension"
SESSION_TTL = 8 * 3600
MAX_BODY = 2_000_000
ALLOWED_KINDS_MAX_LEN = 40


def default_server_home() -> Path:
    return Path(os.environ.get("QSHIELD_SERVER_HOME", Path.home() / ".qshield-server"))


def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _new_code() -> str:
    return "-".join(secrets.token_hex(2).upper() for _ in range(3))


class Store:
    """All server data lives in one SQLite file."""

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS config (k TEXT PRIMARY KEY, v TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS devices (
        id INTEGER PRIMARY KEY, employee TEXT NOT NULL, device TEXT NOT NULL,
        token_hash TEXT UNIQUE NOT NULL, created TEXT NOT NULL, last_seen TEXT);
    CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL REFERENCES devices(id),
        ts TEXT NOT NULL, kind TEXT NOT NULL, source TEXT NOT NULL,
        site TEXT NOT NULL DEFAULT '', count INTEGER NOT NULL DEFAULT 1);
    CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
    CREATE TABLE IF NOT EXISTS hardware_runs (
        id INTEGER PRIMARY KEY, ts TEXT NOT NULL, provider TEXT NOT NULL, backend TEXT NOT NULL,
        experiment TEXT NOT NULL, dry_run INTEGER NOT NULL, shots INTEGER, job_id TEXT,
        s_value REAL, counts TEXT NOT NULL);
    """

    def __init__(self, home: Path):
        self.home = Path(home)
        self.db_path = self.home / "server.db"
        self._lock = threading.Lock()

    @contextmanager
    def connect(self):
        """Open, commit (or roll back on error), and always CLOSE the connection."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def initialized(self) -> bool:
        if not self.db_path.exists():
            return False
        with self.connect() as c:
            c.executescript(self.SCHEMA)
            return c.execute("SELECT 1 FROM config WHERE k='admin_hash'").fetchone() is not None

    def _set_password(self, c, password: str) -> None:
        salt = secrets.token_bytes(16)
        c.execute("INSERT OR REPLACE INTO config VALUES ('admin_salt', ?)", (salt.hex(),))
        c.execute("INSERT OR REPLACE INTO config VALUES ('admin_hash', ?)",
                  (_hash_password(password, salt).hex(),))

    def init(self, admin_password: str) -> str:
        if len(admin_password) < 8:
            raise ValueError("Admin password must be at least 8 characters.")
        self.home.mkdir(parents=True, exist_ok=True)
        code = _new_code()
        with self._lock, self.connect() as c:
            c.executescript(self.SCHEMA)
            self._set_password(c, admin_password)
            c.execute("INSERT OR REPLACE INTO config VALUES ('enroll_code', ?)", (code,))
            c.execute("INSERT OR IGNORE INTO config VALUES ('created', ?)", (_now_iso(),))
        return code

    def change_password(self, old: str, new: str) -> bool:
        if len(new) < 8:
            raise ValueError("New password must be at least 8 characters.")
        if not self.check_admin(old):
            return False
        with self._lock, self.connect() as c:
            self._set_password(c, new)
        return True

    # ---- real-hardware area: separate password ----
    def hw_password_set(self) -> bool:
        return self.get("hw_hash") is not None

    def set_hw_password(self, password: str) -> None:
        if len(password) < 8:
            raise ValueError("Hardware password must be at least 8 characters.")
        salt = secrets.token_bytes(16)
        with self._lock, self.connect() as c:
            c.execute("INSERT OR REPLACE INTO config VALUES ('hw_salt', ?)", (salt.hex(),))
            c.execute("INSERT OR REPLACE INTO config VALUES ('hw_hash', ?)",
                      (_hash_password(password, salt).hex(),))

    def check_hw(self, password: str) -> bool:
        salt, stored = self.get("hw_salt"), self.get("hw_hash")
        if not salt or not stored:
            return False
        return hmac.compare_digest(_hash_password(password, bytes.fromhex(salt)).hex(), stored)

    def add_run(self, run: dict) -> int:
        with self._lock, self.connect() as c:
            cur = c.execute(
                "INSERT INTO hardware_runs (ts, provider, backend, experiment, dry_run, shots, job_id, s_value, counts)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (run["ts"], run["provider"][:60], run["backend"][:80], run["experiment"], int(run["dry_run"]),
                 run.get("shots"), (run.get("job_id") or "")[:80], run.get("s_value"), json.dumps(run["counts"])))
            return cur.lastrowid

    def runs(self) -> list[dict]:
        with self.connect() as c:
            rows = [dict(r) for r in c.execute("SELECT * FROM hardware_runs ORDER BY id DESC LIMIT 50")]
        for r in rows:
            r["counts"] = json.loads(r["counts"])
            r["dry_run"] = bool(r["dry_run"])
        return rows

    def get(self, key: str) -> str | None:
        with self.connect() as c:
            row = c.execute("SELECT v FROM config WHERE k=?", (key,)).fetchone()
            return row["v"] if row else None

    def check_admin(self, password: str) -> bool:
        salt, stored = self.get("admin_salt"), self.get("admin_hash")
        if not salt or not stored:
            return False
        return hmac.compare_digest(_hash_password(password, bytes.fromhex(salt)).hex(), stored)

    def rotate_code(self) -> str:
        code = _new_code()
        with self._lock, self.connect() as c:
            c.execute("INSERT OR REPLACE INTO config VALUES ('enroll_code', ?)", (code,))
        return code

    def enroll(self, code: str, employee: str, device: str) -> str | None:
        expected = self.get("enroll_code") or ""
        if not hmac.compare_digest(code.strip().upper(), expected):
            return None
        token = secrets.token_urlsafe(32)
        with self._lock, self.connect() as c:
            c.execute(
                "INSERT INTO devices (employee, device, token_hash, created) VALUES (?,?,?,?)",
                (employee[:80], device[:80], _token_hash(token), _now_iso()))
        return token

    def remove_device(self, device_id: int) -> None:
        with self._lock, self.connect() as c:
            c.execute("DELETE FROM events WHERE device_id=?", (device_id,))
            c.execute("DELETE FROM devices WHERE id=?", (device_id,))

    def device_for(self, token: str) -> int | None:
        with self.connect() as c:
            row = c.execute("SELECT id FROM devices WHERE token_hash=?",
                            (_token_hash(token),)).fetchone()
            return row["id"] if row else None

    def add_events(self, device_id: int, events: list[dict]) -> int:
        rows = []
        for e in events[:500]:
            kind = str(e.get("kind", "unknown"))[:ALLOWED_KINDS_MAX_LEN]
            source = str(e.get("source", "unknown"))[:40]
            site = str(e.get("site", ""))[:100]
            try:
                count = max(1, min(int(e.get("count", 1)), 1000))
                ts = datetime.fromisoformat(str(e["ts"])).astimezone(timezone.utc)
                ts_s = ts.isoformat(timespec="seconds")
            except (KeyError, ValueError, TypeError):
                continue
            rows.append((device_id, ts_s, kind, source, site, count))
        with self._lock, self.connect() as c:
            c.executemany(
                "INSERT INTO events (device_id, ts, kind, source, site, count) VALUES (?,?,?,?,?,?)",
                rows)
            c.execute("UPDATE devices SET last_seen=? WHERE id=?", (_now_iso(), device_id))
        return len(rows)

    def stats(self, days: int = 14) -> dict:
        since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
        with self.connect() as c:
            q = lambda sql, *a: [dict(r) for r in c.execute(sql, a).fetchall()]
            total = c.execute("SELECT COALESCE(SUM(count),0) t FROM events WHERE ts>=?",
                              (since,)).fetchone()["t"]
            all_time = c.execute("SELECT COALESCE(SUM(count),0) t FROM events").fetchone()["t"]
            return {
                "days": days,
                "total": total,
                "all_time": all_time,
                "devices": c.execute("SELECT COUNT(*) n FROM devices").fetchone()["n"],
                "enroll_code": self.get("enroll_code"),
                "by_employee": q("""
                    SELECT d.id, d.employee, d.device, d.created, d.last_seen,
                           COALESCE(SUM(CASE WHEN e.ts>=? THEN e.count END),0) blocked,
                           COALESCE(SUM(e.count),0) all_time
                    FROM devices d LEFT JOIN events e ON e.device_id=d.id
                    GROUP BY d.id ORDER BY blocked DESC, d.employee""", since),
                "by_kind": q("""SELECT kind, SUM(count) blocked FROM events WHERE ts>=?
                                GROUP BY kind ORDER BY blocked DESC""", since),
                "by_source": q("""SELECT source, SUM(count) blocked FROM events WHERE ts>=?
                                  GROUP BY source ORDER BY blocked DESC""", since),
                "by_day": q("""SELECT substr(ts,1,10) day, SUM(count) blocked FROM events
                               WHERE ts>=? GROUP BY day ORDER BY day""", since),
                "recent": q("""SELECT e.ts, d.employee, e.kind, e.source, e.site, e.count
                               FROM events e JOIN devices d ON d.id=e.device_id
                               ORDER BY e.ts DESC, e.id DESC LIMIT 50"""),
            }


class App:
    def __init__(self, store: Store, local: bool = False, demo: bool = False):
        self.store = store
        self.local = local or demo  # app mode: this PC's agent/vault/quantum pages enabled
        self.demo = demo            # public demo: visitor sign-in, PC-only features off
        self.demo_sessions: set[str] = set()
        self.owned: dict[str, set[str]] = {}      # demo session -> placeholder IDs it created
        self.sessions: dict[str, float] = {}
        self.hw_unlocked: dict[str, float] = {}   # session -> expiry of hardware unlock
        self.login_failures: dict[str, list[float]] = {}
        self.lock = threading.Lock()

    def hw_ok(self, sid: str | None) -> bool:
        with self.lock:
            exp = self.hw_unlocked.get(sid or "")
            return bool(exp and exp > time.time())

    def new_session(self, demo: bool = False) -> str:
        sid = secrets.token_urlsafe(32)
        now = time.time()
        with self.lock:
            if len(self.sessions) > 2000:     # public demo: drop expired sessions
                for k in [k for k, exp in self.sessions.items() if exp <= now]:
                    self.sessions.pop(k, None)
                    self.demo_sessions.discard(k)
                    self.owned.pop(k, None)
            self.sessions[sid] = now + SESSION_TTL
            if demo:
                self.demo_sessions.add(sid)
        return sid

    def is_demo_session(self, sid: str | None) -> bool:
        with self.lock:
            return bool(sid) and sid in self.demo_sessions

    def valid_session(self, sid: str | None) -> bool:
        if not sid:
            return False
        with self.lock:
            exp = self.sessions.get(sid)
            if exp and exp > time.time():
                return True
            self.sessions.pop(sid, None)
            return False

    def rate_limited(self, ip: str) -> bool:
        now = time.time()
        with self.lock:
            recent = [t for t in self.login_failures.get(ip, []) if now - t < 900]
            self.login_failures[ip] = recent
            return len(recent) >= 10

    def record_failure(self, ip: str) -> None:
        with self.lock:
            self.login_failures.setdefault(ip, []).append(time.time())


# ---------------- app-mode (this PC) actions ----------------

def _extension_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(EXTENSION_DIR.rglob("*")):
            if f.is_file():
                z.write(f, Path("qshield-extension") / f.relative_to(EXTENSION_DIR))
    return buf.getvalue()


def local_status() -> dict:
    from . import agent, hooks
    from .vault import Vault
    v = Vault()
    seen = agent.extension_last_seen()
    return {
        "agent": agent.health(),
        "agent_port": agent.AGENT_PORT,
        "vault": {"path": str(v.home), "exists": v.exists(),
                  "secrets": len(v.list_entries()) if v.exists() else 0,
                  "key": v.key_info()},
        "extension": {"path": str(EXTENSION_DIR),
                      "last_seen": datetime.fromtimestamp(seen, timezone.utc).isoformat(timespec="seconds")
                      if seen else None},
        "claude_hook": {"installed": hooks.claude_hook_installed(),
                        "settings": str(hooks.claude_settings_path())},
        "python": sys.version.split()[0],
        "project": str(PROJECT),
    }


def quantum_action(path: str, data: dict) -> tuple[int, dict]:
    """Quantum Lab: experiments on hardware profiles, circuits, OpenQASM, hardware import."""
    from . import hardware, qasm
    from .quantum import QuantumRegister, noise_model

    prof = hardware.get(data.get("profile"))

    if path == "profiles":
        return 200, {"profiles": [p.to_dict() for p in hardware.PROFILES.values()],
                     "readiness": hardware.READINESS,
                     "note": "Illustrative parameters in ranges reported in public literature; "
                             "not measurements of any specific vendor's device."}

    if path == "state":
        # Single-qubit playground: apply gates, return amplitudes + Bloch vector.
        ops = [str(o) for o in data.get("ops", [])][:40]

        def prepare() -> QuantumRegister:
            reg = QuantumRegister(1)
            for o in ops:
                if o in ("h", "x", "y", "z", "s", "t"):
                    getattr(reg, o)()
                elif o.startswith("ry:"):
                    reg.ry(float(o[3:]))
                else:
                    raise ValueError(f"unknown gate {o}")
            return reg

        reg = prepare()   # ideal state for display
        a, b = reg.state
        x, y, z = reg.bloch()
        out = {"amplitudes": [[a.real, a.imag], [b.real, b.imag]],
               "probabilities": [abs(a) ** 2, abs(b) ** 2], "bloch": [x, y, z]}
        shots = max(0, min(int(data.get("shots", 0)), 5000))
        if shots:
            # Real measurements on our engine, with the selected hardware's noise.
            ones = 0
            with noise_model(prof.noise):
                for _ in range(shots):
                    ones += prepare().measure()
            out["counts"] = {"0": shots - ones, "1": ones}
        return 200, out

    if path == "bb84":
        from .bb84 import EavesdropperDetected, run_bb84
        qubits = max(512, min(int(data.get("qubits", 2048)), 8192))
        if prof.loss and qubits < 4096:
            qubits = 4096   # lossy links need more photons to end up with a key
        try:
            with noise_model(prof.noise):
                r = run_bb84(n_qubits=qubits, eavesdropper=bool(data.get("eve")),
                             noise=prof.channel_error, loss=prof.loss, trace=16)
            ok, msg = True, "Key agreed: channel verified clean."
        except EavesdropperDetected as e:
            r, ok, msg = e.result, False, str(e)
        except ValueError as e:
            return 200, {"ok": False, "message": str(e), "trace": []}
        return 200, {"ok": ok, "message": msg, "profile": prof.id, "n_qubits": r.n_qubits,
                     "sifted": r.sifted_length, "sample": r.sample_size,
                     "errors": r.errors_in_sample, "qber": r.qber, "key_bits": r.key_bits_used,
                     "fingerprint": r.key.hex()[:16] if r.key else None, "trace": r.trace}

    if path == "chsh":
        from .research.chsh import run_chsh
        with noise_model(prof.noise):
            r = run_chsh(max(200, min(int(data.get("shots", 1500)), 5000)))
        return 200, {"S": r.S, "passed": r.passed, "classical": 2.0, "tsirelson": 2 * 2 ** 0.5,
                     "shots": r.shots_per_setting, "profile": prof.id}

    if path == "qseal":
        from .research.qseal import experiment, forgery_bound
        n = max(32, min(int(data.get("qubits", 256)), 1024))
        trials = max(20, min(int(data.get("trials", 100)), 400))
        with noise_model(prof.noise):
            results = experiment(trials, n)
        return 200, {"qubits": n, "trials": trials, "results": results, "profile": prof.id,
                     "bounds": {str(k): forgery_bound(k) for k in (64, 128, 256, 512)},
                     "bound": forgery_bound(n)}

    if path == "circuits":
        name = str(data.get("name", "bell"))
        if name not in ("bell", "chsh", "bb84", "qseal"):
            return 400, {"error": "unknown circuit"}
        out = []
        for c in qasm.circuits_for(name):
            q2, q3 = qasm.to_qasm(c, 2), qasm.to_qasm(c, 3)
            # Round-trip proof: parse the exported file and run THAT on our engine.
            with noise_model(prof.noise):
                counts = qasm.run_circuit(qasm.parse_qasm(q2), shots=int(data.get("shots", 500)))
            out.append({**c, "qasm2": q2, "qasm3": q3, "counts": counts})
        return 200, {"name": name, "circuits": out, "profile": prof.id}

    if path == "run-qasm":
        circ = qasm.parse_qasm(str(data.get("qasm", "")))
        with noise_model(prof.noise):
            counts = qasm.run_circuit(circ, shots=max(1, min(int(data.get("shots", 500)), 5000)))
        return 200, {"qubits": circ["qubits"], "ops": len(circ["ops"]), "counts": counts}

    if path == "import-chsh":
        settings = data.get("counts")
        if not isinstance(settings, list) or not all(isinstance(c, dict) for c in settings):
            return 400, {"error": "counts must be a list of 4 objects like {\"00\": 412, \"11\": 398, ...}"}
        clean = [{str(k): int(v) for k, v in c.items()} for c in settings]
        return 200, qasm.chsh_from_counts(clean)

    return 404, {"error": "not found"}


def local_action(path: str, data: dict) -> tuple[int, dict]:
    """Routes under /api/local/ (app mode only, admin login required)."""
    from . import agent, hooks
    from .detector import find_secrets
    from .vault import Vault

    if path == "scan":
        fs = find_secrets(str(data.get("text", "")))
        return 200, {"count": len(fs), "findings": [
            {"kind": f.kind, "line": f.line, "masked": f.masked()} for f in fs]}
    if path == "protect":
        return 200, agent.protect_text(str(data.get("text", "")), "console")
    if path == "restore":
        return 200, agent.restore_text(str(data.get("text", "")))
    if path == "vault":
        v = Vault()
        entries = v.list_entries() if v.exists() else {}
        return 200, {"key": v.key_info(), "path": str(v.home), "entries": [
            {"id": k, "type": e["type"], "created": e["created"]} for k, e in entries.items()]}

    if path.startswith("quantum/"):
        return quantum_action(path[len("quantum/"):], data)

    if path == "integrations/claude":
        try:
            where = hooks.set_claude_hook(bool(data.get("install")))
        except (ValueError, json.JSONDecodeError) as e:
            return 400, {"error": f"Could not read Claude Code settings safely: {e}"}
        return 200, {"installed": hooks.claude_hook_installed(), "settings": where}
    if path == "integrations/git":
        repo = Path(str(data.get("repo", "")).strip().strip('"'))
        try:
            hook = hooks.install_git_hook(repo.resolve())
        except (FileNotFoundError, FileExistsError, OSError) as e:
            return 400, {"error": str(e)}
        return 200, {"hook": str(hook)}
    if path == "open-folder":
        target = EXTENSION_DIR if data.get("which") == "extension" else Vault().home
        if sys.platform == "win32":
            os.startfile(target)  # noqa: S606 - opens Explorer on this PC
            return 200, {"opened": str(target)}
        return 200, {"opened": None, "path": str(target)}
    return 404, {"error": "not found"}


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "QShield"

        def log_message(self, fmt, *args):
            pass

        # ---------- helpers ----------
        def _send(self, code: int, body: bytes, ctype: str, headers: dict | None = None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, data, headers: dict | None = None):
            self._send(code, json.dumps(data).encode(), "application/json", headers)

        def _body(self) -> dict | None:
            try:
                n = int(self.headers.get("Content-Length", 0))
                if n <= 0 or n > MAX_BODY:
                    return None
                data = json.loads(self.rfile.read(n))
                return data if isinstance(data, dict) else None
            except (ValueError, json.JSONDecodeError):
                return None

        def _session(self) -> str | None:
            c = SimpleCookie(self.headers.get("Cookie", ""))
            return c["qs_session"].value if "qs_session" in c else None

        def _admin(self) -> bool:
            return app.valid_session(self._session())

        def _same_origin(self) -> bool:
            """Block other websites from driving the console (CSRF defence)."""
            origin = self.headers.get("Origin")
            host = self.headers.get("Host", "")
            return origin is None or origin in (f"http://{host}", f"https://{host}")

        def _ip(self) -> str:
            """Client address. A hosted demo sits behind the host's proxy, so use its header."""
            if app.demo:
                fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
                if fwd:
                    return fwd
            return self.client_address[0]

        def _demo_visitor(self) -> bool:
            return app.is_demo_session(self._session())

        def _bearer(self) -> int | None:
            h = self.headers.get("Authorization", "")
            return app.store.device_for(h[7:]) if h.startswith("Bearer ") else None

        def _login_cookie(self, demo: bool = False) -> dict:
            sid = app.new_session(demo)
            secure = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
            return {"Set-Cookie": f"qs_session={sid}; HttpOnly; SameSite=Strict; Path=/; "
                                  f"Max-Age={SESSION_TTL}{secure}"}

        def _demo_redact(self, action: str, data: dict):
            """Public demo: each visitor can only restore the placeholders they created."""
            from . import agent
            from .detector import PLACEHOLDER_RE
            from .vault import Vault
            sid = self._session() or ""
            text = str(data.get("text", ""))[:20000]
            if action == "protect":
                res = agent.protect_text(text, "console")
                with app.lock:
                    app.owned.setdefault(sid, set()).update(m.group(2) for m in PLACEHOLDER_RE.finditer(res["text"]))
                return self._json(200, res)
            with app.lock:
                owned = set(app.owned.get(sid, ()))
            vault, restored, unknown = Vault(), 0, []

            def sub(m):
                nonlocal restored
                if m.group(2) in owned:
                    try:
                        with agent._vault_lock:
                            value = vault.reveal(m.group(2))
                        restored += 1
                        return value
                    except KeyError:
                        pass
                unknown.append(m.group(2))
                return m.group(0)
            out = PLACEHOLDER_RE.sub(sub, text)
            return self._json(200, {"text": out, "count": restored, "unknown": unknown})

        # ---------- routes ----------
        def do_GET(self):
            path, _, query = self.path.partition("?")
            if path in ("/", "/dashboard"):
                return self._send(200, (STATIC / "console.html").read_bytes(), "text/html; charset=utf-8", {
                    "Content-Security-Policy": "default-src 'self'; "
                                               "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                                               "font-src https://fonts.gstatic.com; img-src 'self' data: blob:; "
                                               "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"})
            if path == "/api/health":
                return self._json(200, {"ok": True, "service": "qshield-server"})
            if path == "/api/info":
                return self._json(200, {"initialized": app.store.initialized(), "local": app.local,
                                        "logged_in": self._admin(), "demo": app.demo,
                                        "visitor": self._demo_visitor()})
            if not self._admin():
                return self._json(401, {"error": "login required"})
            if path == "/api/stats":
                days = 14
                for part in query.split("&"):
                    if part.startswith("days="):
                        try:
                            days = max(1, min(int(part[5:]), 365))
                        except ValueError:
                            pass
                stats = app.store.stats(days)
                if self._demo_visitor():
                    stats["enroll_code"] = "HIDDEN-IN-DEMO"   # visitors must not enroll devices
                return self._json(200, stats)
            if app.local and path == "/api/local/status":
                st = local_status()
                if app.demo:   # don't show the host's folders to visitors
                    st.update(demo=True, project="(hosted demo)")
                    st["vault"]["path"] = st["claude_hook"]["settings"] = "(hosted demo)"
                    st["extension"]["path"] = "(download it with the button below)"
                return self._json(200, st)
            if app.local and path == "/api/local/extension.zip":
                return self._send(200, _extension_zip(), "application/zip", {
                    "Content-Disposition": 'attachment; filename="qshield-extension.zip"'})
            if app.local and path == "/api/local/hardware/kit.zip":
                if not app.hw_ok(self._session()):
                    return self._json(403, {"error": "hardware area is locked"})
                from .hwpackage import build_run_package
                return self._send(200, build_run_package(), "application/zip", {
                    "Content-Disposition": 'attachment; filename="qshield-hardware-kit.zip"'})
            if app.local and path == "/api/local/security/challenge.zip":
                if app.demo:
                    if app.rate_limited("ch:" + self._ip()):
                        return self._json(429, {"error": "too many packages, wait 15 minutes"})
                    app.record_failure("ch:" + self._ip())   # counts packages per visitor
                from .challenge import build_challenge
                data, meta = build_challenge()
                return self._send(200, data, "application/zip", {
                    "Content-Disposition": f'attachment; filename="qshield-challenge-{meta["id"]}.zip"'})
            self._json(404, {"error": "not found"})

        def _hardware(self, action: str, data: dict):
            """Real-hardware area. Separate password; unlock lasts 30 minutes."""
            sid, ip = self._session(), self._ip()
            st = app.store
            if action == "status":
                return self._json(200, {"password_set": st.hw_password_set(), "unlocked": app.hw_ok(sid),
                                        "demo": app.demo})
            if action == "set-password":
                if app.demo:   # on a public site the owner sets it with QSHIELD_HW_PASSWORD
                    return self._json(403, {"error": "the hardware area is locked on the public demo"})
                if st.hw_password_set():
                    return self._json(403, {"error": "hardware password already set"})
                try:
                    st.set_hw_password(str(data.get("password", "")))
                except ValueError as e:
                    return self._json(400, {"error": str(e)})
                with app.lock:
                    app.hw_unlocked[sid] = time.time() + 1800
                return self._json(200, {"unlocked": True})
            if action == "unlock":
                if app.rate_limited("hw:" + ip):
                    return self._json(429, {"error": "too many attempts, wait 15 minutes"})
                if not st.check_hw(str(data.get("password", ""))):
                    app.record_failure("hw:" + ip)
                    return self._json(403, {"error": "wrong hardware password"})
                with app.lock:
                    app.hw_unlocked[sid] = time.time() + 1800
                return self._json(200, {"unlocked": True})
            if action == "lock":
                with app.lock:
                    app.hw_unlocked.pop(sid, None)
                return self._json(200, {"unlocked": False})
            if not app.hw_ok(sid):
                return self._json(403, {"error": "hardware area is locked"})
            if action == "runs":
                return self._json(200, {"runs": st.runs()})
            if action == "import":
                from . import qasm
                res = data.get("results", data)
                counts = res.get("counts")
                if not isinstance(counts, list) or len(counts) != 4 or not all(isinstance(c, dict) for c in counts):
                    return self._json(400, {"error": "expected qshield_results.json with 4 count objects"})
                try:
                    clean = [{str(k): int(v) for k, v in c.items()} for c in counts]
                    chsh = qasm.chsh_from_counts(clean)
                except (ValueError, TypeError) as e:
                    return self._json(400, {"error": str(e)})
                run = {"ts": str(res.get("created") or _now_iso()), "provider": str(res.get("provider", "manual")),
                       "backend": str(res.get("backend", "unknown")), "experiment": "chsh",
                       "dry_run": bool(res.get("dry_run", False)), "shots": res.get("shots"),
                       "job_id": res.get("job_id"), "s_value": chsh["S"], "counts": clean}
                run["id"] = st.add_run(run)
                return self._json(200, {"run": run, "chsh": chsh})
            return self._json(404, {"error": "not found"})

        def do_POST(self):
            path = self.path.split("?")[0]
            data = self._body()
            if data is None:
                return self._json(400, {"error": "JSON body required"})

            # --- agents (other machines) ---
            if path == "/api/enroll":
                employee = str(data.get("employee", "")).strip()
                if not employee:
                    return self._json(400, {"error": "employee name required"})
                token = app.store.enroll(str(data.get("code", "")), employee,
                                         str(data.get("device", "unknown")))
                if not token:
                    return self._json(403, {"error": "invalid enrollment code"})
                return self._json(200, {"device_token": token})
            if path == "/api/events":
                device_id = self._bearer()
                if device_id is None:
                    return self._json(401, {"error": "invalid device token"})
                events = data.get("events")
                if not isinstance(events, list):
                    return self._json(400, {"error": "events list required"})
                return self._json(200, {"accepted": app.store.add_events(device_id, events)})

            # --- browser console ---
            if not self._same_origin():
                return self._json(403, {"error": "cross-site request refused"})

            if path == "/api/setup":
                # First run of the app: choose the admin password in the browser.
                if not app.local or app.demo or app.store.initialized():
                    return self._json(403, {"error": "already set up"})
                try:
                    app.store.init(str(data.get("password", "")))
                except ValueError as e:
                    return self._json(400, {"error": str(e)})
                if app.on_setup:
                    app.on_setup()
                return self._json(200, {"ok": True}, self._login_cookie())

            if path == "/api/demo":
                if not app.demo:
                    return self._json(404, {"error": "not found"})
                return self._json(200, {"ok": True}, self._login_cookie(demo=True))

            if path == "/api/login":
                ip = self._ip()
                if app.rate_limited(ip):
                    return self._json(429, {"error": "too many attempts, wait 15 minutes"})
                if not app.store.check_admin(str(data.get("password", ""))):
                    app.record_failure(ip)
                    return self._json(401, {"error": "wrong password"})
                return self._json(200, {"ok": True}, self._login_cookie())

            if path == "/api/logout":
                with app.lock:
                    sid = self._session()
                    app.sessions.pop(sid, None)
                    app.demo_sessions.discard(sid)
                    app.owned.pop(sid, None)
                return self._json(200, {"ok": True}, {
                    "Set-Cookie": "qs_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})

            if not self._admin():
                return self._json(401, {"error": "login required"})

            demo_blocked = ("/api/rotate-code", "/api/remove-device", "/api/password")
            if self._demo_visitor() and path in demo_blocked:
                return self._json(403, {"error": "Not available in the public demo."})
            if app.demo and path.startswith(("/api/local/integrations/", "/api/local/open-folder")):
                return self._json(403, {"error": "This works in the desktop app only. In the public demo "
                                                 "it is switched off, because it would change the server."})
            if app.demo and path in ("/api/local/protect", "/api/local/restore"):
                return self._demo_redact(path.rsplit("/", 1)[1], data)

            if path == "/api/rotate-code":
                return self._json(200, {"enroll_code": app.store.rotate_code()})
            if path == "/api/remove-device":
                try:
                    app.store.remove_device(int(data.get("id")))
                except (TypeError, ValueError):
                    return self._json(400, {"error": "device id required"})
                return self._json(200, {"ok": True})
            if path == "/api/password":
                try:
                    ok = app.store.change_password(str(data.get("old", "")), str(data.get("new", "")))
                except ValueError as e:
                    return self._json(400, {"error": str(e)})
                return self._json(200 if ok else 403, {"ok": ok} if ok else {"error": "current password is wrong"})
            if app.local and path.startswith("/api/local/hardware/"):
                return self._hardware(path[len("/api/local/hardware/"):], data)
            if app.local and path.startswith("/api/local/"):
                try:
                    code, res = local_action(path[len("/api/local/"):], data)
                except (ValueError, TypeError) as e:
                    code, res = 400, {"error": str(e)}
                return self._json(code, res)
            self._json(404, {"error": "not found"})

    return Handler


App.on_setup = None  # callback set by the all-in-one app


def serve(home: Path | None = None, host: str = "127.0.0.1", port: int = 8800) -> None:
    store = Store(home or default_server_home())
    if not store.initialized():
        raise SystemExit("Server not set up yet. Run:  python guard.py server init")
    httpd = ThreadingHTTPServer((host, port), make_handler(App(store)))
    print(f"QShield dashboard running at http://{host}:{port}/   (Ctrl+C to stop)")
    print(f"Enrollment code for employees: {store.get('enroll_code')}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


def run_app(port: int = 8800, open_browser: bool = True) -> None:
    """Everything in one place, on this PC: console + agent + vault."""
    import getpass
    import platform
    import webbrowser

    from . import agent
    from .vault import Vault

    store = Store(default_server_home())
    app = App(store, local=True)

    def connect_local_agent():
        """Enroll this PC's agent with its own dashboard (no typing needed)."""
        cfg = agent.load_config()
        local_url = f"http://127.0.0.1:{port}"
        if cfg.get("server") == local_url and cfg.get("device_token") \
                and store.device_for(cfg["device_token"]) is not None:
            return
        name = cfg.get("employee") or getpass.getuser() or "me"
        token = store.enroll(store.get("enroll_code") or "", name, platform.node() or "this-pc")
        cfg.update({"server": local_url, "device_token": token, "employee": name})
        agent.save_config(cfg)

    app.on_setup = connect_local_agent

    v = Vault()
    if not v.exists():
        print("Creating your vault with BB84 quantum key exchange...")
        v.init()
    if store.initialized():
        connect_local_agent()

    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(app))
    except OSError:
        raise SystemExit(f"Port {port} is busy. Is QShield already running? "
                         f"Open http://127.0.0.1:{port}/")
    try:
        agent.start_agent_background()
        agent_note = f"agent on 127.0.0.1:{agent.AGENT_PORT}"
    except OSError:
        agent_note = f"agent port {agent.AGENT_PORT} busy (another agent already running?)"

    url = f"http://127.0.0.1:{port}/"
    print("QShield is running: everything in one place.")
    print(f"  Console : {url}")
    print(f"  Status  : {agent_note}")
    print("  Stop    : Ctrl+C (or close this window)")
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        agent.flush_outbox()
        print("\nStopped.")


# ---------------- public demo (hosted website) ----------------

SAMPLE_TEAM = [("Ravi Kumar", "ravi-laptop"), ("Priya Sharma", "priya-mbp"),
               ("Arjun Mehta", "arjun-desktop"), ("Sneha Reddy", "sneha-laptop")]
SAMPLE_KINDS = ["aws_access_key", "openai_key", "github_token", "url_password", "assigned_secret",
                "private_key", "stripe_key", "jwt"]
SAMPLE_SOURCES = [("browser_paste", "chatgpt.com"), ("browser_send", "claude.ai"),
                  ("browser_paste", "gemini.google.com"), ("claude_code", ""), ("git_commit", "")]


def seed_sample_data(store: Store, days: int = 14) -> None:
    """Fill an empty demo dashboard with clearly labelled sample employees and blocks."""
    import random
    rng = random.Random(84)   # same sample data on every restart
    code = store.get("enroll_code") or ""
    now = datetime.now(timezone.utc)
    for i, (name, device) in enumerate(SAMPLE_TEAM):
        token = store.enroll(code, f"{name} (sample)", device)
        events = []
        for d in range(days):
            for _ in range(rng.randint(0, 3 - i // 2)):
                src, site = rng.choice(SAMPLE_SOURCES)
                ts = now - timedelta(days=d, hours=rng.randint(0, 9), minutes=rng.randint(0, 59))
                events.append({"ts": ts.isoformat(), "kind": rng.choice(SAMPLE_KINDS),
                               "source": src, "site": site, "count": 1})
        store.add_events(store.device_for(token), events)


def _demo_reset_loop(interval: int = 3600) -> None:
    """Every hour, wipe what visitors stored in the demo vault."""
    from . import agent
    from .vault import Vault
    while True:
        time.sleep(interval)
        v = Vault()
        with agent._vault_lock:
            if v.exists():
                v._save({"version": 1, "entries": {}})


def run_demo(host: str = "0.0.0.0", port: int | None = None) -> None:
    """Public demo website. Visitors click "Try the live demo"; nothing on the host can be changed.

    Environment (set these in your hosting dashboard, never in the code):
      PORT                    port to listen on (hosts set this automatically)
      QSHIELD_ADMIN_PASSWORD  your own admin sign-in (optional; random if unset)
      QSHIELD_HW_PASSWORD     unlocks the real-hardware area (optional; locked if unset)
    """
    import platform

    from . import agent
    from .vault import Vault

    port = port or int(os.environ.get("PORT", "8800"))
    store = Store(default_server_home())
    if not store.initialized():
        store.init(os.environ.get("QSHIELD_ADMIN_PASSWORD") or secrets.token_urlsafe(24))
        seed_sample_data(store)
    hw = os.environ.get("QSHIELD_HW_PASSWORD")
    if hw and not store.check_hw(hw):
        store.set_hw_password(hw)

    v = Vault()
    if not v.exists():
        print("Creating the demo vault with BB84 quantum key exchange...")
        v.init()
    cfg = agent.load_config()
    local_url = f"http://127.0.0.1:{port}"
    if not (cfg.get("device_token") and store.device_for(cfg["device_token"]) is not None):
        token = store.enroll(store.get("enroll_code") or "", "Live demo visitors", platform.node() or "demo")
        cfg.update({"server": local_url, "device_token": token, "employee": "Live demo visitors"})
        agent.save_config(cfg)

    app = App(store, demo=True)
    threading.Thread(target=_demo_reset_loop, daemon=True).start()
    httpd = ThreadingHTTPServer((host, port), make_handler(app))
    print(f"QShield public demo on http://{host}:{port}/", flush=True)
    httpd.serve_forever()
