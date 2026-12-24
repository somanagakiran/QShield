"""
QShield agent: runs quietly on each employee's PC.

  - Listens ONLY on 127.0.0.1:7777 (not reachable from the network).
  - The browser extension and the AI-coding hooks send text here to be protected.
  - Secrets go into the local vault (BB84 quantum key). Only "a block happened"
    events (type, tool, site, time) are sent to the company dashboard.
  - If the dashboard is offline, events wait in an outbox file and are sent later.
"""

from __future__ import annotations

import json
import os
import platform
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .detector import find_secrets
from .vault import Vault

AGENT_HOST = "127.0.0.1"
AGENT_PORT = int(os.environ.get("QSHIELD_AGENT_PORT", "7777"))
MAX_TEXT = 2_000_000
FLUSH_EVERY = 30

_vault_lock = threading.Lock()
_outbox_lock = threading.Lock()


# ---------------- config & outbox ----------------

def _home() -> Path:
    return Vault().home


def config_path() -> Path:
    return _home() / "agent.json"


def load_config() -> dict:
    p = config_path()
    return json.loads(p.read_text()) if p.exists() else {}


def save_config(cfg: dict) -> None:
    _home().mkdir(parents=True, exist_ok=True)
    config_path().write_text(json.dumps(cfg, indent=2))


def outbox_path() -> Path:
    return _home() / "outbox.jsonl"


def queue_events(kinds: list[str], source: str, site: str = "") -> None:
    """Record block events locally (one line per secret type). Safe from any process."""
    if not kinds:
        return
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    lines = [json.dumps({"ts": ts, "kind": k, "source": source, "site": site, "count": n})
             for k, n in Counter(kinds).items()]
    _home().mkdir(parents=True, exist_ok=True)
    with _outbox_lock:
        with open(outbox_path(), "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        _bump_local_counter(len(kinds))


def _bump_local_counter(n: int) -> None:
    cfg = load_config()
    today = datetime.now().strftime("%Y-%m-%d")
    stats = cfg.get("local_stats", {})
    if stats.get("day") != today:
        stats = {"day": today, "today": 0, "total": stats.get("total", 0)}
    stats["today"] += n
    stats["total"] += n
    cfg["local_stats"] = stats
    save_config(cfg)


_flush_lock = threading.Lock()


def flush_outbox() -> int:
    """Send queued events to the dashboard. Returns how many were sent.
    Only one flush runs at a time, so the same batch is never sent twice."""
    with _flush_lock:
        return _flush_outbox_locked()


def _flush_outbox_locked() -> int:
    cfg = load_config()
    if not cfg.get("server") or not cfg.get("device_token"):
        return 0
    path = outbox_path()
    sending = path.with_suffix(".sending")
    with _outbox_lock:
        if not sending.exists():
            if not path.exists():
                return 0
            path.replace(sending)   # atomic: new events go to a fresh outbox
    events = []
    for line in sending.read_text(encoding="utf-8").splitlines():
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    if not events:
        sending.unlink(missing_ok=True)
        return 0
    try:
        _post(cfg["server"] + "/api/events", {"events": events}, cfg["device_token"])
    except (urllib.error.URLError, OSError, ValueError):
        return 0   # keep .sending file; retried on next flush
    sending.unlink(missing_ok=True)
    return len(events)


def _post(url: str, body: dict, token: str | None = None, timeout: float = 8) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


# ---------------- enrollment ----------------

def enroll(server: str, code: str, employee: str) -> None:
    server = server.rstrip("/")
    res = _post(server + "/api/enroll",
                {"code": code, "employee": employee, "device": platform.node() or "pc"})
    cfg = load_config()
    cfg.update({"server": server, "device_token": res["device_token"], "employee": employee})
    save_config(cfg)


# ---------------- protection ----------------

def kick_flush() -> None:
    """Send events to the dashboard right away, in the background."""
    threading.Thread(target=lambda: _safe_flush(), daemon=True).start()


def _safe_flush() -> None:
    try:
        flush_outbox()
    except Exception as e:
        print(f"[agent] flush error: {e}")


def protect_text(text: str, source: str, site: str = "") -> dict:
    vault = Vault()
    with _vault_lock:
        if not vault.exists():
            vault.init()
        clean, findings = vault.protect(text)
    kinds = [f.kind for f in findings]
    queue_events(kinds, source, site)
    if kinds:
        kick_flush()
    return {"text": clean, "count": len(findings), "kinds": sorted(set(kinds))}


def restore_text(text: str) -> dict:
    with _vault_lock:
        restored, n, unknown = Vault().restore(text)
    return {"text": restored, "count": n, "unknown": unknown}


def health() -> dict:
    cfg = load_config()
    stats = cfg.get("local_stats", {})
    today = datetime.now().strftime("%Y-%m-%d")
    return {
        "ok": True,
        "employee": cfg.get("employee"),
        "server": cfg.get("server"),
        "enrolled": bool(cfg.get("device_token")),
        "blocked_today": stats.get("today", 0) if stats.get("day") == today else 0,
        "blocked_total": stats.get("total", 0),
    }


# ---------------- local HTTP service ----------------

_last_extension_seen = 0.0


def _note_extension(origin: str | None) -> None:
    """Remember when the browser extension last talked to us (shown in the console)."""
    global _last_extension_seen
    if origin and origin.startswith(("chrome-extension://", "moz-extension://", "extension://")):
        _last_extension_seen = time.time()


def extension_last_seen() -> float:
    return _last_extension_seen


def _origin_allowed(origin: str | None) -> bool:
    """Only our browser extension (or local tools with no Origin) may call the agent.
    Websites can't: a page on evil.com sending requests to localhost is refused."""
    if not origin:
        return True
    return origin.startswith(("chrome-extension://", "moz-extension://", "extension://"))


class AgentHandler(BaseHTTPRequestHandler):
    server_version = "QShieldAgent"

    def log_message(self, fmt, *args):
        pass

    def _json(self, code: int, data: dict):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        origin = self.headers.get("Origin")
        if origin and _origin_allowed(origin):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        origin = self.headers.get("Origin")
        if not _origin_allowed(origin):
            self.send_response(403)
            self.end_headers()
            return
        self.send_response(204)
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Methods", "GET, POST")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        if not _origin_allowed(self.headers.get("Origin")):
            return self._json(403, {"error": "origin not allowed"})
        _note_extension(self.headers.get("Origin"))
        if self.path == "/health":
            return self._json(200, health())
        self._json(404, {"error": "not found"})

    def do_POST(self):
        # Read the body FIRST, even for requests we refuse: answering with unread data
        # still in the socket makes Windows reset the connection.
        try:
            n = int(self.headers.get("Content-Length", 0))
        except ValueError:
            n = -1
        if n <= 0 or n > MAX_TEXT:
            self.close_connection = True
            return self._json(413, {"error": "body too large or empty"})
        raw = self.rfile.read(n)
        if not _origin_allowed(self.headers.get("Origin")):
            return self._json(403, {"error": "origin not allowed"})
        if "application/json" not in self.headers.get("Content-Type", ""):
            return self._json(415, {"error": "JSON required"})
        try:
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError
        except (ValueError, json.JSONDecodeError):
            return self._json(400, {"error": "bad JSON"})
        _note_extension(self.headers.get("Origin"))
        source = str(data.get("source", "unknown"))[:40]
        site = str(data.get("site", ""))[:100]

        if self.path == "/scan":
            fs = find_secrets(str(data.get("text", "")))
            return self._json(200, {"count": len(fs),
                                    "findings": [{"kind": f.kind, "line": f.line,
                                                  "masked": f.masked()} for f in fs]})
        if self.path == "/protect":
            return self._json(200, protect_text(str(data.get("text", "")), source, site))
        if self.path == "/report":
            kinds = [str(k)[:40] for k in data.get("kinds", [])][:200]
            queue_events(kinds, source, site)
            kick_flush()
            return self._json(200, {"ok": True})
        # NOTE: there is deliberately NO /restore endpoint. Real secrets are only
        # revealed by the user locally with `guard.py restore`.
        self._json(404, {"error": "not found"})


def _flusher(stop: threading.Event):
    while not stop.wait(FLUSH_EVERY):
        try:
            flush_outbox()
        except Exception as e:  # never let the background thread die
            print(f"[agent] flush error: {e}")


def start_agent_background() -> ThreadingHTTPServer:
    """Start the agent inside another program (the all-in-one app)."""
    httpd = ThreadingHTTPServer((AGENT_HOST, AGENT_PORT), AgentHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    threading.Thread(target=_flusher, args=(threading.Event(),), daemon=True).start()
    return httpd


def run_agent() -> None:
    vault = Vault()
    if not vault.exists():
        print("Creating local vault with BB84 quantum key exchange...")
        vault.init()
    cfg = load_config()
    httpd = ThreadingHTTPServer((AGENT_HOST, AGENT_PORT), AgentHandler)
    stop = threading.Event()
    threading.Thread(target=_flusher, args=(stop,), daemon=True).start()
    print(f"QShield agent running on http://{AGENT_HOST}:{AGENT_PORT}  (Ctrl+C to stop)")
    print(f"Vault: {vault.home}")
    if cfg.get("server"):
        print(f"Reporting to dashboard: {cfg['server']} as '{cfg.get('employee')}'")
        sent = flush_outbox()
        if sent:
            print(f"Sent {sent} queued event(s).")
    else:
        print("Not connected to a company dashboard (standalone mode).")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        stop.set()
        flush_outbox()
        print("\nStopped.")
