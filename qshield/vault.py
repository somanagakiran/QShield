"""
The vault: stores real secrets encrypted, hands out safe placeholders.

  - The master key is created by OUR BB84 quantum key exchange (see bb84.py).
  - Each secret is locked with AES-256-GCM (the proven industry standard).
    AES-256 is considered safe against quantum computers too: Grover's
    algorithm only halves its strength, leaving 128-bit security.
  - Placeholder IDs are an HMAC of the secret, so the same secret always gets
    the same placeholder, but the ID reveals nothing about the secret.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .bb84 import BB84Result, run_bb84
from .detector import PLACEHOLDER_RE, Finding, find_secrets


def default_home() -> Path:
    """Where this PC's vault lives: ~/.qshield (override with QSHIELD_HOME)."""
    return Path(os.environ.get("QSHIELD_HOME", Path.home() / ".qshield"))


class VaultNotInitialized(Exception):
    pass


class Vault:
    def __init__(self, home: Path | None = None):
        self.home = Path(home) if home else default_home()
        self.key_file = self.home / "master.key"
        self.info_file = self.home / "key_info.json"
        self.data_file = self.home / "vault.json"

    # ---------- setup ----------

    def exists(self) -> bool:
        return self.key_file.exists()

    def init(self, n_qubits: int = 2048, force: bool = False) -> BB84Result:
        """Create the master key with a BB84 quantum key exchange."""
        if self.exists() and not force:
            raise FileExistsError(f"Vault already exists at {self.home}")
        result = run_bb84(n_qubits=n_qubits)  # raises if eavesdropper detected
        self.home.mkdir(parents=True, exist_ok=True)
        self.key_file.write_bytes(result.key)
        self.info_file.write_text(json.dumps({
            "created": _now(),
            "method": "BB84 (own quantum simulator) + SHA-256 privacy amplification",
            "qubits_sent": result.n_qubits,
            "sifted_bits": result.sifted_length,
            "sample_checked": result.sample_size,
            "error_rate": result.qber,
            "key_bits_used": result.key_bits_used,
        }, indent=2))
        self._save({"version": 1, "entries": {}})
        return result

    # ---------- lock / unlock ----------

    def _key(self) -> bytes:
        if not self.exists():
            raise VaultNotInitialized("No vault yet. Run:  python guard.py init")
        return self.key_file.read_bytes()

    def _load(self) -> dict:
        if not self.data_file.exists():
            return {"version": 1, "entries": {}}
        return json.loads(self.data_file.read_text())

    def _save(self, data: dict) -> None:
        tmp = self.data_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2))
        tmp.replace(self.data_file)

    def _secret_id(self, key: bytes, secret: str) -> str:
        return hmac.new(key, secret.encode(), hashlib.sha256).hexdigest()[:12]

    def store(self, kind: str, secret: str) -> str:
        """Encrypt and store one secret. Returns its placeholder."""
        return self._store_many([(kind, secret)])[0]

    def _store_many(self, items: list[tuple[str, str]]) -> list[str]:
        key = self._key()
        aes = AESGCM(key)
        data = self._load()
        placeholders = []
        for kind, secret in items:
            sid = self._secret_id(key, secret)
            if sid not in data["entries"]:
                nonce = os.urandom(12)
                # The ID is bound to the ciphertext (AAD) so entries can't be swapped.
                ct = aes.encrypt(nonce, secret.encode(), sid.encode())
                data["entries"][sid] = {
                    "type": kind,
                    "nonce": base64.b64encode(nonce).decode(),
                    "ciphertext": base64.b64encode(ct).decode(),
                    "created": _now(),
                }
            placeholders.append(f"[QS_SECRET:{kind}:{sid}]")
        self._save(data)
        return placeholders

    def reveal(self, sid: str) -> str:
        key = self._key()
        entry = self._load()["entries"].get(sid)
        if entry is None:
            raise KeyError(sid)
        return AESGCM(key).decrypt(
            base64.b64decode(entry["nonce"]),
            base64.b64decode(entry["ciphertext"]),
            sid.encode(),
        ).decode()

    def list_entries(self) -> dict:
        return self._load()["entries"]

    def key_info(self) -> dict:
        return json.loads(self.info_file.read_text()) if self.info_file.exists() else {}

    # ---------- the main features ----------

    def protect(self, text: str) -> tuple[str, list[Finding]]:
        """Replace every secret in the text with a placeholder; store the secret."""
        findings = find_secrets(text)
        if not findings:
            return text, []
        placeholders = self._store_many([(f.kind, f.value) for f in findings])
        out, last = [], 0
        for f, ph in zip(findings, placeholders):
            out.append(text[last:f.start])
            out.append(ph)
            last = f.end
        out.append(text[last:])
        return "".join(out), findings

    def restore(self, text: str) -> tuple[str, int, list[str]]:
        """Put real secrets back in place of placeholders (e.g. in an AI's answer).
        Returns (text, number restored, unknown IDs)."""
        restored, unknown = 0, []

        def sub(m):
            nonlocal restored
            try:
                value = self.reveal(m.group(2))
                restored += 1
                return value
            except KeyError:
                unknown.append(m.group(2))
                return m.group(0)

        return PLACEHOLDER_RE.sub(sub, text), restored, unknown


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
