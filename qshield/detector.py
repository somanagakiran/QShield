"""
Secret detector: finds passwords, API keys, tokens and private keys in text.

Each rule is a regular expression. If the rule has a capture group, only that
group is treated as the secret (so "password = hunter2" keeps "password = "
and hides just "hunter2").
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

# Order matters: more specific rules first (e.g. Anthropic before OpenAI).
RULES: list[tuple[str, re.Pattern]] = [
    ("private_key", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("github_token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("stripe_key", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    # user:PASSWORD@host inside URLs / connection strings
    # (the password may itself contain '@', so match up to the LAST '@' before the host)
    ("url_password", re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*://[^:/\s@]+:([^\s/\"']{3,})@[^@\s/\"']+")),
    # password = "...", api_key: ..., DB_PASS=...
    ("assigned_secret", re.compile(
        r"(?i)\b[\w.\-]*(?:password|passwd|pwd|pass|secret|api[_\-]?key|token|"
        r"access[_\-]?key|private[_\-]?key|client[_\-]?secret)[\w.\-]*"
        r"[\"']?\s*(?:=|:|=>)\s*[\"']?([^\s\"',;]{4,})")),
]

# Values that look like an assignment but are clearly not secrets.
_IGNORE_VALUES = {
    "none", "null", "true", "false", "changeme", "password", "example",
    "xxxx", "xxxxxxxx", "your_password", "your_api_key", "<password>",
    "os.environ", "process.env", "getenv", "input()",
}

# Our own placeholders must never be detected as secrets.
PLACEHOLDER_RE = re.compile(r"\[QS_SECRET:([a-z_]+):([0-9a-f]{12})\]")


@dataclass
class Finding:
    kind: str
    value: str
    start: int
    end: int
    line: int

    def masked(self) -> str:
        v = self.value.replace("\n", " ")
        if len(v) <= 8:
            return "*" * len(v)
        return f"{v[:4]}{'*' * min(12, len(v) - 6)}{v[-2:]}"


def shannon_entropy(s: str) -> float:
    """Bits of randomness per character. Real keys are high (~4+)."""
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def _looks_like_code_reference(value: str) -> bool:
    """Skip things like os.environ['X'], config.password, ${VAR}, getKey()."""
    v = value.lower()
    if v in _IGNORE_VALUES or any(v.startswith(p) for p in _IGNORE_VALUES):
        return True
    if value.startswith(("$", "{", "<", "%")) or value.endswith(("(", ")")):
        return True
    if PLACEHOLDER_RE.search(value) or value.startswith("[QS_SECRET"):
        return True
    return False


def find_secrets(text: str) -> list[Finding]:
    """Return all secrets in the text, sorted by position, without overlaps."""
    candidates: list[Finding] = []
    for kind, rx in RULES:
        for m in rx.finditer(text):
            g = 1 if rx.groups else 0
            value, start, end = m.group(g), m.start(g), m.end(g)
            if kind == "assigned_secret" and _looks_like_code_reference(value):
                continue
            if kind == "url_password" and _looks_like_code_reference(value):
                continue
            candidates.append(Finding(kind, value, start, end, text.count("\n", 0, start) + 1))

    # Never flag text that is already one of our placeholders.
    protected = [(m.start(), m.end()) for m in PLACEHOLDER_RE.finditer(text)]

    # Remove overlaps: earlier rule (more specific) and longer match win.
    rule_rank = {k: i for i, (k, _) in enumerate(RULES)}
    candidates.sort(key=lambda f: (rule_rank[f.kind], -(f.end - f.start)))
    chosen: list[Finding] = []
    for f in candidates:
        if any(f.start < e and s < f.end for s, e in protected):
            continue
        if all(f.end <= c.start or f.start >= c.end for c in chosen):
            chosen.append(f)
    return sorted(chosen, key=lambda f: f.start)
