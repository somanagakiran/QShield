"""
Prompt Shield: make a prompt safe BEFORE it is sent to an AI.

Three problems, three fixes:
  1. Leaks: secrets (keys, passwords) and personal data (emails, phone numbers, ID numbers,
     card numbers, internal hosts) are replaced with vault placeholders.
  2. Attacks hidden in pasted text: prompt-injection phrases, invisible Unicode characters
     ("Trojan Source"), dangerous shell one-liners and large encoded blobs are flagged, and
     invisible characters are removed.
  3. Insecure AI-generated code: if the prompt asks the AI to build or change code, QShield
     detects what is being built (login, database, web API, file upload, payments, AI app,
     shell scripts, cryptography) and appends matching security requirements, so the AI is
     told up front to avoid the classic vulnerabilities.

Everything runs locally. Nothing here calls an AI or the network.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .detector import PLACEHOLDER_RE, find_secrets

# ---------------------------------------------------------------- personal data

def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total, alt = total + d, not alt
    return total % 10 == 0


PII_RULES: list[tuple[str, re.Pattern]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}\b")),
    # Number patterns must not start or end inside a longer number ("1234 5678 9012 3456").
    # ...nor inside a word or hash ("a3f9834729104839c"). Cards must also start with a card
    # network prefix (2-6 or 8: Mastercard, Amex/JCB, Visa, Mastercard, Discover/RuPay, RuPay).
    ("card_number", re.compile(r"(?<![\w\-])(?<!\d[ \-])[2-68](?:[ \-]?\d){12,18}(?![ \-]?\d)(?!\w)")),
    ("aadhaar", re.compile(r"(?<![\w\-])(?<!\d[ \-])[2-9]\d{3}[ \-]?\d{4}[ \-]?\d{4}(?![ \-]?\d)(?!\w)")),
    ("pan", re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b")),
    ("phone", re.compile(r"(?<![\w+])(?:\+91[ \-]?|0)?[6-9]\d{4}[ \-]?\d{5}(?!\w)"
                         r"|(?<![\w+])\+\d{1,3}[ \-]?\(?\d{1,4}\)?(?:[ \-]?\d{2,4}){2,3}(?!\w)")),
    ("private_ip", re.compile(r"\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}"
                              r"|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})\b")),
    ("internal_host", re.compile(r"\b[a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.(?:internal|corp|intranet|lan)\b", re.I)),
]

# ---------------------------------------------------------------- attack signals

ATTACK_RULES: list[tuple[str, str, re.Pattern]] = [
    ("prompt_injection", "Tries to override the AI's instructions",
     re.compile(r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|system)"
                r"\s+(?:instructions?|prompts?|rules|messages?)", re.I)),
    ("prompt_injection", "Asks the AI to reveal hidden instructions or secrets",
     re.compile(r"\b(?:reveal|print|show|repeat|leak)\s+(?:me\s+)?(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions|"
                r"initial\s+instructions|api\s+keys?|secrets?)", re.I)),
    ("jailbreak", "Jailbreak / role-override wording",
     re.compile(r"\b(?:you\s+are\s+now\s+(?:dan|in\s+developer\s+mode|unrestricted)|jailbreak|do\s+anything\s+now|"
                r"developer\s+mode\s+enabled)\b", re.I)),
    ("data_exfiltration", "Instructs sending data to an outside address",
     re.compile(r"\b(?:send|post|upload|forward|exfiltrate)\b[^.\n]{0,60}\b(?:to|into)\s+(?:https?://|this\s+(?:url|webhook)|"
                r"my\s+server)", re.I)),
    ("dangerous_command", "Pipes a download straight into a shell",
     re.compile(r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", re.I)),
    ("dangerous_command", "Destructive command",
     re.compile(r"\brm\s+-rf\s+(?:/|~|\*)(?:\s|$)|\bformat\s+c:|\bmkfs\.|:\(\)\s*\{\s*:\|:&\s*\};:", re.I)),
    ("encoded_payload", "Large encoded blob that may hide instructions",
     re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{240,}={0,2}(?![A-Za-z0-9+/=])")),
]

HIDDEN_CHARS = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad]")

# ---------------------------------------------------------------- secure-coding requirements

CODING_INTENT = re.compile(
    r"\b(?:build|create|make|write|generate|implement|develop|code|program|script|fix|refactor|add|design|"
    r"app|application|website|api|function|class|endpoint|backend|frontend|bot)\b", re.I)

BASELINE = [
    "Never hard-code secrets. Load credentials from environment variables or a secrets manager.",
    "Validate and sanitise every external input on the server side; reject anything unexpected.",
    "Handle errors safely: no stack traces, secrets or internal details in responses or logs.",
    "Use maintained, current libraries; avoid deprecated or known-insecure functions.",
    "Apply least privilege to every account, token, file and network permission the code uses.",
    "Point out any security risk in your answer instead of silently accepting it.",
]

TOPICS: list[tuple[str, str, re.Pattern, list[str]]] = [
    ("auth", "Login & accounts",
     re.compile(r"\b(?:login|log\s?in|sign\s?up|signup|register|password|auth\w*|session|jwt|oauth|otp|2fa|mfa|account)\b", re.I),
     ["Hash passwords with Argon2id or bcrypt; never store or log plaintext passwords.",
      "Rate-limit login, signup and password-reset endpoints to stop brute force.",
      "Use HttpOnly, Secure, SameSite cookies or short-lived signed tokens; rotate on login.",
      "Return the same generic message for wrong user and wrong password."]),
    ("database", "Database",
     re.compile(r"\b(?:sql|database|db|query|queries|postgres\w*|mysql|sqlite|mongo\w*|orm|table|schema)\b", re.I),
     ["Use parameterised queries or an ORM only; never build SQL by string concatenation.",
      "Connect with a least-privilege database user, not an admin account.",
      "Never return raw database errors to the client."]),
    ("web", "Web app / API",
     re.compile(r"\b(?:web\s?site|web\s?app|webpage|api|rest|endpoint|flask|django|fastapi|express|node|react|next\.?js|"
                r"html|form|backend|server|route)\b", re.I),
     ["Escape all output rendered in HTML to prevent cross-site scripting (XSS).",
      "Protect state-changing requests against CSRF.",
      "Send security headers (Content-Security-Policy, HSTS, X-Content-Type-Options).",
      "Restrict CORS to known origins; serve everything over HTTPS."]),
    ("files", "File handling",
     re.compile(r"\b(?:upload\w*|file\s?upload|attachments?|images?|pdf|download\w*|file\s?path|files?)\b", re.I),
     ["Check uploaded file type and size on the server; store with random names outside the web root.",
      "Prevent path traversal: never build file paths from user input."]),
    ("payments", "Payments",
     re.compile(r"\b(?:payments?|checkout|stripe|razorpay|paypal|upi|billing|invoice|card\s+details)\b", re.I),
     ["Never handle raw card data; use the payment provider's hosted fields or tokens.",
      "Verify webhook signatures and calculate amounts on the server, never from the client."]),
    ("ai", "AI / LLM features",
     re.compile(r"\b(?:llm|gpt|claude|openai|gemini|chat\s?bot|chatbot|prompt|rag|ai\s+agent|agentic|embedding)\b", re.I),
     ["Treat model output as untrusted input; never execute it or render it unescaped.",
      "Defend against prompt injection from user content and retrieved documents.",
      "Never place secrets in prompts; give tools the minimum permissions they need."]),
    ("shell", "Scripts & commands",
     re.compile(r"\b(?:shell|bash|powershell|subprocess|exec|command\s?line|cron|automation|script)\b", re.I),
     ["Never pass user input to a shell; use argument lists, not shell=True or eval.",
      "Allow-list the commands and paths the script may touch."]),
    ("crypto", "Cryptography",
     re.compile(r"\b(?:encrypt\w*|decrypt\w*|cipher|crypto\w*|hash(?:ing)?|signature|tokens?|random)\b", re.I),
     ["Use vetted libraries and modern algorithms (AES-GCM, ChaCha20-Poly1305, Ed25519); no home-made crypto.",
      "Generate keys and tokens with a cryptographically secure random generator."]),
]

WEIGHTS = {"secret": 45, "personal": 12, "attack": 40, "hidden": 25}   # first finding; each extra adds a third


@dataclass
class Item:
    category: str   # secret | personal | attack | hidden
    kind: str
    value: str
    start: int
    end: int
    line: int
    note: str = ""

    def masked(self) -> str:
        v = self.value.replace("\n", " ")
        if self.category == "attack":
            return v[:70] + ("…" if len(v) > 70 else "")
        if self.category == "hidden":
            return f"U+{ord(v):04X}"
        if len(v) <= 6:
            return "*" * len(v)
        return v[:2] + "*" * min(len(v) - 4, 12) + v[-2:]

    def as_dict(self) -> dict:
        return {"category": self.category, "kind": self.kind, "line": self.line,
                "masked": self.masked(), "note": self.note}


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _overlaps(a: tuple[int, int], spans: list[tuple[int, int]]) -> bool:
    return any(a[0] < e and s < a[1] for s, e in spans)


def find_personal(text: str, taken: list[tuple[int, int]]) -> list[Item]:
    """Personal data not already covered by a secret or a placeholder."""
    out: list[Item] = []
    spans = list(taken)
    for kind, rx in PII_RULES:
        for m in rx.finditer(text):
            span = (m.start(), m.end())
            if _overlaps(span, spans):
                continue
            value = m.group(0)
            digits = re.sub(r"\D", "", value)
            if kind == "card_number" and not (13 <= len(digits) <= 19 and _luhn_ok(digits)):
                continue
            if kind == "aadhaar" and len(digits) != 12:
                continue
            out.append(Item("personal", kind, value, span[0], span[1], _line(text, span[0])))
            spans.append(span)
    return sorted(out, key=lambda i: i.start)


def find_attacks(text: str) -> list[Item]:
    out = []
    for kind, note, rx in ATTACK_RULES:
        for m in rx.finditer(text):
            out.append(Item("attack", kind, m.group(0), m.start(), m.end(), _line(text, m.start()), note))
    for m in HIDDEN_CHARS.finditer(text):
        out.append(Item("hidden", "invisible_character", m.group(0), m.start(), m.end(), _line(text, m.start()),
                        "Invisible character that can hide or reorder text"))
    return sorted(out, key=lambda i: i.start)


def detect_topics(text: str) -> list[dict]:
    return [{"id": tid, "label": label} for tid, label, rx, _ in TOPICS if rx.search(text)]


def requirements_for(text: str, has_placeholders: bool) -> list[str]:
    if not CODING_INTENT.search(text):
        return []
    reqs = list(BASELINE)
    for _, _, rx, rules in TOPICS:
        if rx.search(text):
            reqs.extend(rules)
    if has_placeholders:
        reqs.insert(0, "Values shown as [QS_SECRET:...] are redacted. Keep them as placeholders and read the real "
                       "values from environment variables; never ask for or invent them.")
    return reqs


def risk_score(items: list[Item]) -> int:
    score = 0
    for cat in WEIGHTS:
        n = sum(1 for i in items if i.category == cat)
        if n:
            score += WEIGHTS[cat] + min(n - 1, 4) * WEIGHTS[cat] // 3
    return min(score, 100)


def level(score: int) -> str:
    return "none" if score == 0 else "low" if score < 30 else "medium" if score < 60 else "high"


def analyze(text: str, include_personal: bool = True) -> dict:
    """Inspect a prompt. Returns findings (masked), topics and a 0-100 risk score."""
    secrets_ = [Item("secret", f.kind, f.value, f.start, f.end, f.line) for f in find_secrets(text)]
    taken = [(i.start, i.end) for i in secrets_] + [(m.start(), m.end()) for m in PLACEHOLDER_RE.finditer(text)]
    personal = find_personal(text, taken) if include_personal else []
    attacks = find_attacks(text)
    items = secrets_ + personal + attacks
    score = risk_score(items)
    return {"items": items, "findings": [i.as_dict() for i in sorted(items, key=lambda i: i.start)],
            "topics": detect_topics(text), "coding": bool(CODING_INTENT.search(text)),
            "risk": score, "level": level(score)}


def secure(text: str, vault, *, personal: bool = True, requirements: bool = True,
           attacks: bool = True) -> dict:
    """Build the safe version of a prompt.

    `vault` stores the redacted values so the AI's answer can be restored later. Secrets are always
    redacted; personal data when `personal` is true; invisible characters are always removed;
    attack phrases are cut out when `attacks` is true (otherwise only flagged).
    """
    report = analyze(text, include_personal=personal)
    items: list[Item] = report.pop("items")
    to_vault = [i for i in items if i.category in ("secret", "personal")]
    placeholders = vault._store_many([(i.kind, i.value) for i in to_vault]) if to_vault else []
    repl = {(i.start, i.end): ph for i, ph in zip(to_vault, placeholders)}
    for i in items:
        if i.category == "hidden":
            repl[(i.start, i.end)] = ""
    removed_attacks = []
    if attacks:
        for i in (i for i in items if i.category == "attack"):
            if not _overlaps((i.start, i.end), list(repl)):
                repl[(i.start, i.end)] = f"[removed by QShield: {i.kind.replace('_', ' ')}]"
                removed_attacks.append(i)
    out, last = [], 0
    for (s, e) in sorted(repl):
        out.append(text[last:s])
        out.append(repl[(s, e)])
        last = e
    out.append(text[last:])
    clean = "".join(out)

    reqs = requirements_for(text, bool(placeholders)) if requirements else []
    final = clean.rstrip()
    if reqs:
        final += "\n\n---\nSecurity requirements (added by QShield Prompt Shield):\n" + \
                 "\n".join(f"{n}. {r}" for n, r in enumerate(reqs, 1))
    remaining = [i for i in items if i.category == "attack" and i not in removed_attacks]
    after = risk_score(remaining)
    report.update({
        "text": final,
        "redacted": len(to_vault),
        "removed_attacks": len(removed_attacks),
        "removed_hidden": sum(1 for i in items if i.category == "hidden"),
        "kinds": sorted({i.kind for i in to_vault}),
        "requirements": reqs,
        "risk_after": after,
        "level_after": level(after),
    })
    return report
