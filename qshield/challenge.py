"""
QShield Open Challenge: a package anyone can attack.

Scenario (realistic): an attacker has stolen a placeholder that leaked into an AI chat,
AND a copy of the employee's encrypted vault file. Can they recover the secret?

The package contains:
  - leaked_prompt.txt   the prompt as the AI saw it (secret replaced by a placeholder)
  - vault.json          the real encrypted vault entry (AES-256-GCM)
  - key_info.json       public facts about how the key was made (BB84)
  - CHALLENGE.md        rules, scope, how to prove a win
NOT included: master.key. It is destroyed when the package is built, so nobody can decrypt
the flag, including us. A win is proven by revealing the flag, which matches the published SHA-256.
"""

from __future__ import annotations

import hashlib
import io
import json
import secrets
import shutil
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from .vault import Vault

CHALLENGE_MD = """# QShield Open Challenge #{cid}

**Goal:** recover the secret hidden behind the placeholder in `leaked_prompt.txt`.
The secret is a flag of the form `QSHIELD{{...}}`.

**Proof of win:** the flag's SHA-256 is

    {flag_hash}

Anyone can check a claimed flag:  `python -c "import hashlib;print(hashlib.sha256(b'FLAG').hexdigest())"`

## What you get
| File | What it is |
|---|---|
| leaked_prompt.txt | What the AI received. The secret was replaced by a placeholder. |
| vault.json | The real encrypted vault (AES-256-GCM, 96-bit nonce, placeholder ID as associated data) |
| key_info.json | Public parameters of the BB84 key exchange that produced the 256-bit key |

The master key was **destroyed** when this package was built. Nobody holds it, not even the authors.

## In scope
- Recovering the flag from these files by any means
- Finding flaws in QShield's source code (cryptography, detector, agent, dashboard, extension)
- Detection bypasses: real-format credentials that QShield's detector misses

## Out of scope
- Attacks on other people's computers or accounts
- Social engineering, denial of service, physical attacks

## Report
Open a private security report with: what you found, steps to reproduce, and impact.
Please give the maintainers reasonable time to fix before publishing.

Created: {created}
"""


def build_challenge() -> tuple[bytes, dict]:
    cid = secrets.token_hex(3).upper()
    flag = "QSHIELD{" + secrets.token_hex(16) + "}"
    flag_hash = hashlib.sha256(flag.encode()).hexdigest()
    tmp = Path(tempfile.mkdtemp(prefix="qshield-challenge-"))
    try:
        v = Vault(tmp)
        v.init(n_qubits=2048)
        prompt = ("Hi, our payment service fails on startup. Config below, please help:\n\n"
                  f"PAYMENT_API_KEY = \"{flag}\"\nREGION = \"ap-south-1\"\n")
        safe, findings = v.protect(prompt)
        # The flag isn't a known key format, so lock it explicitly as a hard-coded secret
        if not findings:
            ph = v.store("assigned_secret", flag)
            safe = prompt.replace(flag, ph)
        vault_json = v.data_file.read_text()
        key_info = v.key_info()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)   # destroys master.key
    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    meta = {"id": cid, "flag_sha256": flag_hash, "created": created}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        root = f"qshield-challenge-{cid}/"
        z.writestr(root + "leaked_prompt.txt", safe)
        z.writestr(root + "vault.json", vault_json)
        z.writestr(root + "key_info.json", json.dumps(key_info, indent=2))
        z.writestr(root + "CHALLENGE.md", CHALLENGE_MD.format(cid=cid, flag_hash=flag_hash, created=created))
    return buf.getvalue(), meta
