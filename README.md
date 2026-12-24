# QShield

**Stops employees leaking passwords, API keys and company secrets into AI tools,
with a quantum engine and an original quantum protocol built from scratch.**

Employees paste code and credentials into ChatGPT, Claude, Gemini and AI coding tools every day.
QShield catches the secrets *before* they leave the computer, replaces them with harmless
placeholders, locks the real values in a local vault, and shows the company how many leaks were
stopped, without the secrets themselves ever leaving the employee's PC.

```
 EMPLOYEE PC                                                     COMPANY
 ┌──────────────────────────────────────────────┐              ┌──────────────────┐
 │ Browser extension  (ChatGPT, Claude, Gemini…)│              │  Dashboard       │
 │ Claude Code hook · git pre-commit hook       │              │  blocks per      │
 │            │ text                             │  "who, when, │  employee, type, │
 │            ▼                                  │   what type" │  tool, day       │
 │ QShield agent (127.0.0.1 only) ──────────────┼─────────────►│                  │
 │            │ secrets                          │  never the   └──────────────────┘
 │            ▼                                  │  secret
 │ Vault: AES-256-GCM, key from BB84 running on  │
 │ our own quantum engine                        │
 └──────────────────────────────────────────────┘
```

Cost: **₹0.** Pure Python standard library plus one package (`cryptography`). Companies host the
dashboard themselves.

## Prompt Shield: check a prompt before you send it

Paste the prompt you're about to give ChatGPT, Claude, Gemini or Copilot. QShield:
1. **Seals secrets and personal data** (keys, passwords, emails, phone, card, Aadhaar, PAN numbers,
   internal hosts and IPs) in your vault, replacing them with placeholders.
2. **Cuts out attack text** hidden in pasted content: prompt injection, jailbreaks, data-exfiltration
   instructions, `curl | sh` one-liners, invisible Unicode characters.
3. **Adds security requirements** matched to what you're building (login, database, web API, file
   upload, payments, AI features, scripts, crypto), so the AI writes safe code from the start.
4. **Restores your real values** in the AI's answer, from your own vault only.

## Individual or Company, and private by design

The opening page asks who you are:
- **Individual:** Prompt Shield first, your own history and vault. No team pages.
- **Company:** adds the team dashboard, per-employee activity and device enrollment. Admins see
  secret *types and counts*, never values.

On the public demo (`python guard.py demo`), every visitor gets a **brand-new private workspace**
(own database, own vault, own BB84 key). Visitors never see each other's data, and a workspace is
deleted when the visitor signs out or after 2 hours.

## Quick start: everything in one place

Double-click **`QShield.bat`** (or run `python guard.py app`). The QShield console opens in your
browser with a sidebar containing everything: Overview · Activity · Employees & devices ·
Redaction · Vault · Browser extension · Coding assistants · **Quantum research → Simulation /
Real hardware** · Security (threat model and open challenge) · Settings.
The agent and vault run inside the same app.

## Company rollout

```bash
pip install -r requirements.txt

# Company admin
python guard.py server init          # choose admin password, get enrollment code
python guard.py server run           # dashboard at http://127.0.0.1:8800

# Each employee
python guard.py setup --server http://<dashboard-host>:8800 --code XXXX-XXXX-XXXX --name "Ravi"
python guard.py agent run
```

Then load the browser extension: `chrome://extensions` → Developer mode → **Load unpacked** →
pick the `extension/` folder. This works in Chrome, Edge and Brave. Full guide: [docs/INSTALL.md](docs/INSTALL.md).

## The quantum part

All of it is our own software, written from textbook math. There's no IBM, no quantum library and no hardware.

| | Command | Result |
|---|---|---|
| Quantum engine | `python guard.py quantum` | superposition, interference, entanglement |
| Engine self-test (Bell/CHSH) | `python guard.py chsh` | **S ≈ 2.83**, beyond the classical limit of 2 |
| BB84 key exchange | `python guard.py bb84` | 0% errors, so a key is agreed |
| BB84 with a spy | `python guard.py bb84 --eve` | ~25% errors, so the **eavesdropper is detected** |
| **Q-SEAL** (original protocol) | `python guard.py qseal` | copied or inspected seals rejected 100% |

**Simulation vs. real hardware.** A simulation proves the protocol *logic* is right; only a real
quantum computer proves the *physics*. So the console splits research in two:
- **Simulation:** every gate (X, Y, Z, H, S, T, CNOT) explained with its matrix and Bloch-sphere
  effect, an interactive qubit, the protocols under emulated hardware noise, and OpenQASM export.
- **Real hardware:** where real quantum computers are and how they differ from a simulator, plus a
  password-protected **run kit** (`run_ibm.py` for IBM Qiskit Runtime, `run_braket.py` for Amazon
  Braket) that runs QShield's Bell-test circuits on a physical QPU. You import the results and the
  console computes S. **S > 2 on real hardware is physical proof of entanglement.**
  Verified so far: the kit's IBM dry run (real Qiskit, local simulator) gives S = 2.83, and the
  circuits compile to IBM native gates (rz, sx, cx). A real-QPU run needs your own account.
See [docs/HARDWARE.md](docs/HARDWARE.md).

**Open challenge.** The Security page lists what QShield protects and what it doesn't, and generates
a challenge package: a leaked prompt plus an encrypted vault hiding a flag. Recover the flag without
the key and you've broken QShield. Rules are in the package's `CHALLENGE.md`.

**Q-SEAL** is QShield's own protocol design. It binds a one-time quantum seal to every secret
placeholder, so reading or copying the seal is detected. The research write-up, including a bug our
own experiment caught in the first security bound, is in [docs/QSEAL.md](docs/QSEAL.md).

### Honest limitations
- The quantum engine **simulates** quantum mechanics on a normal computer. Measurement randomness
  comes from the OS's secure generator. Its protocols are exact, but physical quantum security needs real hardware.
- The real lock on the vault is **AES-256-GCM** (proven, not home-made). AES-256 remains strong against
  quantum computers: Grover's algorithm only reduces it to 128-bit security.
- The browser extension depends on each AI site's page structure. If a site redesigns its page, the
  send-button detection may need updating. Paste protection is the most robust layer.
- The dashboard speaks plain HTTP. Across a network, put it behind HTTPS (e.g. free Caddy).

## All commands

```
guard.py scan|protect|restore FILE      find / hide / bring back secrets
guard.py vault                          list vault (never shows values)
guard.py quantum | chsh | bb84 [--eve] | qseal
guard.py server init|run                company dashboard
guard.py setup --server --code --name   employee one-step setup
guard.py agent run|enroll|status|flush|autostart
guard.py hooks git [REPO] | hooks claude
```

## Project layout

```
guard.py                  command-line tool
qshield/quantum.py        our quantum engine (state vectors, gates, measurement)
qshield/bb84.py           BB84 quantum key distribution
qshield/research/chsh.py  Bell-inequality self-test
qshield/research/qseal.py Q-SEAL original protocol + attack simulations
qshield/detector.py       secret detection rules
qshield/vault.py          encrypted vault
qshield/agent.py          employee agent (local service on 127.0.0.1:7777)
qshield/server.py         company dashboard server
qshield/static/           dashboard web page
qshield/hooks.py          Claude Code + git hooks
extension/                browser extension (Manifest V3)
tests/                    30 automated tests, incl. full agent → dashboard flow
```

Run tests: `python -m unittest discover -s tests -t .`

## Roadmap
- [x] Quantum engine, BB84, CHSH self-test, Q-SEAL
- [x] Detector, vault, CLI
- [x] Agent, dashboard, browser extension, Claude Code + git hooks, one-step setup
- [ ] VS Code extension
- [ ] Post-quantum (ML-KEM) key wrapping to share vaults across a team
- [ ] Per-team policies (block vs warn) set from the dashboard
