# Installing QShield in a company

Everything is free. You need Python 3.10+ on the dashboard machine and on each employee PC.

## 1. Admin: set up the dashboard (once)

```bash
pip install -r requirements.txt
python guard.py server init
python guard.py server run --host 0.0.0.0 --port 8800
```

- `server init` asks for an admin password and prints an **enrollment code** like `2DD2-E7B6-6010`.
- `--host 0.0.0.0` lets other PCs on the office network connect. Leave it out to test on one PC.
- Open `http://<this-pc's-IP>:8800` and log in.
- **Over the internet or an untrusted network, put it behind HTTPS.** Example with free Caddy:
  `caddy reverse-proxy --from qshield.yourcompany.com --to 127.0.0.1:8800`
- Data is stored in `~/.qshield-server/server.db`. Back up that file.
- The **New code** button on the dashboard replaces the enrollment code. Devices that are already enrolled keep working.

## 2. Employee: connect a PC

```bash
pip install -r requirements.txt
python guard.py setup --server http://<dashboard>:8800 --code 2DD2-E7B6-6010 --name "Ravi"
python guard.py agent run
```

`setup` creates the local vault (BB84 key), connects to the dashboard, and makes the agent
start automatically at login on Windows.

## 3. Browser extension (Chrome, Edge, Brave)

1. Open `chrome://extensions` (or `edge://extensions`).
2. Turn on **Developer mode**.
3. Click **Load unpacked** and choose the `extension` folder.
4. Click the 🛡 icon. It should say **Protected**.

Guarded sites: chatgpt.com, claude.ai, gemini.google.com, copilot.microsoft.com,
chat.deepseek.com, perplexity.ai, chat.mistral.ai.

To roll it out to everyone at once, publish it to the Edge Add-ons store (free) or the Chrome Web
Store (one-time $5), or push it with company group policy.

## 4. AI coding tools

**Claude Code:** run `python guard.py hooks claude` and paste the printed JSON into
`~/.claude/settings.json`. Prompts containing secrets are then blocked before they are sent.

**Git:** run `python guard.py hooks git path/to/repo`. Commits that add secrets are blocked.

## What the company sees and doesn't see

| Sent to dashboard | Never sent |
|---|---|
| employee name, device name | the secret value |
| time of block | the prompt or code |
| secret *type* (e.g. `aws_access_key`) | the placeholder ID |
| tool (browser paste/send, Claude Code, git) and site | |
