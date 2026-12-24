# Deploying the QShield public demo

The public demo is the website version of QShield. Each visitor gets a private, temporary
workspace that is deleted when they sign out or after 2 hours. Your code can stay in a
private GitHub repository: visitors only get the website.

## 1. Free hosting on Render

1. Push this project to a **private** GitHub repository.
2. Sign in at render.com with GitHub, then choose **New → Blueprint** and pick the repository.
   Render reads `render.yaml` and builds the `Dockerfile`.
3. Fill in the settings it asks for:

| Setting | What it is |
|---|---|
| `QSHIELD_ADMIN_PASSWORD` | Your owner sign-in for the website ("Owner sign-in" at the top right). Use a new password. |
| `QSHIELD_HW_PASSWORD` | Optional. Unlocks the Real hardware area for you. |
| `QSHIELD_OWNER_EMAIL` | Optional. Where hardware access requests go (default: the project owner's address). |

4. Click **Deploy**. You get a link like `https://qshield-demo.onrender.com`.

Free-plan notes (check Render's current terms): the site sleeps after about 15 minutes without
visitors, so the first visit can take around a minute to load. The disk is temporary, so
access requests and approvals are lost when the service restarts or redeploys.

## 2. Email for hardware access requests (optional)

Without email settings, requests still appear in **Real hardware → Access requests**. After
you approve one, the console shows the access code and a button that opens your own email
app to send it.

To have QShield send emails itself, add these settings:

| Setting | Example |
|---|---|
| `QSHIELD_SMTP_HOST` | `smtp.gmail.com` |
| `QSHIELD_SMTP_PORT` | `587` (default) |
| `QSHIELD_SMTP_USER` | your email address |
| `QSHIELD_SMTP_PASSWORD` | an **app password**, not your normal password (Gmail: Google Account → Security → App passwords, which needs 2-step verification) |

Some free hosting plans block outgoing email ports. If emails don't arrive, use the
manual email buttons in the console.

## 3. What visitors can and cannot do

- **Can:** Prompt Shield, vault, quantum simulation, security page, research paper, and an
  access request for the hardware kit.
- **Cannot:** see anyone else's workspace, change the owner's settings, open folders on the
  server, or change Claude Code or git settings.

## 4. Run the demo locally first

```
python guard.py demo --port 8800
```

Then open http://127.0.0.1:8800.
