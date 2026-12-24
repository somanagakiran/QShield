"""
Hooks for AI coding tools and git.

1) Claude Code  (UserPromptSubmit hook)
   Claude Code runs our command before every prompt is sent and passes the prompt as
   JSON on stdin. If we exit with code 2, the prompt is BLOCKED and our message is shown.

2) git pre-commit
   Scans the staged changes; blocks the commit if a secret is about to be committed
   (that's how AI-generated code with hard-coded keys ends up on GitHub).

Every block is reported to the agent -> company dashboard (type only, never the secret).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from .agent import queue_events
from .detector import find_secrets


def claude_code_hook(stdin_text: str) -> int:
    try:
        data = json.loads(stdin_text or "{}")
    except json.JSONDecodeError:
        return 0  # never break the user's tool because of bad input
    prompt = str(data.get("prompt", ""))
    findings = find_secrets(prompt)
    if not findings:
        return 0
    kinds = [f.kind for f in findings]
    queue_events(kinds, "claude_code")
    lines = "\n".join(f"  - line {f.line}: {f.kind} ({f.masked()})" for f in findings)
    print(
        "QShield blocked this prompt: it contains secrets that would be sent to the AI.\n"
        f"{lines}\n"
        "Remove them, or run `python guard.py protect` on the text and paste the safe version.",
        file=sys.stderr,
    )
    return 2


def git_pre_commit() -> int:
    try:
        diff = subprocess.run(["git", "diff", "--cached", "-U0", "--no-color"],
                              capture_output=True, text=True, check=True,
                              encoding="utf-8", errors="replace").stdout
    except (subprocess.CalledProcessError, FileNotFoundError):
        return 0
    added, current_file, hits = [], None, []
    for line in diff.splitlines():
        if line.startswith("+++ "):
            current_file = line[6:] if line.startswith("+++ b/") else line[4:]
        elif line.startswith("+") and not line.startswith("+++"):
            for f in find_secrets(line[1:]):
                hits.append((current_file, f))
    if not hits:
        return 0
    queue_events([f.kind for _, f in hits], "git_commit")
    print("QShield blocked this commit: secrets found in staged changes:", file=sys.stderr)
    for path, f in hits:
        print(f"  - {path}: {f.kind} ({f.masked()})", file=sys.stderr)
    print("Move them to environment variables or a secrets manager, then commit again.\n"
          "(Emergency override: git commit --no-verify)", file=sys.stderr)
    return 1


def install_git_hook(repo: Path) -> Path:
    hooks_dir = repo / ".git" / "hooks"
    if not hooks_dir.is_dir():
        raise FileNotFoundError(f"{repo} is not a git repository")
    guard = Path(__file__).resolve().parent.parent / "guard.py"
    py = Path(sys.executable).as_posix()
    hook = hooks_dir / "pre-commit"
    if hook.exists() and "QShield" not in hook.read_text(errors="ignore"):
        raise FileExistsError(f"{hook} already exists (not ours); add QShield to it manually")
    hook.write_text(f'#!/bin/sh\n# QShield pre-commit hook\n"{py}" "{guard.as_posix()}" hook git\n')
    try:
        hook.chmod(0o755)
    except OSError:
        pass
    return hook


def _claude_command() -> str:
    guard = (Path(__file__).resolve().parent.parent / "guard.py").as_posix()
    py = Path(sys.executable).as_posix()
    return f'"{py}" "{guard}" hook claude'


def claude_code_settings_snippet() -> str:
    return json.dumps({
        "hooks": {
            "UserPromptSubmit": [
                {"hooks": [{"type": "command", "command": _claude_command()}]}
            ]
        }
    }, indent=2)


def claude_settings_path() -> Path:
    return Path.home() / ".claude" / "settings.json"


def _is_ours(entry: dict) -> bool:
    return any("hook claude" in str(h.get("command", "")) and "guard.py" in str(h.get("command", ""))
               for h in entry.get("hooks", []) if isinstance(h, dict))


def _load_settings(path: Path) -> dict:
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8").strip()
    data = json.loads(text) if text else {}
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a JSON object")
    return data


def claude_hook_installed(path: Path | None = None) -> bool:
    path = path or claude_settings_path()
    try:
        entries = _load_settings(path).get("hooks", {}).get("UserPromptSubmit", [])
    except (ValueError, json.JSONDecodeError, OSError):
        return False
    return any(_is_ours(e) for e in entries if isinstance(e, dict))


def set_claude_hook(install: bool, path: Path | None = None) -> str:
    """Add or remove our hook in Claude Code's settings, keeping everything else.
    A backup of the original file is written next to it first."""
    path = path or claude_settings_path()
    data = _load_settings(path)   # raises on invalid JSON: never overwrite a file we can't read
    if path.exists():
        path.with_name(path.name + ".qshield-backup").write_text(
            path.read_text(encoding="utf-8"), encoding="utf-8")
    hooks = data.setdefault("hooks", {})
    entries = [e for e in hooks.get("UserPromptSubmit", []) if not (isinstance(e, dict) and _is_ours(e))]
    if install:
        entries.append({"hooks": [{"type": "command", "command": _claude_command()}]})
    if entries:
        hooks["UserPromptSubmit"] = entries
    else:
        hooks.pop("UserPromptSubmit", None)
        if not hooks:
            data.pop("hooks")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return str(path)
