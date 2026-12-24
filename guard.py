"""
QShield command-line tool.

  python guard.py app                      EVERYTHING IN ONE PLACE: opens the QShield console

  python guard.py init                     create the vault (BB84 quantum key exchange)
  python guard.py bb84 [--eve]             watch BB84 run, optionally with a spy
  python guard.py quantum                  tiny demo of our quantum engine
  python guard.py scan FILE                list secrets found in a file (changes nothing)
  python guard.py protect FILE [-o OUT]    replace secrets with placeholders, lock them away
  python guard.py restore FILE [-o OUT]    put real secrets back (e.g. into an AI's answer)
  python guard.py vault                    list what's in the vault (never shows values)

QUANTUM RESEARCH
  python guard.py chsh                     Bell-inequality self-test of our quantum engine
  python guard.py qseal                    Q-SEAL: our original quantum-sealed placeholder protocol

COMPANY SETUP
  python guard.py server init              (admin) set up the dashboard, get enrollment code
  python guard.py server run               (admin) start the dashboard
  python guard.py agent enroll --server URL --code CODE --name "Ravi"   (employee)
  python guard.py agent run                (employee) start the agent
  python guard.py agent status
  python guard.py setup --server URL --code CODE --name "Ravi"   (employee, all-in-one)
  python guard.py hooks git [REPO]         install the git pre-commit guard
  python guard.py hooks claude             print the Claude Code hook settings

Use "-" as FILE (or leave it out) to read from the keyboard / a pipe.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from qshield.bb84 import EavesdropperDetected, run_bb84
from qshield.detector import find_secrets
from qshield.quantum import QuantumRegister
from qshield.vault import Vault, VaultNotInitialized


def read_input(path: str | None) -> str:
    if path in (None, "-"):
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8")


def write_output(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8")
        print(f"Saved to {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def print_bb84(r) -> None:
    print(f"  Qubits sent by Alice      : {r.n_qubits}")
    print(f"  Bases matched (sifted)    : {r.sifted_length}")
    print(f"  Bits checked for spying   : {r.sample_size}")
    print(f"  Errors found              : {r.errors_in_sample}")
    print(f"  Error rate (QBER)         : {r.qber:.1%}   (limit 11%)")
    print(f"  Bits left for the key     : {r.key_bits_used}")


# ---------------- commands ----------------

def cmd_init(args) -> int:
    v = Vault()
    print("Running BB84 quantum key exchange on our own quantum engine...")
    try:
        r = v.init(n_qubits=args.qubits, force=args.force)
    except FileExistsError as e:
        print(f"{e}. Use --force to replace it (old secrets become unreadable).")
        return 1
    print_bb84(r)
    print(f"\nChannel is clean. 256-bit master key created in {v.home}/")
    print("Keep that folder private. Never commit it to git.")
    return 0


def cmd_bb84(args) -> int:
    who = "WITH an eavesdropper (Eve)" if args.eve else "on a clean channel"
    print(f"BB84 {who}, {args.qubits} qubits:\n")
    try:
        r = run_bb84(n_qubits=args.qubits, eavesdropper=args.eve, noise=args.noise)
        print_bb84(r)
        print(f"\nRESULT: key agreed. Fingerprint {r.key.hex()[:16]}...")
    except EavesdropperDetected as e:
        print_bb84(e.result)
        print(f"\nRESULT: {e}")
    return 0


def cmd_quantum(args) -> int:
    print("1) One qubit, apply H -> superposition:")
    q = QuantumRegister(1).h()
    print(f"   state = {q}")
    counts = [0, 0]
    for _ in range(args.shots):
        counts[QuantumRegister(1).h().measure()] += 1
    print(f"   measured {args.shots} times -> 0: {counts[0]}, 1: {counts[1]}  (about 50/50)")

    print("\n2) H then H again -> back to |0> (interference):")
    counts = [0, 0]
    for _ in range(args.shots):
        counts[QuantumRegister(1).h().h().measure()] += 1
    print(f"   0: {counts[0]}, 1: {counts[1]}  (always 0)")

    print("\n3) Entanglement (Bell pair): H on qubit 0, CNOT 0->1:")
    q = QuantumRegister(2).h(0).cnot(0, 1)
    print(f"   state = {q}")
    same = sum(1 for _ in range(args.shots)
               if len(set(QuantumRegister(2).h(0).cnot(0, 1).measure_all())) == 1)
    print(f"   both qubits matched in {same}/{args.shots} runs  (always the same)")
    return 0


def cmd_scan(args) -> int:
    text = read_input(args.file)
    findings = find_secrets(text)
    if not findings:
        print("No secrets found.")
        return 0
    print(f"Found {len(findings)} secret(s):")
    for f in findings:
        print(f"  line {f.line:<4} {f.kind:<16} {f.masked()}")
    return 2  # non-zero so scripts / git hooks can block on it


def cmd_protect(args) -> int:
    from qshield.agent import queue_events
    clean, findings = Vault().protect(read_input(args.file))
    queue_events([f.kind for f in findings], "command_line")
    write_output(clean, args.output)
    print(f"\n[QShield] {len(findings)} secret(s) locked in the vault.", file=sys.stderr)
    return 0


def cmd_restore(args) -> int:
    text, n, unknown = Vault().restore(read_input(args.file))
    write_output(text, args.output)
    print(f"\n[QShield] {n} secret(s) restored.", file=sys.stderr)
    if unknown:
        print(f"[QShield] Unknown IDs (not in this vault): {', '.join(unknown)}", file=sys.stderr)
    return 0


def cmd_vault(args) -> int:
    v = Vault()
    entries = v.list_entries() if v.exists() else None
    if entries is None:
        raise VaultNotInitialized("No vault yet. Run:  python guard.py init")
    info = v.key_info()
    print(f"Vault: {v.home}/")
    print(f"Key  : {info.get('method')}, error rate {info.get('error_rate', 0):.1%}, "
          f"created {info.get('created')}")
    print(f"Secrets stored: {len(entries)}")
    for sid, e in entries.items():
        print(f"  {sid}  {e['type']:<16} {e['created']}")
    return 0


def cmd_chsh(args) -> int:
    from qshield.research.chsh import CLASSICAL_LIMIT, TSIRELSON, run_chsh
    print(f"CHSH Bell test on our quantum engine ({args.shots} shots x 4 settings)...")
    r = run_chsh(args.shots)
    print(f"  S = {r.S:.3f}")
    print(f"  Classical limit       : {CLASSICAL_LIMIT:.3f}")
    print(f"  Quantum max (Tsirelson): {TSIRELSON:.3f}")
    print("  PASS: engine shows genuine quantum correlations." if r.passed
          else "  FAIL: engine is not behaving quantum-mechanically!")
    return 0 if r.passed else 1


def cmd_qseal(args) -> int:
    from qshield.research.qseal import (SealAuthority, attack_clone, attack_inspect,
                                        experiment, forgery_bound)
    auth = SealAuthority(args.qubits)
    print(f"Q-SEAL demo ({args.qubits}-qubit seals)\n")

    s = auth.issue("877ed9f228c2")
    v, fresh = auth.verify(s)
    print(f"1) Honest holder returns seal   -> {v.verdict:<8} errors {v.errors}/{v.n}; new seal issued: {fresh is not None}")

    s = attack_inspect(auth.issue("2643b005964d"))
    v, _ = auth.verify(s)
    print(f"2) Attacker secretly READ seal  -> {v.verdict:<8} errors {v.errors}/{v.n}  ({v.error_rate:.0%})")
    print(f"   audit log: {auth.audit_tag('2643b005964d', v)}")

    a, b = attack_clone(auth.issue("559c4f30fb01"))
    va, _ = auth.verify(a, rotate=False)
    vb, _ = auth.verify(b, rotate=False)
    print(f"3) Attacker tried to COPY seal  -> copy A: {va.verdict}, copy B: {vb.verdict}")

    print(f"\nExperiment: {args.trials} trials each")
    for name, rate in experiment(args.trials, args.qubits).items():
        print(f"  {name:<18} accepted {rate:6.1%}")
    print(f"\nTheory: forged seal accepted with P[Binomial({args.qubits}, 1/4) <= 11%] "
          f"= {forgery_bound(args.qubits):.2e}")
    for n in (64, 128, 256, 512):
        print(f"        n={n:<4} -> {forgery_bound(n):.2e}")
    print("Status: original protocol design, simulation-tested, not peer-reviewed. See docs/QSEAL.md")
    return 0


def cmd_server(args) -> int:
    from qshield.server import Store, default_server_home, serve
    home = Path(args.data) if args.data else default_server_home()
    if args.action == "init":
        store = Store(home)
        if store.initialized() and not args.force:
            print(f"Server already set up at {home}. Use --force to reset the admin password and code.")
            return 1
        pw = args.password or getpass.getpass("Choose admin password (8+ chars): ")
        try:
            code = store.init(pw)
        except ValueError as e:
            print(e)
            return 1
        print(f"Dashboard set up in {home}")
        print(f"Employee enrollment code: {code}")
        print(f"Recovery key (if you forget the password; shown only once): {store.new_recovery_key()}")
        print("Start it with:  python guard.py server run")
        return 0
    serve(home, args.host, args.port)
    return 0


def cmd_password(args) -> int:
    """Forgot the console password AND the recovery key? Whoever can use this computer's
    files can reset it here. The vault and the secrets in it are not touched."""
    from qshield.server import Store, default_server_home
    home = Path(args.data) if args.data else default_server_home()
    store = Store(home)
    if not store.initialized():
        print(f"QShield is not set up yet at {home}. Start it with:  python guard.py app")
        return 1
    if args.action == "recovery-key":
        print("New recovery key (the old one stops working):\n")
        print("    " + store.new_recovery_key() + "\n")
        print("Write it down or store it in a password manager. It is shown only once.")
        return 0
    pw = args.password or getpass.getpass("New console password (8+ characters): ")
    if not args.password and getpass.getpass("Type it again: ") != pw:
        print("The two passwords do not match. Nothing was changed.")
        return 1
    try:
        store.force_password(pw)
    except ValueError as e:
        print(e)
        return 1
    key = store.new_recovery_key()
    print("Password changed. Sign in with the new password (restart the app if it is open).\n")
    print("Your new recovery key (the old one stops working):\n")
    print("    " + key + "\n")
    print("Write it down or store it in a password manager. It is shown only once.")
    return 0


def cmd_agent(args) -> int:
    from qshield import agent
    if args.action == "enroll":
        if not (args.server and args.code and args.name):
            print("Need --server, --code and --name")
            return 1
        try:
            agent.enroll(args.server, args.code, args.name)
        except Exception as e:
            print(f"Enrollment failed: {e}")
            return 1
        print(f"Enrolled as '{args.name}'. Start protection with:  python guard.py agent run")
        return 0
    if args.action == "status":
        cfg = agent.load_config()
        print(json.dumps({k: v for k, v in cfg.items() if k != "device_token"}, indent=2) or "{}")
        return 0
    if args.action == "flush":
        print(f"Sent {agent.flush_outbox()} event(s).")
        return 0
    if args.action == "autostart":
        return install_autostart()
    agent.run_agent()
    return 0


def install_autostart() -> int:
    """Start the agent automatically (hidden) when this user logs in. Windows only for now."""
    import os
    if sys.platform != "win32":
        print("Autostart is set up automatically on Windows only. On Mac/Linux, add\n"
              f"  {sys.executable} {Path(__file__).resolve()} agent run\nto your login items.")
        return 1
    startup = Path(os.environ["APPDATA"]) / "Microsoft/Windows/Start Menu/Programs/Startup"
    pyw = Path(sys.executable).with_name("pythonw.exe")
    exe = pyw if pyw.exists() else Path(sys.executable)
    target = startup / "QShield Agent.bat"
    target.write_text(f'@echo off\nstart "" "{exe}" "{Path(__file__).resolve()}" agent run\n')
    print(f"Agent will start automatically at login ({target}).")
    print("To undo, delete that file.")
    return 0


def cmd_setup(args) -> int:
    """One command for an employee: vault + enroll + autostart + git guard."""
    from qshield import agent
    v = Vault()
    if not v.exists():
        print("1/4 Creating vault with BB84 quantum key exchange...")
        r = v.init()
        print(f"    done (error rate {r.qber:.1%})")
    else:
        print("1/4 Vault already exists")
    if args.server:
        print("2/4 Connecting to company dashboard...")
        try:
            agent.enroll(args.server, args.code or "", args.name or "")
        except Exception as e:
            print(f"    failed: {e}")
            return 1
        print(f"    enrolled as '{args.name}'")
    else:
        print("2/4 No --server given: standalone mode")
    print("3/4 Autostart...")
    install_autostart()
    print("4/4 Next steps:")
    print("    - Browser: open chrome://extensions, turn on Developer mode,")
    print(f"      click 'Load unpacked' and pick: {Path(__file__).resolve().parent / 'extension'}")
    print("    - Claude Code: python guard.py hooks claude")
    print("    - Git repos:   python guard.py hooks git <repo-folder>")
    print("    - Start now:   python guard.py agent run")
    return 0


def cmd_hook(args) -> int:
    from qshield import hooks
    if args.tool == "claude":
        return hooks.claude_code_hook(sys.stdin.read())
    return hooks.git_pre_commit()


def cmd_hooks(args) -> int:
    from qshield import hooks
    if args.tool == "git":
        try:
            path = hooks.install_git_hook(Path(args.repo).resolve())
        except (FileNotFoundError, FileExistsError) as e:
            print(e)
            return 1
        print(f"Installed git guard: {path}")
        return 0
    print("Add this to your Claude Code settings (~/.claude/settings.json), merging with any")
    print("existing \"hooks\" section:\n")
    print(hooks.claude_code_settings_snippet())
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="guard", description="QShield: stop secrets leaking into AI.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("app", help="ALL-IN-ONE: console + agent + vault, opens in your browser")
    s.add_argument("--port", type=int, default=8800)
    s.add_argument("--no-browser", action="store_true")
    s.set_defaults(func=lambda a: (__import__("qshield.server", fromlist=["run_app"])
                                   .run_app(a.port, not a.no_browser), 0)[1])

    s = sub.add_parser("demo", help="PUBLIC DEMO website (for hosting): visitor sign-in, PC-only features off")
    s.add_argument("--host", default="0.0.0.0")
    s.add_argument("--port", type=int, default=None, help="default: $PORT or 8800")
    s.set_defaults(func=lambda a: (__import__("qshield.server", fromlist=["run_demo"])
                                   .run_demo(a.host, a.port), 0)[1])

    s = sub.add_parser("chsh", help="Bell-test our quantum engine")
    s.add_argument("--shots", type=int, default=2000)
    s.set_defaults(func=cmd_chsh)

    s = sub.add_parser("qseal", help="Q-SEAL quantum-sealed placeholders demo")
    s.add_argument("--qubits", type=int, default=256)
    s.add_argument("--trials", type=int, default=200)
    s.set_defaults(func=cmd_qseal)

    s = sub.add_parser("server", help="company dashboard")
    s.add_argument("action", choices=["init", "run"])
    s.add_argument("--data", help="data folder (default ~/.qshield-server)")
    s.add_argument("--password", help="admin password for init (otherwise asked)")
    s.add_argument("--force", action="store_true")
    s.add_argument("--host", default="127.0.0.1", help="use 0.0.0.0 to allow other PCs")
    s.add_argument("--port", type=int, default=8800)
    s.set_defaults(func=cmd_server)

    s = sub.add_parser("password", help="forgot the console password? reset it, or make a new recovery key")
    s.add_argument("action", choices=["reset", "recovery-key"])
    s.add_argument("--data", help="data folder (default ~/.qshield-server)")
    s.add_argument("--password", help="new password (otherwise asked, hidden)")
    s.set_defaults(func=cmd_password)

    s = sub.add_parser("agent", help="employee agent")
    s.add_argument("action", choices=["run", "enroll", "status", "flush", "autostart"])
    s.add_argument("--server")
    s.add_argument("--code")
    s.add_argument("--name")
    s.set_defaults(func=cmd_agent)

    s = sub.add_parser("setup", help="one-step employee setup")
    s.add_argument("--server", help="company dashboard URL (omit for standalone)")
    s.add_argument("--code", help="enrollment code from the admin")
    s.add_argument("--name", help="your name as shown on the dashboard")
    s.set_defaults(func=cmd_setup)

    s = sub.add_parser("hook", help="(called by tools) run a hook")
    s.add_argument("tool", choices=["claude", "git"])
    s.set_defaults(func=cmd_hook)

    s = sub.add_parser("hooks", help="install hooks")
    s.add_argument("tool", choices=["git", "claude"])
    s.add_argument("repo", nargs="?", default=".")
    s.set_defaults(func=cmd_hooks)

    s = sub.add_parser("init", help="create vault with BB84 key")
    s.add_argument("--qubits", type=int, default=2048)
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("bb84", help="BB84 demo")
    s.add_argument("--eve", action="store_true", help="add an eavesdropper")
    s.add_argument("--qubits", type=int, default=2048)
    s.add_argument("--noise", type=float, default=0.0, help="channel noise 0..1")
    s.set_defaults(func=cmd_bb84)

    s = sub.add_parser("quantum", help="quantum engine demo")
    s.add_argument("--shots", type=int, default=1000)
    s.set_defaults(func=cmd_quantum)

    for name, fn, h in [("scan", cmd_scan, "find secrets"),
                        ("protect", cmd_protect, "hide secrets"),
                        ("restore", cmd_restore, "bring secrets back")]:
        s = sub.add_parser(name, help=h)
        s.add_argument("file", nargs="?", default="-")
        if name != "scan":
            s.add_argument("-o", "--output")
        s.set_defaults(func=fn)

    s = sub.add_parser("vault", help="list vault contents")
    s.set_defaults(func=cmd_vault)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except VaultNotInitialized as e:
        print(e, file=sys.stderr)
        return 1
    except FileNotFoundError as e:
        print(f"File not found: {e.filename}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
