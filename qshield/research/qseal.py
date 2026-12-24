"""
Q-SEAL: Quantum-Sealed Placeholders  (QShield original protocol design)
=======================================================================

STATUS: our own design, tested in simulation only, NOT peer-reviewed.
Full write-up: docs/QSEAL.md

THE PROBLEM
  QShield replaces a secret with a placeholder like [QS_SECRET:aws_access_key:877ed9f228c2].
  If the placeholder itself leaks (copied into a chat, a ticket, a log), anyone holding it
  might try to redeem it. Classical tokens can be copied perfectly and silently.

THE IDEA
  Attach to every placeholder a quantum "seal": n qubits, each prepared by the vault in a
  secret random basis ('+' or 'x') with a secret random bit (Wiesner's conjugate coding, 1983).
  The vault keeps the bases and bits privately (keyed by the placeholder ID).

  To redeem a secret you must hand the seal back. The vault measures each qubit in ITS
  basis. An untouched seal gives 0 errors. Anyone who tried to READ or COPY the seal had
  to guess bases and disturbed ~25% of the qubits they guessed wrong on.
  By the no-cloning theorem, no one can make two seals that both pass. The best possible
  single-qubit cloner passes with probability 3/4 per qubit
  (Molina, Vidick & Watrous 2013), so each forged qubit has a 1/4 chance of an error.

  KEY TRADE-OFF (found by our own experiment): with ZERO tolerance a forgery passes with
  (3/4)^n, but then real noise causes false alarms. We tolerate up to 11% errors, so the
  forger only needs <= 11% errors out of an expected 25%. The true bound is the binomial
  tail  P[Binomial(n, 1/4) <= 0.11 n]  (see forgery_bound):
      n = 64  -> 4.3e-3     (too weak: our first version, caught by testing)
      n = 128 -> 5.7e-5
      n = 256 -> 1.4e-8     (default)
      n = 512 -> 1.1e-15

WHAT IS NEW HERE (our contribution)
  1. Binding a Wiesner seal to a DLP/AI-redaction placeholder, so a leaked placeholder is
     useless without its one-and-only quantum seal, and a copy attempt is self-reporting.
  2. Graded tamper verdicts (INTACT / NOISY / TAMPERED) with a noise-tolerant threshold, so
     a real, imperfect channel doesn't cause false alarms.
  3. Seal ROTATION on every redemption: a used seal is destroyed and a fresh one issued,
     so a seal observed once is worthless afterwards (forward security for placeholders).

HONEST LIMITATION
  In this software, the qubits are numbers in memory: an attacker with the process memory
  could read the amplitudes directly. Real security needs quantum memory hardware.
  What the simulation proves is the PROTOCOL LOGIC: the detection statistics, the
  thresholds and the forgery bound, ready for hardware when it exists.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
from dataclasses import dataclass, field

from ..quantum import QuantumRegister

_rng = secrets.SystemRandom()

INTACT_MAX_ERROR = 0.02     # up to 2% errors: normal channel noise
TAMPER_MIN_ERROR = 0.11     # above 11%: someone measured it (same bound as BB84)
DEFAULT_QUBITS = 256


def forgery_bound(n: int, per_qubit_error: float = 0.25) -> float:
    """Probability a forged/inspected seal is still ACCEPTED: at most floor(0.11 n)
    errors when each qubit independently errs with probability 1/4."""
    max_err = math.floor(TAMPER_MIN_ERROR * n)
    p, q = per_qubit_error, 1 - per_qubit_error
    return sum(math.comb(n, k) * p**k * q**(n - k) for k in range(max_err + 1))


@dataclass
class Seal:
    """The 'physical' quantum object the holder carries."""
    placeholder_id: str
    qubits: list[QuantumRegister] = field(repr=False)


@dataclass
class SealVerdict:
    verdict: str             # INTACT, NOISY or TAMPERED
    errors: int
    n: int

    @property
    def error_rate(self) -> float:
        return self.errors / self.n

    @property
    def accepted(self) -> bool:
        return self.verdict != "TAMPERED"


def _prepare(bit: int, basis: str) -> QuantumRegister:
    q = QuantumRegister(1)
    if bit:
        q.x()
    if basis == "x":
        q.h()
    return q


def _measure(q: QuantumRegister, basis: str) -> int:
    if basis == "x":
        q.h()
    return q.measure()


class SealAuthority:
    """The vault side. Keeps the secret preparation record for every live seal."""

    def __init__(self, n_qubits: int = DEFAULT_QUBITS):
        self.n = n_qubits
        self._records: dict[str, tuple[list[int], list[str]]] = {}
        self._mac_key = secrets.token_bytes(32)

    def issue(self, placeholder_id: str) -> Seal:
        bits = [_rng.randrange(2) for _ in range(self.n)]
        bases = [_rng.choice("+x") for _ in range(self.n)]
        self._records[placeholder_id] = (bits, bases)
        return Seal(placeholder_id, [_prepare(b, s) for b, s in zip(bits, bases)])

    def verify(self, seal: Seal, rotate: bool = True) -> tuple[SealVerdict, Seal | None]:
        """Measure the returned seal in the secret bases. Destroys it (measurement does).
        If accepted and rotate=True, issues a brand-new seal for next time."""
        record = self._records.pop(seal.placeholder_id, None)
        if record is None or len(seal.qubits) != self.n:
            return SealVerdict("TAMPERED", self.n, self.n), None
        bits, bases = record
        errors = sum(1 for q, b, s in zip(seal.qubits, bits, bases) if _measure(q, s) != b)
        rate = errors / self.n
        verdict = ("INTACT" if rate <= INTACT_MAX_ERROR
                   else "TAMPERED" if rate > TAMPER_MIN_ERROR
                   else "NOISY")
        result = SealVerdict(verdict, errors, self.n)
        fresh = self.issue(seal.placeholder_id) if (rotate and result.accepted) else None
        return result, fresh

    def audit_tag(self, placeholder_id: str, verdict: SealVerdict) -> str:
        """Tamper-evident log line, MAC'd so it can't be edited later."""
        line = f"{placeholder_id}|{verdict.verdict}|{verdict.errors}/{verdict.n}"
        tag = hmac.new(self._mac_key, line.encode(), hashlib.sha256).hexdigest()[:16]
        return f"{line}|{tag}"


# ---------------- attacks (to measure the protocol) ----------------

def attack_inspect(seal: Seal) -> Seal:
    """Attacker measures every qubit in a guessed basis to 'read' the seal, then
    re-prepares what they saw so the holder doesn't notice. (Intercept-resend.)"""
    new = []
    for q in seal.qubits:
        basis = _rng.choice("+x")
        new.append(_prepare(_measure(q, basis), basis))
    return Seal(seal.placeholder_id, new)


def attack_clone(seal: Seal) -> tuple[Seal, Seal]:
    """Attacker tries to make TWO seals from one (the counterfeiting attack).
    They measure in a guessed basis and prepare two copies of the result."""
    a, b = [], []
    for q in seal.qubits:
        basis = _rng.choice("+x")
        bit = _measure(q, basis)
        a.append(_prepare(bit, basis))
        b.append(_prepare(bit, basis))
    return Seal(seal.placeholder_id, a), Seal(seal.placeholder_id, b)


def add_noise(seal: Seal, p: float) -> Seal:
    """Imperfect storage/channel: each qubit flips with probability p."""
    for q in seal.qubits:
        if _rng.random() < p:
            q.x()
    return seal


def experiment(trials: int = 200, n_qubits: int = DEFAULT_QUBITS, noise: float = 0.01) -> dict:
    """Measure how often each scenario is accepted. Returns acceptance rates."""
    out = {}
    for name in ("honest", "noisy_channel", "inspected", "clone_A", "clone_B_after_A"):
        out[name] = 0
    for i in range(trials):
        auth = SealAuthority(n_qubits)

        s = auth.issue(f"h{i}")
        out["honest"] += auth.verify(s)[0].accepted

        s = add_noise(auth.issue(f"n{i}"), noise)
        out["noisy_channel"] += auth.verify(s)[0].accepted

        s = attack_inspect(auth.issue(f"i{i}"))
        out["inspected"] += auth.verify(s)[0].accepted

        # Counterfeit: both copies must pass. Seals rotate, so copy B is checked
        # against the record that copy A consumed -> it can never pass.
        a, b = attack_clone(auth.issue(f"c{i}"))
        ok_a = auth.verify(a, rotate=False)[0].accepted
        ok_b = auth.verify(b, rotate=False)[0].accepted
        out["clone_A"] += ok_a
        out["clone_B_after_A"] += ok_a and ok_b
    return {k: v / trials for k, v in out.items()}
