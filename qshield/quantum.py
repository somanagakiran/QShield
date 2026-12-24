"""
Our own quantum engine, written from textbook math. No quantum libraries.

THE IDEA (from any quantum computing book, e.g. Nielsen & Chuang ch. 1-2):

  A classical bit is 0 or 1.
  A qubit is a combination of both:   |psi> = a|0> + b|1>
  'a' and 'b' are complex numbers called amplitudes, with |a|^2 + |b|^2 = 1.

  When you MEASURE a qubit you get 0 with probability |a|^2 and 1 with
  probability |b|^2, and the qubit "collapses": it becomes exactly what you saw.

  With n qubits the system has 2^n amplitudes (one for every pattern of bits).
  We store them in a list called the "state vector".

  Gates are 2x2 matrices that change the amplitudes:
     X (NOT)      = [[0, 1], [1, 0]]          flips |0> <-> |1>
     Z            = [[1, 0], [0, -1]]         flips the sign of |1>
     H (Hadamard) = 1/sqrt(2) [[1, 1], [1, -1]]   creates superposition:
                    |0> -> (|0> + |1>)/sqrt(2)   ("+" state)
                    |1> -> (|0> - |1>)/sqrt(2)   ("-" state)

HONEST NOTE: this runs on a normal computer, so it SIMULATES quantum behaviour.
The randomness of a measurement comes from the operating system's secure random
generator (Python's `secrets` module), not from real physics.
"""

from __future__ import annotations

import cmath
import contextvars
import math
import secrets
from contextlib import contextmanager
from dataclasses import dataclass

# Cryptographically secure random generator from the operating system.
_rng = secrets.SystemRandom()

_S = 1 / math.sqrt(2)

# Gate matrices, exactly as written in the books.
X = ((0, 1), (1, 0))
Y = ((0, -1j), (1j, 0))
Z = ((1, 0), (0, -1))
H = ((_S, _S), (_S, -_S))
S = ((1, 0), (0, 1j))                          # quarter turn around Z
T = ((1, 0), (0, cmath.exp(1j * math.pi / 4)))  # eighth turn around Z


def RY(angle: float):
    """Rotation around the Y axis of the Bloch sphere."""
    c, s = math.cos(angle / 2), math.sin(angle / 2)
    return ((c, -s), (s, c))


# ---------------------------------------------------------------------------
# HARDWARE NOISE MODEL
# Real quantum computers are imperfect. After each gate there's a small chance of
# a random Pauli error (X, Y or Z): the "depolarizing" model used throughout the
# literature. Measurements can also be misread ("readout error").
# Set a model with `with noise_model(NoiseModel(...)):` and every register created
# inside behaves like that hardware. Default: ideal (no noise).
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class NoiseModel:
    p1: float = 0.0        # error probability after a 1-qubit gate
    p2: float = 0.0        # error probability (per qubit) after a 2-qubit gate
    readout: float = 0.0   # probability a measurement result is misread


IDEAL = NoiseModel()
_noise: contextvars.ContextVar[NoiseModel] = contextvars.ContextVar("qshield_noise", default=IDEAL)


@contextmanager
def noise_model(model: NoiseModel):
    token = _noise.set(model)
    try:
        yield model
    finally:
        _noise.reset(token)


def current_noise() -> NoiseModel:
    return _noise.get()


class QuantumRegister:
    """A group of n qubits, all starting in |0>."""

    def __init__(self, n_qubits: int = 1):
        if n_qubits < 1 or n_qubits > 20:
            raise ValueError("n_qubits must be between 1 and 20")
        self.n = n_qubits
        # 2^n amplitudes. Start in |00...0>: amplitude 1 for pattern 0, else 0.
        self.state: list[complex] = [0j] * (1 << n_qubits)
        self.state[0] = 1 + 0j

    # ---------- gates ----------

    def apply(self, gate, qubit: int) -> "QuantumRegister":
        """Apply a 2x2 gate matrix to one qubit (plus hardware noise, if set)."""
        self._apply_raw(gate, qubit)
        self._depolarize(qubit, current_noise().p1)
        return self

    def _depolarize(self, qubit: int, p: float) -> None:
        if p > 0 and _rng.random() < p:
            self._apply_raw(_rng.choice((X, Y, Z)), qubit)

    def _apply_raw(self, gate, qubit: int) -> "QuantumRegister":
        """The pure math. For every pair of patterns that differ only in this
        qubit's bit (i has bit=0, j has bit=1), mix their amplitudes:
            new_a = g00*a + g01*b
            new_b = g10*a + g11*b
        """
        self._check(qubit)
        step = 1 << qubit
        s = self.state
        for i in range(len(s)):
            if i & step == 0:
                j = i | step
                a, b = s[i], s[j]
                s[i] = gate[0][0] * a + gate[0][1] * b
                s[j] = gate[1][0] * a + gate[1][1] * b
        return self

    def h(self, qubit: int = 0) -> "QuantumRegister":
        return self.apply(H, qubit)

    def x(self, qubit: int = 0) -> "QuantumRegister":
        return self.apply(X, qubit)

    def z(self, qubit: int = 0) -> "QuantumRegister":
        return self.apply(Z, qubit)

    def y(self, qubit: int = 0) -> "QuantumRegister":
        return self.apply(Y, qubit)

    def s(self, qubit: int = 0) -> "QuantumRegister":
        return self.apply(S, qubit)

    def t(self, qubit: int = 0) -> "QuantumRegister":
        return self.apply(T, qubit)

    def ry(self, angle: float, qubit: int = 0) -> "QuantumRegister":
        return self.apply(RY(angle), qubit)

    def bloch(self, qubit: int = 0) -> tuple[float, float, float]:
        """Bloch-sphere arrow (x, y, z) for a 1-qubit register state a|0> + b|1>."""
        if self.n != 1:
            raise ValueError("bloch() is defined here for 1-qubit registers")
        a, b = self.state
        ab = a.conjugate() * b
        return (2 * ab.real, 2 * ab.imag, abs(a) ** 2 - abs(b) ** 2)

    def cnot(self, control: int, target: int) -> "QuantumRegister":
        """Flip the target qubit only where the control qubit is 1.
        H on qubit 0 followed by CNOT(0, 1) creates an entangled Bell pair."""
        self._check(control)
        self._check(target)
        if control == target:
            raise ValueError("control and target must differ")
        c, t = 1 << control, 1 << target
        s = self.state
        for i in range(len(s)):
            if i & c and not i & t:
                j = i | t
                s[i], s[j] = s[j], s[i]
        p2 = current_noise().p2
        self._depolarize(control, p2)
        self._depolarize(target, p2)
        return self

    # ---------- measurement ----------

    def probability_of_one(self, qubit: int) -> float:
        """Sum of |amplitude|^2 over all patterns where this qubit is 1."""
        self._check(qubit)
        step = 1 << qubit
        return sum(abs(a) ** 2 for i, a in enumerate(self.state) if i & step)

    def measure(self, qubit: int = 0) -> int:
        """Measure one qubit: get 0 or 1, and collapse the state."""
        p1 = self.probability_of_one(qubit)
        outcome = 1 if _rng.random() < p1 else 0

        # Collapse: keep only the patterns that agree with the outcome,
        # then rescale so probabilities add up to 1 again.
        step = 1 << qubit
        p = p1 if outcome else 1 - p1
        norm = math.sqrt(p)
        for i in range(len(self.state)):
            bit = 1 if i & step else 0
            self.state[i] = self.state[i] / norm if bit == outcome else 0j
        # Hardware readout error: the qubit collapsed correctly, but the detector
        # occasionally reports the wrong value.
        r = current_noise().readout
        if r > 0 and _rng.random() < r:
            return 1 - outcome
        return outcome

    def measure_all(self) -> list[int]:
        return [self.measure(q) for q in range(self.n)]

    # ---------- helpers ----------

    def _check(self, qubit: int) -> None:
        if not 0 <= qubit < self.n:
            raise IndexError(f"qubit {qubit} out of range (register has {self.n})")

    def __repr__(self) -> str:
        terms = []
        for i, a in enumerate(self.state):
            if abs(a) > 1e-9:
                terms.append(f"({a.real:+.3f}{a.imag:+.3f}j)|{i:0{self.n}b}>")
        return " + ".join(terms) or "0"
