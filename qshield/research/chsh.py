"""
Engine self-test with the CHSH Bell inequality (Clauser-Horne-Shimony-Holt, 1969).

Any CLASSICAL system (hidden variables, ordinary random numbers) obeys  |S| <= 2.
Quantum entanglement can reach  S = 2*sqrt(2) ~ 2.828  (Tsirelson's bound).

We run it on OUR engine. If S comes out near 2.83, the engine really follows quantum
rules (entanglement, measurement in rotated bases). If someone broke or replaced the
math with plain random numbers, S would fall to 2 or below and the test FAILS.

Measuring in a basis rotated by angle t = apply Ry(-2t) then measure in Z, where
    Ry(a) = [[cos a/2, -sin a/2], [sin a/2, cos a/2]]
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from ..quantum import QuantumRegister

CLASSICAL_LIMIT = 2.0
TSIRELSON = 2 * math.sqrt(2)


def ry(angle: float):
    c, s = math.cos(angle / 2), math.sin(angle / 2)
    return ((c, -s), (s, c))


def _correlation(theta_a: float, theta_b: float, shots: int) -> float:
    """E(a,b) = average of (+1 if outcomes agree else -1) on a Bell pair."""
    total = 0
    for _ in range(shots):
        q = QuantumRegister(2).h(0).cnot(0, 1)   # (|00> + |11>)/sqrt(2)
        q.apply(ry(-2 * theta_a), 0)
        q.apply(ry(-2 * theta_b), 1)
        a, b = q.measure_all()
        total += 1 if a == b else -1
    return total / shots


@dataclass
class CHSHResult:
    S: float
    shots_per_setting: int

    @property
    def passed(self) -> bool:
        # Clearly above the classical limit (allowing for sampling noise).
        return self.S > 2.4


def run_chsh(shots: int = 2000) -> CHSHResult:
    # Optimal angles from the textbook: a=0, a'=pi/4, b=pi/8, b'=3pi/8
    a, a2, b, b2 = 0, math.pi / 4, math.pi / 8, 3 * math.pi / 8
    S = (_correlation(a, b, shots) - _correlation(a, b2, shots)
         + _correlation(a2, b, shots) + _correlation(a2, b2, shots))
    return CHSHResult(S=S, shots_per_setting=shots)
