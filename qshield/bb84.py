"""
BB84 quantum key distribution (Bennett & Brassard, 1984), built on OUR engine.

THE STORY:
  Alice wants to share a secret key with Bob. Eve may be listening.

  1. Alice picks random bits and, for each bit, a random BASIS:
        '+' basis (normal):   0 -> |0>,  1 -> |1>
        'x' basis (diagonal): 0 -> |+>,  1 -> |->   (made with the H gate)
     She sends one qubit per bit to Bob.

  2. Bob doesn't know Alice's bases, so he guesses a basis for each qubit
     and measures. If he guessed right he gets Alice's bit exactly.
     If he guessed wrong he gets a random 0/1.

  3. Alice and Bob publicly compare BASES only (never the bits) and keep the
     positions where they matched. This is called "sifting". About half survive.

  4. THE MAGIC: if Eve measured the qubits on the way, she had to guess bases
     too. Every wrong guess disturbs the qubit, so ~25% of the sifted bits now
     disagree. Alice and Bob reveal a small random sample of bits to check the
     error rate (QBER). Too many errors -> someone was listening -> throw away
     the key. This follows from the laws of quantum mechanics (no-cloning),
     not from a hard math problem.

  5. The remaining bits are squeezed through SHA-256 ("privacy amplification")
     to make a 256-bit key.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field

from .quantum import QuantumRegister

_rng = secrets.SystemRandom()

# Standard security bound for BB84: above ~11% error the key cannot be trusted.
QBER_THRESHOLD = 0.11


class EavesdropperDetected(Exception):
    """Raised when the error rate shows the quantum channel was disturbed."""

    def __init__(self, result: "BB84Result"):
        self.result = result
        super().__init__(
            f"Eavesdropper detected! Error rate {result.qber:.1%} is above "
            f"the {QBER_THRESHOLD:.0%} safety limit. Key discarded."
        )


@dataclass
class BB84Result:
    n_qubits: int
    sifted_length: int
    sample_size: int
    errors_in_sample: int
    qber: float
    key_bits_used: int
    key: bytes = field(repr=False, default=b"")
    eavesdropper: bool = False
    trace: list = field(repr=False, default_factory=list)   # first qubits, for teaching


def _encode(bit: int, basis: str) -> QuantumRegister:
    """Alice (or Eve, re-sending) prepares one qubit."""
    q = QuantumRegister(1)
    if bit:
        q.x()          # |0> -> |1>
    if basis == "x":
        q.h()          # rotate into the diagonal basis
    return q


def _measure_in(q: QuantumRegister, basis: str) -> int:
    """Measure in '+' directly, or in 'x' by rotating back with H first."""
    if basis == "x":
        q.h()
    return q.measure()


def _random_bit() -> int:
    return _rng.randrange(2)


def _random_basis() -> str:
    return _rng.choice("+x")


def _bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for b in bits[i:i + 8]:
            byte = (byte << 1) | b
        out.append(byte)
    return bytes(out)


def run_bb84(
    n_qubits: int = 2048,
    eavesdropper: bool = False,
    noise: float = 0.0,
    sample_fraction: float = 0.25,
    trace: int = 0,
    loss: float = 0.0,
) -> BB84Result:
    """Run the full protocol. Returns the result with a 32-byte key,
    or raises EavesdropperDetected if the channel was disturbed.

    noise: chance the channel flips a qubit (fibre misalignment, etc.)
    loss:  chance a photon never arrives (real fibre loses most photons over distance).
           Lost photons are simply discarded in sifting; they don't cause errors."""
    if not 0 <= noise < 1 or not 0 <= loss < 1:
        raise ValueError("noise and loss must be between 0 and 1")

    alice_bits = [_random_bit() for _ in range(n_qubits)]
    alice_bases = [_random_basis() for _ in range(n_qubits)]
    bob_bases = [_random_basis() for _ in range(n_qubits)]
    bob_bits = []
    eve_bases: list[str | None] = []

    # --- Step 1 & 2: send qubits through the (possibly tapped) channel ---
    for bit, a_basis, b_basis in zip(alice_bits, alice_bases, bob_bases):
        qubit = _encode(bit, a_basis)
        e_basis = None

        if eavesdropper:
            # Intercept-resend attack: Eve measures in a guessed basis and
            # sends Bob a fresh qubit matching what she saw.
            e_basis = _random_basis()
            e_bit = _measure_in(qubit, e_basis)
            qubit = _encode(e_bit, e_basis)

        if noise and _rng.random() < noise:
            qubit.x()  # imperfect channel flips the qubit sometimes

        eve_bases.append(e_basis)
        if loss and _rng.random() < loss:
            bob_bits.append(None)  # photon lost in the fibre
            continue
        bob_bits.append(_measure_in(qubit, b_basis))

    # --- Step 3: sifting (compare bases publicly, keep matches that arrived) ---
    keep = [i for i in range(n_qubits)
            if bob_bits[i] is not None and alice_bases[i] == bob_bases[i]]
    a_sifted = [alice_bits[i] for i in keep]
    b_sifted = [bob_bits[i] for i in keep]

    if len(keep) < 64:
        raise ValueError("Too few photons arrived to check for eavesdroppers; send more qubits.")

    # --- Step 4: reveal a random sample to estimate the error rate ---
    sample_size = max(1, int(len(keep) * sample_fraction))
    sample_idx = set(_rng.sample(range(len(keep)), sample_size))
    errors = sum(1 for i in sample_idx if a_sifted[i] != b_sifted[i])
    qber = errors / sample_size

    # Sampled bits were said out loud, so they can't be part of the key.
    remaining = [b_sifted[i] for i in range(len(keep)) if i not in sample_idx]

    result = BB84Result(
        n_qubits=n_qubits,
        sifted_length=len(keep),
        sample_size=sample_size,
        errors_in_sample=errors,
        qber=qber,
        key_bits_used=len(remaining),
        eavesdropper=eavesdropper,
        trace=[{
            "alice_bit": alice_bits[i], "alice_basis": alice_bases[i],
            "eve_basis": eve_bases[i], "bob_basis": bob_bases[i], "bob_bit": bob_bits[i],
            "lost": bob_bits[i] is None,
            "kept": bob_bits[i] is not None and alice_bases[i] == bob_bases[i],
            "error": (bob_bits[i] is not None and alice_bases[i] == bob_bases[i]
                      and alice_bits[i] != bob_bits[i]),
        } for i in range(min(trace, n_qubits))],
    )

    if qber > QBER_THRESHOLD:
        raise EavesdropperDetected(result)
    if len(remaining) < 256:
        raise ValueError("Not enough key bits left; use more qubits.")

    # --- Step 5: privacy amplification -> 256-bit key ---
    result.key = hashlib.sha256(b"QShield-BB84-v1" + _bits_to_bytes(remaining)).digest()
    return result
