# Q-SEAL: Quantum-Sealed Placeholders for AI Data-Loss Prevention

**Status:** original protocol design by the QShield project. Validated in simulation on
QShield's own quantum engine. **Not peer-reviewed.** Real deployment requires quantum
memory hardware; this document and the code establish the protocol logic and parameters.

## 1. Problem

Data-loss-prevention (DLP) tools for AI replace secrets with placeholders before a prompt
leaves the user's machine. The placeholder is a classical string. If it leaks (pasted into
a ticket, logged, screenshotted), it can be copied perfectly and without trace, and
whoever holds a copy may attempt to redeem it for the secret.

**Goal:** make each placeholder redeemable *once*, by *one* holder, and make any attempt to
read or copy its credential detectable.

## 2. Building blocks (established results)

| Result | Source |
|---|---|
| Conjugate coding: bits encoded in random `+`/`x` bases | Wiesner, 1983 (written 1970) |
| No-cloning theorem | Wootters & Zurek; Dieks, 1982 |
| Optimal cloning attack on Wiesner states succeeds w.p. 3/4 per qubit | Molina, Vidick & Watrous, 2013 |
| 11% QBER security threshold | BB84 security proofs (Shor & Preskill, 2000) |
| CHSH inequality, Tsirelson bound 2√2 | Clauser et al., 1969; Tsirelson, 1980 |

## 3. Protocol

**Issue.** For placeholder ID `p`, the vault draws `n` random bits `b_i` and bases `θ_i ∈ {+, x}`,
prepares qubit `i` as `H^[θ_i = x] X^[b_i] |0⟩`, gives the seal (the `n` qubits) to the
holder, and stores `(b, θ)` privately under `p`.

**Redeem.** The holder returns the seal. The vault removes the record `(b, θ)` (one-time use),
measures qubit `i` in basis `θ_i`, and counts errors `e`. Verdict, with `r = e / n`:

| r | Verdict | Action |
|---|---|---|
| r ≤ 2% | INTACT | release secret, issue a **fresh** seal |
| 2% < r ≤ 11% | NOISY | release, issue fresh seal, flag channel quality |
| r > 11% | TAMPERED | refuse, write a MAC-protected audit record |

**Contributions (to our knowledge, new in this application):**
1. Binding a Wiesner-type seal to a DLP/AI-redaction placeholder.
2. Graded INTACT / NOISY / TAMPERED verdicts so channel noise doesn't trigger false alarms.
3. Seal rotation on every redemption: a seal observed once is worthless afterwards.

## 4. Security parameter: the noise-tolerance trade-off

With zero tolerance, a forger passes with `(3/4)^n`. But zero tolerance rejects honest seals
on any real channel. Tolerating errors up to rate `t = 0.11` means the forger passes with:

```
P_forge(n) = P[ Binomial(n, 1/4) ≤ ⌊t·n⌋ ]
```

| n (qubits per seal) | P_forge |
|---|---|
| 64 | 4.3 × 10⁻³ |
| 128 | 5.7 × 10⁻⁵ |
| **256 (default)** | **1.4 × 10⁻⁸** |
| 512 | 1.1 × 10⁻¹⁵ |

**Lesson from development:** our first version used `n = 64` and quoted `(3/4)^64 ≈ 10⁻⁸`.
The simulation measured ~0.5% forgery acceptance, which disagreed with that figure. The discrepancy
showed the bound ignored the noise tolerance. Correcting it led to the binomial-tail bound above
and to `n = 256`.

## 5. Simulation results (QShield engine, 200 trials, n = 256, 1% channel noise)

| Scenario | Accepted |
|---|---|
| Honest holder | 100% |
| Honest holder, noisy channel | 100% |
| Attacker inspected the seal (intercept-resend) | 0% |
| Attacker cloned the seal, copy A | 0% |
| Copy B after copy A redeemed | 0% (one-time record) |

Engine validity check: CHSH Bell test gives **S ≈ 2.83** (classical limit 2, Tsirelson 2.828),
which confirms that the engine reproduces quantum correlations.

Reproduce: `python guard.py qseal` and `python guard.py chsh`.

## 6. Limitations and open questions

- **Simulation.** Qubits are stored as numbers in memory, so an attacker with memory access reads them
  directly. The security argument applies only to physical qubits.
- **Quantum memory.** Seals must be stored coherently until redemption, which is beyond today's hardware for
  long periods. A near-term variant could use the seal as a *one-shot transmission* check (BB84-style)
  instead of storage.
- **Attack model.** Simulated attacks are intercept-resend and measure-and-copy. A full proof against general
  (entangling, adaptive) attacks would follow Molina–Vidick–Watrous and is future work.
- **Verification is private-key.** Only the vault can verify. Public-key quantum money is an open research area.
