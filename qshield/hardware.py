"""
Hardware profiles: make our engine behave like different kinds of real quantum machines.

IMPORTANT: these are ILLUSTRATIVE parameters, chosen to sit in the ranges reported in
public research literature for each technology. They are NOT measurements of any
specific vendor's device. Their purpose is to answer: "how would QShield's protocols
behave on hardware of this kind?" before we have access to the real machine.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

from .quantum import NoiseModel


@dataclass(frozen=True)
class HardwareProfile:
    id: str
    name: str
    technology: str
    summary: str
    p1: float = 0.0            # 1-qubit gate error
    p2: float = 0.0            # 2-qubit gate error
    readout: float = 0.0       # measurement misread probability
    channel_error: float = 0.0 # QKD link: qubit flipped in transit (misalignment)
    loss: float = 0.0          # QKD link: photon never arrives
    suits: tuple = ()          # which QShield protocols this technology is meant for

    @property
    def noise(self) -> NoiseModel:
        return NoiseModel(self.p1, self.p2, self.readout)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["fidelity_1q"] = 1 - self.p1
        d["fidelity_2q"] = 1 - self.p2
        d["fidelity_readout"] = 1 - self.readout
        return d


PROFILES: dict[str, HardwareProfile] = {p.id: p for p in [
    HardwareProfile(
        "ideal", "Ideal simulator", "Perfect math",
        "No errors at all. The textbook behaviour, used as the reference.",
        suits=("bb84", "chsh", "qseal")),
    HardwareProfile(
        "superconducting", "Superconducting processor", "Gate-based QPU",
        "Fast chips cooled near absolute zero. Typical of today's cloud quantum computers.",
        p1=0.001, p2=0.01, readout=0.02, suits=("chsh",)),
    HardwareProfile(
        "trapped_ion", "Trapped-ion processor", "Gate-based QPU",
        "Individual atoms held by electric fields. Slower, but with very accurate gates.",
        p1=0.0003, p2=0.005, readout=0.005, suits=("chsh", "qseal")),
    HardwareProfile(
        "photonic_link", "Photonic QKD link", "Prepare-and-measure optics",
        "Single photons over optical fibre: the hardware BB84 runs on. Most photons are lost.",
        readout=0.01, channel_error=0.02, loss=0.6, suits=("bb84",)),
]}

DEFAULT = "ideal"


def get(profile_id: str | None) -> HardwareProfile:
    return PROFILES.get(profile_id or DEFAULT, PROFILES[DEFAULT])


# Where each protocol stands on the path from simulation to real hardware.
READINESS = [
    {
        "protocol": "CHSH Bell test", "id": "chsh",
        "hardware": "Any gate-based quantum computer with 2 qubits",
        "available": "Today, on public cloud quantum computers",
        "stages": {"simulated": True, "noise_emulated": True, "qasm_export": True,
                   "results_import": True, "hardware_run": False},
        "next": "Run the exported circuits on a cloud QPU and import the counts here.",
    },
    {
        "protocol": "BB84 key exchange", "id": "bb84",
        "hardware": "QKD link: single-photon source, optical fibre, photon detectors",
        "available": "Today, as commercial QKD systems (specialised hardware)",
        "stages": {"simulated": True, "noise_emulated": True, "qasm_export": True,
                   "results_import": False, "hardware_run": False},
        "next": "Replace the simulated channel with a QKD device's key output.",
    },
    {
        "protocol": "Q-SEAL (original)", "id": "qseal",
        "hardware": "Long-lived quantum memory to store seals until they are redeemed",
        "available": "Future: quantum memory is still at the research stage",
        "stages": {"simulated": True, "noise_emulated": True, "qasm_export": True,
                   "results_import": False, "hardware_run": False},
        "next": "Prepare-and-verify circuit can be tested on a QPU today; storage needs future memory.",
    },
]
