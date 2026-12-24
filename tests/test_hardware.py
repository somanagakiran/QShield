import math
import unittest

from qshield import hardware, qasm
from qshield.bb84 import EavesdropperDetected, run_bb84
from qshield.quantum import NoiseModel, QuantumRegister, noise_model
from qshield.research.chsh import run_chsh


class TestGatesAndBloch(unittest.TestCase):
    def test_bloch_axes(self):
        self.assertEqual(tuple(round(v, 6) for v in QuantumRegister(1).bloch()), (0, 0, 1))
        x, y, z = QuantumRegister(1).h().bloch()
        self.assertAlmostEqual(x, 1); self.assertAlmostEqual(z, 0)
        x, y, z = QuantumRegister(1).h().s().bloch()
        self.assertAlmostEqual(y, 1)

    def test_t_twice_is_s(self):
        a = QuantumRegister(1).h().t().t().state
        b = QuantumRegister(1).h().s().state
        for u, v in zip(a, b):
            self.assertAlmostEqual(abs(u - v), 0)


class TestNoise(unittest.TestCase):
    def test_readout_noise_flips_results(self):
        with noise_model(NoiseModel(readout=0.2)):
            ones = sum(QuantumRegister(1).measure() for _ in range(3000))
        self.assertTrue(450 < ones < 750, ones)   # ~20% of a perfect |0> misread

    def test_noise_is_scoped(self):
        with noise_model(NoiseModel(readout=1.0)):
            self.assertEqual(QuantumRegister(1).measure(), 1)
        self.assertEqual(QuantumRegister(1).measure(), 0)

    def test_chsh_degrades_with_noise(self):
        with noise_model(NoiseModel(p1=0.05, p2=0.1, readout=0.05)):
            noisy = run_chsh(1500).S
        self.assertLess(noisy, 2.6)   # ideal is 2.83

    def test_bb84_on_photonic_profile(self):
        p = hardware.get("photonic_link")
        with noise_model(p.noise):
            r = run_bb84(4096, noise=p.channel_error, loss=p.loss)
        self.assertLess(r.sifted_length, 4096 * 0.5 * (1 - p.loss) * 1.2)   # loss shrinks sifted key
        self.assertLess(r.qber, 0.11)                                     # but no false spy alarm
        with self.assertRaises(EavesdropperDetected), noise_model(p.noise):
            run_bb84(4096, eavesdropper=True, noise=p.channel_error, loss=p.loss)


class TestQasm(unittest.TestCase):
    def test_roundtrip_both_versions(self):
        for c in qasm.chsh_circuits() + [qasm.bell_circuit(), qasm.bb84_circuit(), qasm.qseal_circuit()]:
            for v in (2, 3):
                parsed = qasm.parse_qasm(qasm.to_qasm(c, v))
                self.assertEqual(parsed["qubits"], c["qubits"])
                self.assertEqual(len(parsed["ops"]), len(c["ops"]))
                for a, b in zip(parsed["ops"], c["ops"]):
                    self.assertEqual(a["g"], b["g"]); self.assertEqual(a["q"], b["q"])
                    if "p" in b:
                        self.assertAlmostEqual(a["p"], b["p"], places=9)

    def test_bell_counts(self):
        counts = qasm.run_circuit(qasm.parse_qasm(qasm.to_qasm(qasm.bell_circuit())), 400)
        self.assertEqual(set(counts) - {"00", "11"}, set())

    def test_qseal_intact_returns_expected_bits(self):
        c = qasm.qseal_circuit(8)
        counts = qasm.run_circuit(c, 50)
        self.assertEqual(counts, {c["meta"]["expected"]: 50})

    def test_chsh_from_exported_circuits(self):
        settings = [qasm.run_circuit(c, 1500) for c in qasm.chsh_circuits()]
        r = qasm.chsh_from_counts(settings)
        self.assertGreater(r["S"], 2.4)

    def test_import_hardware_style_counts(self):
        # Ideal quantum statistics for the 4 settings (what a perfect QPU would return)
        p = (1 + 1 / math.sqrt(2)) / 2
        same, diff = round(1000 * p / 2), round(1000 * (1 - p) / 2)
        good = {"00": same, "11": same, "01": diff, "10": diff}
        bad = {"00": diff, "11": diff, "01": same, "10": same}
        r = qasm.chsh_from_counts([good, bad, good, good])
        self.assertAlmostEqual(r["S"], 2 * math.sqrt(2), places=2)
        self.assertTrue(r["quantum"])

    def test_parser_rejects_dangerous_angles(self):
        with self.assertRaises(ValueError):
            qasm.parse_qasm("OPENQASM 2.0;\nqreg q[1];\nry(9**9**9) q[0];")
        with self.assertRaises(ValueError):
            qasm.parse_qasm("OPENQASM 2.0;\nqreg q[1];\nry(__import__) q[0];")

    def test_parser_accepts_pi(self):
        c = qasm.parse_qasm("OPENQASM 2.0;\nqreg q[1];\nry(-pi/4) q[0];")
        self.assertAlmostEqual(c["ops"][0]["p"], -math.pi / 4)


if __name__ == "__main__":
    unittest.main()
