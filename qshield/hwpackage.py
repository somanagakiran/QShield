"""
Real-hardware run kit.

Builds a ZIP that runs QShield's CHSH Bell-test circuits on a REAL quantum computer and
writes the measurement counts to `qshield_results.json`, which the console imports.

Why CHSH first: it is the one QShield experiment whose result physically cannot be faked
by classical hardware (S > 2 needs real entanglement), and it runs on any 2-qubit QPU.

Providers:
  - IBM Quantum (Qiskit Runtime). Has offered a free tier with limited QPU time (check current terms).
  - Amazon Braket. Paid per task/shot; includes a free LOCAL simulator for dry runs.
Both scripts have a free dry-run mode so the whole pipeline can be tested before any QPU time.
"""

from __future__ import annotations

import io
import zipfile

from . import qasm

RUN_IBM = r'''"""
QShield -> IBM Quantum: run the CHSH Bell test on a real quantum computer.

Setup (once):
    pip install qiskit qiskit-ibm-runtime
    Create an IBM Quantum account, then copy your API key and instance (CRN).
    Windows:  set IBM_QUANTUM_TOKEN=...   and   set IBM_QUANTUM_INSTANCE=...
    Mac/Linux: export IBM_QUANTUM_TOKEN=...  and  export IBM_QUANTUM_INSTANCE=...

Run:
    python run_ibm.py --dry-run          free: local simulator, tests the whole pipeline
    python run_ibm.py                    real QPU: least busy device on your account
    python run_ibm.py --backend NAME     real QPU: a specific device

Output: qshield_results.json  ->  import it in QShield: Research > Real hardware > Run.
"""
import argparse, datetime, json, os, pathlib, sys

from qiskit import qasm2
from qiskit.transpiler.preset_passmanagers import generate_preset_pass_manager

HERE = pathlib.Path(__file__).parent
FILES = sorted((HERE / "circuits").glob("chsh_*_qasm2.qasm"))

ap = argparse.ArgumentParser()
ap.add_argument("--dry-run", action="store_true", help="use a free local simulator")
ap.add_argument("--backend", help="IBM device name (default: least busy)")
ap.add_argument("--shots", type=int, default=__SHOTS__)
args = ap.parse_args()

circuits = [qasm2.loads(f.read_text()) for f in FILES]
print(f"Loaded {len(circuits)} QShield circuits: {[f.name for f in FILES]}")

if args.dry_run:
    from qiskit.providers.basic_provider import BasicSimulator
    backend, name = BasicSimulator(), "local BasicSimulator (dry run)"
    counts = [backend.run(c, shots=args.shots).result().get_counts() for c in circuits]
    job_id = None
else:
    from qiskit_ibm_runtime import QiskitRuntimeService, SamplerV2
    token = os.environ.get("IBM_QUANTUM_TOKEN")
    if not token:
        sys.exit("Set IBM_QUANTUM_TOKEN first (see the top of this file).")
    instance = os.environ.get("IBM_QUANTUM_INSTANCE")
    try:
        service = QiskitRuntimeService(channel="ibm_quantum_platform", token=token, instance=instance)
    except Exception:
        service = QiskitRuntimeService(channel="ibm_cloud", token=token, instance=instance)
    backend = service.backend(args.backend) if args.backend else service.least_busy(operational=True, simulator=False)
    name = backend.name
    print(f"Real device: {name}  ({backend.num_qubits} qubits)")
    # Real chips only run their native gates on connected qubits: transpile first.
    pm = generate_preset_pass_manager(backend=backend, optimization_level=1)
    isa = [pm.run(c) for c in circuits]
    job = SamplerV2(mode=backend).run(isa, shots=args.shots)
    job_id = job.job_id()
    print(f"Submitted job {job_id}. Waiting in the device queue (can take minutes to hours)...")
    result = job.result()
    counts = [pub.data.c.get_counts() for pub in result]

out = {"qshield": "hardware-results-v1", "experiment": "chsh", "provider": "IBM Quantum",
       "backend": name, "dry_run": args.dry_run, "shots": args.shots, "job_id": job_id,
       "created": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
       "counts": counts}
(HERE / "qshield_results.json").write_text(json.dumps(out, indent=2))
print("Counts:", counts)
print("Saved qshield_results.json. Import it in QShield.")
'''

RUN_BRAKET = r'''"""
QShield -> Amazon Braket: run the CHSH Bell test on a real quantum computer.

Setup (once):
    pip install amazon-braket-sdk
    Configure AWS credentials (aws configure) with Braket access. QPU tasks are PAID.

Run:
    python run_braket.py --device local                 free: Braket local simulator
    python run_braket.py --device <QPU device ARN>      real QPU (see the Braket console for ARNs)

Output: qshield_results.json  ->  import it in QShield: Research > Real hardware > Run.
"""
import argparse, datetime, json, pathlib

HERE = pathlib.Path(__file__).parent
FILES = sorted((HERE / "circuits").glob("chsh_*_qasm3.qasm"))

ap = argparse.ArgumentParser()
ap.add_argument("--device", default="local", help="'local' or a Braket QPU device ARN")
ap.add_argument("--shots", type=int, default=__SHOTS__)
args = ap.parse_args()

def program_source(path):
    # Keep only standard statements; barriers are layout hints and not needed here.
    return "\n".join(l for l in path.read_text().splitlines()
                     if not l.startswith("//") and not l.startswith("barrier"))

if args.device == "local":
    from braket.devices import LocalSimulator
    device, name = LocalSimulator(), "Braket LocalSimulator (dry run)"
else:
    from braket.aws import AwsDevice
    device = AwsDevice(args.device)
    name = device.name
from braket.ir.openqasm import Program

counts = []
for f in FILES:
    task = device.run(Program(source=program_source(f)), shots=args.shots)
    print(f"{f.name}: task submitted, waiting...")
    counts.append(dict(task.result().measurement_counts))

out = {"qshield": "hardware-results-v1", "experiment": "chsh", "provider": "Amazon Braket",
       "backend": name, "dry_run": args.device == "local", "shots": args.shots,
       "created": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
       "counts": counts}
(HERE / "qshield_results.json").write_text(json.dumps(out, indent=2))
print("Counts:", counts)
print("Saved qshield_results.json. Import it in QShield.")
'''

README = """# QShield real-hardware run kit: CHSH Bell test

This kit runs QShield's four CHSH circuits on a real quantum computer and produces
`qshield_results.json`. Import that file in QShield (Research > Real hardware > Run) to compute S.

  S <= 2   explainable by classical physics
  S >  2   genuine quantum entanglement on that device (maximum 2.828)

## Contents
  circuits/chsh_N_qasm2.qasm   OpenQASM 2.0 (used by IBM / Qiskit)
  circuits/chsh_N_qasm3.qasm   OpenQASM 3.0 (used by Amazon Braket)
  run_ibm.py                   IBM Quantum runner (free plan available)
  run_braket.py                Amazon Braket runner (paid QPU, free local simulator)

## Recommended order
1. Dry run (free, no account):     python run_ibm.py --dry-run
2. Import the dry-run result in QShield. Expect S close to 2.83 (ideal simulator).
3. Real device:                    python run_ibm.py
4. Import the real result. Expect S between 2 and 2.83: real hardware is noisy.

Every circuit file was generated by QShield's own engine and verified by re-running it there.
Provider plans, prices and free-tier limits change. Check them before running on a QPU.
"""


def build_run_package(shots: int = 1000) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for i, c in enumerate(qasm.chsh_circuits(), start=1):
            z.writestr(f"qshield-hardware-kit/circuits/chsh_{i}_qasm2.qasm", qasm.to_qasm(c, 2))
            z.writestr(f"qshield-hardware-kit/circuits/chsh_{i}_qasm3.qasm", qasm.to_qasm(c, 3))
        z.writestr("qshield-hardware-kit/run_ibm.py", RUN_IBM.replace("__SHOTS__", str(shots)))
        z.writestr("qshield-hardware-kit/run_braket.py", RUN_BRAKET.replace("__SHOTS__", str(shots)))
        z.writestr("qshield-hardware-kit/README.md", README)
    return buf.getvalue()
