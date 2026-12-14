"""
Groth16 proofs for the C2 circuits (zk/circuits), through snarkjs in a long-running Node process
(zk/scripts/prove.mjs; keys from the setup ceremony in zk/build/keys).

    g = Groth16()
    proof, public, ms = g.prove("upload", inputs)       # raises ProofError if a constraint fails
    g.verify("upload", proof, public)                    # True / False
    g.witness_ok("update", inputs)                       # True iff all constraints hold
    a, b, c, pub = g.calldata(proof, public)             # arguments of the Solidity verifier
"""
import atexit
import json
import os
import subprocess

_HERE = os.path.dirname(os.path.abspath(__file__))
_ZK = os.path.join(os.path.dirname(_HERE), "zk")


class ProofError(RuntimeError):
    pass


def _jsonable(x):
    if isinstance(x, dict):
        return {k: _jsonable(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [_jsonable(v) for v in x]
    if isinstance(x, int):
        return str(x)
    return x


class Groth16:
    def __init__(self):
        self.proc = subprocess.Popen(["node", os.path.join(_ZK, "scripts", "prove.mjs")], cwd=_ZK,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, text=True, bufsize=1)
        atexit.register(self.close)

    def _call(self, **req):
        self.proc.stdin.write(json.dumps(_jsonable(req)) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError("prover process died")
        return json.loads(line)

    def prove(self, circuit, inputs):
        r = self._call(op="prove", circuit=circuit, input=inputs)
        if not r["ok"]:
            raise ProofError(r["error"])
        return r["proof"], [int(x) for x in r["publicSignals"]], r["ms"]

    def verify(self, circuit, proof, public):
        r = self._call(op="verify", circuit=circuit, proof=proof, publicSignals=[str(x) for x in public])
        return r["ok"] and r["valid"]

    def witness_ok(self, circuit, inputs):
        return self._call(op="witness", circuit=circuit, input=inputs)["ok"]

    def calldata(self, proof, public):
        r = self._call(op="calldata", proof=proof, publicSignals=[str(x) for x in public])
        a, b, c, pub = r["calldata"]
        to_int = lambda v: int(v, 16) if isinstance(v, str) else [to_int(x) for x in v]
        return to_int(a), to_int(b), to_int(c), to_int(pub)

    def close(self):
        if self.proc and self.proc.poll() is None:
            self.proc.stdin.close()
            self.proc.wait(timeout=10)
