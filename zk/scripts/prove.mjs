// Groth16 prover/verifier service for secure/groth16.py.
// stdin: JSON lines {"op": "prove"|"verify"|"witness", "circuit": name, "input": {...}, ...}
// stdout: one JSON line per request. Keeps keys in memory between requests.
import * as snarkjs from "snarkjs";
import fs from "fs";
import path from "path";
import readline from "readline";
import { fileURLToPath } from "url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "build");
const vkeys = {};
const vk = c => (vkeys[c] ??= JSON.parse(fs.readFileSync(path.join(ROOT, "keys", `${c}_vkey.json`))));
const wasm = c => path.join(ROOT, `${c}_js`, `${c}.wasm`);
const zkey = c => path.join(ROOT, "keys", `${c}.zkey`);

const rl = readline.createInterface({ input: process.stdin });
for await (const line of rl) {
  if (!line.trim()) continue;
  const req = JSON.parse(line);
  let res;
  try {
    const t0 = performance.now();
    if (req.op === "prove") {
      const { proof, publicSignals } = await snarkjs.groth16.fullProve(req.input, wasm(req.circuit), zkey(req.circuit));
      res = { ok: true, proof, publicSignals, ms: performance.now() - t0 };
    } else if (req.op === "verify") {
      const ok = await snarkjs.groth16.verify(vk(req.circuit), req.publicSignals, req.proof);
      res = { ok: true, valid: ok, ms: performance.now() - t0 };
    } else if (req.op === "witness") {
      // witness only: fails if any constraint of the circuit is violated
      const out = { type: "mem" };
      await snarkjs.wtns.calculate(req.input, wasm(req.circuit), out);
      res = { ok: true, ms: performance.now() - t0 };
    } else if (req.op === "calldata") {
      const cd = await snarkjs.groth16.exportSolidityCallData(req.proof, req.publicSignals);
      res = { ok: true, calldata: JSON.parse("[" + cd + "]") };
    } else {
      res = { ok: false, error: "unknown op" };
    }
  } catch (e) {
    res = { ok: false, error: String(e && e.message ? e.message : e).split("\n")[0] };
  }
  process.stdout.write(JSON.stringify(res) + "\n");
}
process.exit(0);
