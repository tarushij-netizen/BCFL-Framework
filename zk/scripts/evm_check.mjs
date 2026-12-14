// Checks the ceremony's Solidity verifiers on an EVM (in-process ganache, solc 0.8.21 -- the
// compiler the Brownie project uses): every proof in build/proofs/<circuit>.json must be accepted,
// the same proof with a changed public input must be rejected, and the gas of verifyProof is
// reported. Prints one JSON object.
import fs from "fs";
import path from "path";
import solc from "solc";
import ganache from "ganache";
import { ethers } from "ethers";
import * as snarkjs from "snarkjs";
import { fileURLToPath } from "url";

const ZK = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const P = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const circuits = ["join", "upload", "update", "claim"];
const name = c => c[0].toUpperCase() + c.slice(1) + "Verifier";

const sources = {};
for (const c of circuits)
  sources[`${name(c)}.sol`] = { content: fs.readFileSync(path.join(ZK, "..", "chainEnv", "contracts", "c2", "verifiers", `${name(c)}.sol`), "utf8") };
const out = JSON.parse(solc.compile(JSON.stringify({
  language: "Solidity", sources,
  settings: { optimizer: { enabled: true, runs: 200 }, outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } } },
})));
const errors = (out.errors || []).filter(e => e.severity === "error");
if (errors.length) { console.log(JSON.stringify({ ok: false, errors: errors.map(e => e.formattedMessage) })); process.exit(1); }

const provider = new ethers.BrowserProvider(ganache.provider({ logging: { quiet: true }, chain: { hardfork: "shanghai" } }));
const signer = await provider.getSigner(0);
const res = { ok: true, compiler: solc.version(), circuits: {} };
for (const c of circuits) {
  const art = out.contracts[`${name(c)}.sol`][name(c)];
  const f = new ethers.ContractFactory(art.abi, art.evm.bytecode.object, signer);
  const v = await f.deploy();
  await v.waitForDeployment();
  const { proof, publicSignals } = JSON.parse(fs.readFileSync(path.join(ZK, "build", "proofs", `${c}.json`)));
  const [a, b, cc, pub] = JSON.parse("[" + await snarkjs.groth16.exportSolidityCallData(proof, publicSignals) + "]");
  const good = await v.verifyProof(a, b, cc, pub);
  const gas = await v.verifyProof.estimateGas(a, b, cc, pub);
  const bad = [...pub];
  bad[0] = "0x" + ((BigInt(bad[0]) + 1n) % P).toString(16);
  const rejected = !(await v.verifyProof(a, b, cc, bad));
  const deployGas = (await provider.getTransactionReceipt(v.deploymentTransaction().hash)).gasUsed;
  res.circuits[c] = { accepts: good, rejectsChangedInput: rejected, verifyGas: Number(gas), deployGas: Number(deployGas) };
}
console.log(JSON.stringify(res));
process.exit(0);
