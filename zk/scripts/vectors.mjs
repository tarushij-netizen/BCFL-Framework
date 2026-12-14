// Poseidon test vectors from circomlibjs, for the Python port (secure/poseidon.py).
import { buildPoseidon } from "circomlibjs";
const p = await buildPoseidon();
const cases = [[1], [1, 2], [0, 0, 0], [3, 7, 11, 13], [1, 2, 3, 4, 5],
               [5, 123456789n, 42], [3, 9, 1000000, 4, 0, 77], [2n ** 250n, 1, 2], [3, 1, 2, 3, 4, 5, 6]];
const out = cases.map(c => ({ in: c.map(String), out: p.F.toString(p(c)) }));
console.log(JSON.stringify(out));
