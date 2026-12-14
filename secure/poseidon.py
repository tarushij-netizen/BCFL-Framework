"""
Poseidon over the BN254 scalar field, identical to circomlib's Poseidon(n) (circom circuits) and
circomlibjs (the Solidity Poseidon contracts are generated from the same constants).

Parameters (Grassi et al., eprint 2019/458): x^5 S-box, 8 full rounds, partial rounds per
width t = n + 1 as in circomlib; round constants C and MDS matrices M for t = 2..8 are copied
from circomlibjs (poseidon_constants.json, hex converted to decimal). Checked against
circomlibjs outputs in poseidon_vectors.json (test_c2_p1.py).
"""
import json
import os

P = 21888242871839275222246405745257275088548364400416034343698204186575808495617
_N_ROUNDS_F = 8
_N_ROUNDS_P = [56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68]

_here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(_here, "poseidon_constants.json")) as f:
    _raw = json.load(f)
_C = {int(t): [int(x) for x in v] for t, v in _raw["C"].items()}
_M = {int(t): [[int(x) for x in row] for row in v] for t, v in _raw["M"].items()}


def poseidon(*inputs):
    """Poseidon hash of 1..7 field elements (ints), returns an int in [0, P)."""
    n = len(inputs)
    if not 1 <= n <= 7:
        raise ValueError("poseidon supports 1..7 inputs here")
    t = n + 1
    C, M = _C[t], _M[t]
    n_p = _N_ROUNDS_P[t - 2]
    half = _N_ROUNDS_F // 2
    state = [0] + [int(x) % P for x in inputs]
    for r in range(_N_ROUNDS_F + n_p):
        state = [(a + C[r * t + i]) % P for i, a in enumerate(state)]
        if r < half or r >= half + n_p:
            state = [pow(a, 5, P) for a in state]
        else:
            state[0] = pow(state[0], 5, P)
        state = [sum(M[i][j] * state[j] for j in range(t)) % P for i in range(t)]
    return state[0]
