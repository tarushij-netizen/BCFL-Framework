"""
C2 hardening, Phase 1: the anonymous-reputation circuits (zk/circuits) and their Python mirror
(chainfl/zkstate.py, secure/poseidon.py). No chain and no training here.

  A  Python reference: Poseidon = circomlibjs, Merkle and verdict trees, integer rule
  B  honest clients: every circuit accepts, Python and circuit agree on every value
  C  cheating clients: each attack below must make the circuit unsatisfiable
  D  Groth16: prove + verify each circuit with the ceremony keys; a changed public input or
     proof does not verify; proving time
  E  malicious prover at the R1CS level: a hand-edited witness (wrong division remainder) is
     rejected by the constraints themselves, not only by the witness generator
  F  the Solidity verifiers from the ceremony, on an EVM: accept / reject and gas

Run from the repo root:  python test_c2_p1.py
(BCFL_BENCH=5 python test_c2_p1.py: also proves each circuit 5 times, one at a time, and writes
results/c2eval/proving.csv: constraints, mean / sd proving time, verifier gas)
(needs zk/node_modules, zk/build from zk/scripts/build.sh and the keys from zk/scripts/ceremony.sh)
"""
import json
import os
import random
import subprocess
import sys
import tempfile

from secure.poseidon import P, poseidon
from secure.groth16 import Groth16, ProofError
from chainfl import zkstate as Z

HERE = os.path.dirname(os.path.abspath(__file__))
passed = total = 0


def check(name, cond, detail=""):
    global passed, total
    total += 1
    passed += bool(cond)
    print(f"  [{'ok' if cond else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))


# parameters used by the contract (P2); reputation in units of 1e-6
INIT = 750_000                  # new accounts: 0.75
AGG = dict(tauAgg=600_000, probation=5, thr1=750_000, thr2=900_000)
REWARD = dict(rewardTau=900_000, rt1=950_000, rt2=990_000)
EXIT_TAU = 500_000


# =========================================================================== A
print("A. Python reference")
vec = json.load(open(os.path.join(HERE, "secure", "poseidon_vectors.json")))
check("Poseidon(1..7 inputs) equals circomlibjs on all vectors",
      all(poseidon(*map(int, c["in"])) == int(c["out"]) for c in vec), f"{len(vec)} vectors")

rng = random.Random(7)
r_fl, r_int, worst = 0.75, INIT, 0.0     # float rule = sketchSecAgg.Reputation.update (beta 0.7, penalty 0.5)
for _ in range(60):
    v = rng.random() < 0.7
    r_fl = 0.7 * r_fl + 0.3 if v else 0.5 * r_fl
    r_int = Z.rep_step(r_int, Z.ACCEPTED if v else Z.REJECTED)
    worst = max(worst, abs(r_fl - r_int / Z.SCALE))
check("integer rule tracks the C3 float rule (60 random verdicts)", worst < 1e-5, f"max diff {worst:.2e}")

t = Z.MerkleTree(6)
leaves = [rng.randrange(P) for _ in range(23)]
for x in leaves:
    t.insert(x)
ok = all(Z.merkle_root_from(t.leaf(i), i, t.path(i)) == t.root for i in range(23))
full = leaves + [0] * (64 - 23)
while len(full) > 1:
    full = [poseidon(full[2 * i], full[2 * i + 1]) for i in range(len(full) // 2)]
check("incremental Merkle tree: every path opens to the root, root = full recomputation",
      ok and full[0] == t.root)

vt = Z.VerdictTree({11: Z.ACCEPTED, 5: Z.REJECTED, 900: Z.ACCEPTED})
check("verdict tree lookup: present keys give their verdict, others are absent",
      [vt.lookup(k)[0] for k in (5, 11, 900, 6, 1, 10 ** 70)] == [2, 1, 1, 0, 0, 0])


# =========================================================================== scenario
# 5 accounts. 0, 1 honest; 2 attacker (rejected rounds 3-7); 3 sleeper (honest in epochs 0-2,
# rejected from round 15 on); 4 registers late (round 12) and is on probation until round 17.
members, states = Z.MerkleTree(Z.DM), Z.MerkleTree(Z.DS)
W = [Z.Wallet() for _ in range(5)]
for i, w in enumerate(W):
    w.reg_round = 12 if i == 4 else 0
    w.member_index = members.insert(Z.member_leaf(w.idc, w.reg_round))


def join(w, epoch):
    inp, st = w.join_input(members, epoch, INIT)
    st["index"] = states.insert(inp["newState"])
    w.states[epoch] = st
    return inp


def verdict_of(i, rnd):
    if i == 2:
        return Z.REJECTED if 3 <= rnd <= 7 else Z.ACCEPTED
    if i == 3:
        return Z.REJECTED if rnd >= 15 else Z.ACCEPTED
    if i == 4 and rnd < 17:
        return None                        # on probation: does not upload
    return Z.ACCEPTED


EPOCHS = 5
trees = {}                                 # round -> VerdictTree
for rnd in range(EPOCHS * Z.E):
    vs = {}
    for i, w in enumerate(W):
        if i == 4 and rnd < 12:
            continue
        v = verdict_of(i, rnd)
        if v is not None:
            vs[Z.upload_nullifier(w.sk, rnd)] = v
    trees[rnd] = Z.VerdictTree(vs)

g = Groth16()
join_inputs = {i: join(w, 0) for i, w in enumerate(W) if i != 4}
join_inputs[4] = None
update_inputs = {}
for e in range(EPOCHS):
    if e == 2:                              # account 4 registered at round 12 (epoch 2) joins now
        join_inputs[4] = join(W[4], 2)
    for i, w in enumerate(W):
        if e not in w.states:
            continue
        inp, st = w.update_input(states, e, [trees[e * Z.E + j] for j in range(Z.E)])
        update_inputs[(i, e)] = inp
        st["index"] = states.insert(inp["newState"])
        w.states[e + 1] = st

# =========================================================================== B
print("\nB. honest clients")
ok = all(g.witness_ok("join", inp) for inp in join_inputs.values())
check("join: all 5 accounts (one late, at epoch 2)", ok)
ok = all(g.witness_ok("update", inp) for inp in update_inputs.values())
check(f"update: {len(update_inputs)} epoch updates (honest, attacker, sleeper, late)", ok)
expected = {}
for i, w in enumerate(W):
    r = INIT
    for rnd in range(min(w.states) * Z.E, EPOCHS * Z.E):
        v = verdict_of(i, rnd) if not (i == 4 and rnd < 12) else None
        r = Z.rep_step(r, v or Z.ABSENT)
    expected[i] = r
check("final reputation = rule applied to that account's own verdicts",
      all(W[i].states[EPOCHS]["rep"] == expected[i] for i in range(5)),
      "reps " + ", ".join(f"{W[i].states[EPOCHS]['rep'] / 1e6:.3f}" for i in range(5)))

up_ok = []
for i in (0, 1, 2):
    inp, _ = W[i].upload_input(states, 20, 12345, AGG)
    up_ok.append(g.witness_ok("upload", inp))
check("upload: clients above tauAgg upload in round 20", all(up_ok))
inp, _ = W[4].upload_input(states, 17, 1, AGG)
check("upload: late account right after probation (round 17), aggregated", g.witness_ok("upload", inp)
      and inp["tier"] >= 1, f"tier {inp['tier']}")
inp, _ = W[4].upload_input(states, 16, 1, AGG)
check("upload: late account on probation (round 16) uploads with tier 0 (screened only)",
      g.witness_ok("upload", inp) and inp["tier"] == 0)
inp, _ = W[3].upload_input(states, 20, 1, AGG)
check(f"upload: sleeper below tauAgg (rep {W[3].states[4]['rep'] / 1e6:.3f}) uploads with tier 0, so it can recover",
      g.witness_ok("upload", inp) and inp["tier"] == 0)
cl = W[0].claim_input(states, 0, REWARD, 99)
check("claim: honest account, reward of epoch 0 (states after epochs 0, 1, 2)", g.witness_ok("claim", cl),
      f"tier {cl['tier']}")
ex_inp, _ = W[0].update_input(states, EPOCHS, [Z.VerdictTree({}) for _ in range(Z.E)],
                              exit_tau=EXIT_TAU, is_exit=1, signal=7)
check("exit: honest account leaves with exitOk = 1", ex_inp["exitOk"] == 1 and g.witness_ok("update", ex_inp))


# =========================================================================== C
print("\nC. cheating clients (each must be rejected)")


def bad(name, circuit, inp):
    check(name, not g.witness_ok(circuit, inp))


# 1 hide a rejection: attacker, epoch 0, round 3 (rejected). Give the absence pair just below
#   its own leaf: keyLo < N, keyHi = N  ->  N < keyHi fails.
e, j = 0, 3
inp = json.loads(json.dumps(update_inputs[(2, e)], default=str))
vtree = trees[e * Z.E + j]
N = Z.upload_nullifier(W[2].sk, e * Z.E + j)
i_own = vtree.keys.index(N)
inp["idxLo"][j], inp["keyLo"][j], inp["vLo"][j] = i_own - 1, vtree.keys[i_own - 1], vtree.vals[i_own - 1]
inp["pathLo"][j], inp["pathHi"][j] = vtree.path(i_own - 1), vtree.path(i_own)
inp["keyHi"][j], inp["vHi"][j] = vtree.keys[i_own], vtree.vals[i_own]
r = W[2].states[e]["rep"]
for jj in range(Z.E):
    r = Z.rep_step(r, Z.ABSENT if jj == j else verdict_of(2, e * Z.E + jj))
acc = sum(verdict_of(2, e * Z.E + jj) == Z.ACCEPTED for jj in range(Z.E) if jj != j)
inp["newState"] = Z.state_leaf(W[2].sk, r, e + 1, 0, inp["newSalt"], acc)
bad("hide a rejection by 'proving absence' next to its own leaf", "update", inp)

# 2 claim 'accepted' for a rejected round (change the leaf's verdict -> root mismatch)
inp = json.loads(json.dumps(update_inputs[(2, e)], default=str))
inp["vLo"][j] = 1
bad("relabel a rejected leaf as accepted", "update", inp)

# 3 publish a better new state than the rule gives
inp = dict(update_inputs[(2, 0)])
inp["newState"] = Z.state_leaf(W[2].sk, Z.SCALE, 1, 0, inp["newSalt"], 3)
bad("publish a new state with reputation 1.0", "update", inp)

# 4 skip a whole epoch: update from epoch 1's state while claiming it is epoch 2
inp = dict(update_inputs[(2, 1)])
inp["epoch"] = 2
inp["verdictRoots"] = [trees[2 * Z.E + jj].root for jj in range(Z.E)]
bad("update an old state as if it were the current one", "update", inp)

# 5 upload with last epoch's state (did not apply its verdicts)
inp, _ = W[2].upload_input(states, 20, 1, AGG)
inp["epoch"], inp["round"] = 3, 15
inp["nullifier"] = Z.upload_nullifier(W[2].sk, 15)
bad("upload in epoch 3 with the state of epoch 4 (wrong epoch)", "upload", inp)
st3 = W[2].states[3]
inp, _ = W[2].upload_input(states, 20, 1, AGG)
inp.update(rep=st3["rep"], salt=st3["salt"], acc=st3["acc"], stateIndex=st3["index"], statePath=states.path(st3["index"]))
bad("upload in epoch 4 with a stale (epoch-3) state", "upload", inp)

# 6 reputation gate: sleeper after its rejections (rep < 0.6) claims to be aggregated
rep3 = W[3].states[4]["rep"]
inp, _ = W[3].upload_input(states, 20, 1, AGG)
bad(f"upload below tauAgg claiming tier 1 (sleeper, rep {rep3 / 1e6:.3f})", "upload", dict(inp, tier=1))

# 7 probation
inp, _ = W[4].upload_input(states, 16, 1, AGG)
bad("upload during probation claiming tier 2 (registered round 12, round 16)", "upload", dict(inp, tier=2))

# 8 wrong pseudonym / tier / link commitment
inp, _ = W[0].upload_input(states, 20, 1, AGG)
bad("upload with another round's nullifier", "upload", dict(inp, nullifier=Z.upload_nullifier(W[0].sk, 21)))
bad("upload claiming a higher tier", "upload", dict(inp, tier=inp["tier"] + 1))
bad("upload whose link commitment is not P(8, tag, rho)", "upload", dict(inp, linkCommit=inp["linkCommit"] + 1))

# 9 join
inp = dict(join_inputs[0])
# (initRep itself is a public input the contract fills in; the client controls only newState)
bad("join whose new state holds reputation 1.0 instead of initRep", "join",
    dict(inp, newState=Z.state_leaf(W[0].sk, Z.SCALE, 0, 0, inp["salt"], 0)))
stranger = Z.Wallet()
stranger.reg_round, stranger.member_index = 0, 0
inp, _ = stranger.join_input(members, 0, INIT)
bad("join without being registered", "join", inp)
inp = dict(join_inputs[4])
bad("late account joins claiming regRound 0 (dodging probation)", "join",
    dict(inp, regRound=0, newState=Z.state_leaf(W[4].sk, INIT, 2, 0, inp["salt"], 0)))

# 10 vesting: sleeper claims the reward of epoch 1 (states after epochs 1, 2, 3; it attacked in 3)
cl = W[3].claim_input(states, 1, REWARD, 1)
check("sleeper: reward of epoch 0 vests (honest through epoch 2)",
      g.witness_ok("claim", W[3].claim_input(states, 0, REWARD, 1)))
bad("sleeper: reward of epoch 1 does not vest (rejected in epoch 3)", "claim", cl)
cl = W[2].claim_input(states, 0, REWARD, 1)
bad("attacker: reward of epoch 0 (rejected in epoch 0-1)", "claim", cl)

# 10b work: a claim must report the accepted rounds it actually had, and idle accounts get nothing
cl = W[0].claim_input(states, 0, REWARD, 1)
bad("claim reporting more work than the accepted rounds", "claim", dict(cl, work=cl["work"] + 1))
idle = Z.Wallet()
idle.reg_round = 0
idle.member_index = members.insert(Z.member_leaf(idle.idc, 0))
st_inp, st = idle.join_input(members, 5, Z.SCALE)                # even with reputation 1.0
st["index"] = states.insert(st_inp["newState"])
idle.states[5] = st
for e2 in (5, 6, 7):                                             # three epochs without uploading
    u, st = idle.update_input(states, e2, [Z.VerdictTree({}) for _ in range(Z.E)])
    st["index"] = states.insert(u["newState"])
    idle.states[e2 + 1] = st
cl = idle.claim_input(states, 5, REWARD, 1)
bad("idle account (reputation 1.0, no uploads) claims a reward", "claim", dict(cl, work=0))
bad("idle account claims with work = 1", "claim", dict(cl, work=1))

# 11 exit
ex_bad, _ = W[3].update_input(states, EPOCHS, [Z.VerdictTree({}) for _ in range(Z.E)],
                              exit_tau=EXIT_TAU, is_exit=1, signal=7)
check("sleeper exit gives exitOk = 0 (rep below exitTau, stake kept)",
      ex_bad["exitOk"] == 0 and g.witness_ok("update", ex_bad))
bad("sleeper claims exitOk = 1", "update", dict(ex_bad, exitOk=1))
up = dict(update_inputs[(0, 4)])
bad("normal update with exitOk = 1 (would leak rep >= exitTau)", "update", dict(up, exitOk=1))


# =========================================================================== D
print("\nD. Groth16 with the ceremony keys")
cases = {"join": join_inputs[0], "upload": W[0].upload_input(states, 20, 12345, AGG)[0],
         "update": update_inputs[(2, 0)], "claim": W[0].claim_input(states, 0, REWARD, 99)}
timing = {}
os.makedirs(os.path.join(HERE, "zk", "build", "proofs"), exist_ok=True)
for c, inp in cases.items():
    proof, pub, ms = g.prove(c, inp)
    timing[c] = ms
    json.dump({"proof": proof, "publicSignals": [str(x) for x in pub]},
              open(os.path.join(HERE, "zk", "build", "proofs", f"{c}.json"), "w"))
    check(f"{c}: proof verifies", g.verify(c, proof, pub), f"{ms / 1000:.1f} s to prove")
    pub2 = list(pub)
    pub2[0] = (pub2[0] + 1) % P
    check(f"{c}: same proof with a changed public input fails", not g.verify(c, proof, pub2))
proof, pub, _ = g.prove("upload", cases["upload"])
proof["pi_a"][0] = str((int(proof["pi_a"][0]) + 1))
check("upload: a modified proof fails", not g.verify("upload", proof, pub))
try:
    up = cases["upload"]
    g.prove("upload", dict(up, tier=up["tier"] - 1 if up["tier"] > 1 else 2))
    check("prover refuses a false statement", False)
except ProofError:
    check("prover refuses a false statement", True)


# =========================================================================== E
print("\nE. malicious prover at the R1CS level")
build = os.path.join(HERE, "zk", "build")
with tempfile.TemporaryDirectory() as tmp:
    inp_f, wtns_f, wj = (os.path.join(tmp, x) for x in ("in.json", "w.wtns", "w.json"))
    from secure.groth16 import _jsonable
    json.dump(_jsonable(update_inputs[(2, 0)]), open(inp_f, "w"))     # big numbers as strings
    snark = ["node", os.path.join(HERE, "zk", "node_modules", "snarkjs", "build", "cli.cjs")]
    subprocess.run(snark + ["wtns", "calculate", os.path.join(build, "update_js", "update.wasm"), inp_f, wtns_f],
                   check=True, capture_output=True)
    subprocess.run(snark + ["wtns", "export", "json", wtns_f, wj], check=True, capture_output=True)
    w = [int(x) for x in json.load(open(wj))]
    r1cs_json = os.path.join(build, "update_r1cs.json")
    if not os.path.exists(r1cs_json):
        subprocess.run(snark + ["r1cs", "export", "json", os.path.join(build, "update.r1cs"), r1cs_json],
                       check=True, capture_output=True)
    cons = json.load(open(r1cs_json))["constraints"]
    sym = {}
    for line in open(os.path.join(build, "update.sym")):
        idx, wire, _, name = line.strip().split(",")
        if int(wire) >= 0:
            sym[name] = int(wire)

    def holds(wit):
        ev = lambda lc: sum(int(c) * wit[int(k)] for k, c in lc.items()) % P
        return all(ev(a) * ev(b) % P == ev(c) for a, b, c in cons)

    check("honest witness satisfies all R1CS constraints", holds(w), f"{len(cons)} constraints")
    # round 0 of epoch 0 for the attacker is accepted: r' = floor((7 r + 3e6) / 10).
    # Try remainder + 1 with q' = (num - rem') / 10 in the field: the q range check must fail.
    # (the optimiser substituted rem = num - 10 q, so forging q forges the remainder too; we
    # also set q's bit wires to q' mod 2^21, the best a prover can do)
    q_w = sym["main.step[0].dA.q"]
    num = 7 * W[2].states[0]["rep"] + 3 * Z.SCALE
    rem_forged = (num % 10 + 1) % 10
    q_forged = ((num - rem_forged) * pow(10, -1, P)) % P
    w2 = list(w)
    w2[q_w] = q_forged
    for b in range(21):
        wire = sym.get(f"main.step[0].dA.qr.out[{b}]")          # (some bits were substituted away)
        if wire is not None:
            w2[wire] = (q_forged >> b) & 1
    check("honest q passes, forged q (remainder + 1) breaks the constraints",
          (num - 10 * w[q_w]) % P < 10 and not holds(w2),
          f"forged quotient has {q_forged.bit_length()} bits")

# =========================================================================== F
print("\nF. Solidity verifiers on an EVM (solc 0.8.21, ganache)")
r = subprocess.run(["node", os.path.join(HERE, "zk", "scripts", "evm_check.mjs")], capture_output=True, text=True)
try:
    evm = json.loads(r.stdout.strip().splitlines()[-1])
except Exception:
    evm = {"ok": False, "errors": [r.stderr[-300:]]}
check("all four verifiers compile", evm.get("ok"), evm.get("compiler", "") or str(evm.get("errors")))
for c, v in evm.get("circuits", {}).items():
    check(f"{c}: on-chain verifier accepts the proof, rejects a changed public input",
          v["accepts"] and v["rejectsChangedInput"], f"verifyProof {v['verifyGas']:,} gas, deploy {v['deployGas']:,}")

bench = int(os.environ.get("BCFL_BENCH", "0"))      # C2 evaluation: proving time, one proof at a time
if bench:
    import csv
    import statistics
    out = os.environ.get("BCFL_BENCH_OUT", os.path.join(HERE, "results", "c2eval", "proving.csv"))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    cons = {}
    for c in cases:
        info = subprocess.run(["npx", "snarkjs", "r1cs", "info", os.path.join(HERE, "zk", "build", c + ".r1cs")],
                              cwd=os.path.join(HERE, "zk"), capture_output=True, text=True)
        info = info.stdout + info.stderr
        cons[c] = next((ln.split(":")[-1].strip() for ln in info.splitlines() if "# of Constraints" in ln), "")
    with open(out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["circuit", "constraints", "proofs", "prove_s_mean", "prove_s_sd", "verify_gas"])
        for c, inp in cases.items():
            ts = [g.prove(c, inp)[2] / 1000 for _ in range(bench)]
            w.writerow([c, cons[c], bench, f"{statistics.mean(ts):.2f}",
                        f"{statistics.stdev(ts) if len(ts) > 1 else 0:.2f}",
                        evm.get("circuits", {}).get(c, {}).get("verifyGas", "")])
            print(f"  bench {c}: {statistics.mean(ts):.2f} s over {bench} proofs")
    print(f"  wrote {out}")

print(f"\n{passed}/{total} passed")
print("proving time (s): " + ", ".join(f"{c} {ms / 1000:.1f}" for c, ms in timing.items()))
g.close()
sys.exit(0 if passed == total else 1)
