"""
C2 hardening, Phase 3c: the collusion check over anonymous slots, linked by secret tag inside the
committee MPC (mpc/bcfl_screen.mpc with LINK=1, BN254 field), with AnonLedger on the local chain and
real Groth16 proofs. Synthetic sketches-friendly updates (no training).

Eight clients. 0, 1, 2 collude: they push the same hidden direction every round. Honest clients each
pull their own way (non-IID-like). Client 7 hands the MPC a wrong tag in round 3. Colluder 0
whitewashes after epoch 0 (new account = new tag).

  A  the tag check: honest tags match their chain link commitment; a wrong one is caught
  B  colluders are flagged although their slots change every round, and the MPC's flags equal the
     plaintext collusion rule run on the TRUE identities (which only this test knows)
  C  a new identity is not judged until it has W rounds of history
  D  nothing the MPC reveals links rounds

Needs MP-SPDZ (BCFL_MPSPDZ) and the local chain.   python test_c2_p3c.py
"""
import glob
import os
import shutil
import sys
import types

import numpy as np

if "client.clients" not in sys.modules:
    try:
        import torch  # noqa: F401
    except ImportError:
        stub = types.ModuleType("client.clients")
        stub.Client = object
        sys.modules["client.clients"] = stub

from chainfl import zkstate as Z                                    # noqa: E402
from chainfl.anonsystem import AnonSystem                          # noqa: E402
from chainfl.beacon import BeaconCommittee                         # noqa: E402
from chainfl.chainboard import ChainBoard                          # noqa: E402
from server.aggregation_alg.sketchSecAgg import sketchSecAggAggregator   # noqa: E402

passed = total = 0


def check(name, cond, detail=""):
    global passed, total
    total += 1
    passed += bool(cond)
    print(f"  [{'ok' if cond else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))


N, COLL, W, THR, GROUP = 8, [0, 1, 2], 3, 0.5, 3
ROUNDS = 10
DUMP = "results/c2p3c/dump"
shutil.rmtree(DUMP, ignore_errors=True)
anon = AnonSystem(N, malicious=COLL, out_prefix="results/c2p3c/test", probation=0)
ag = sketchSecAggAggregator(sketch_dim=16, secagg="hardened", reputation=True, seed=11, screening="mpc",
                            collusion_check=True, collusion_window=W, collusion_threshold=THR,
                            collusion_group=GROUP, dump_screening=DUMP)
ag.malicious, ag.attack = list(COLL), "none"
ag.anon, ag.reputation = anon, None
ag.board = ChainBoard(anon)
ag.beacon = BeaconCommittee(ag.board, n=len(anon.committee), t=anon.ledger.threshold())
ag.set_global_model({"w": np.zeros((10, 20)), "b": np.zeros(10)})

rr = np.random.default_rng(21)
D = 210
g = rr.standard_normal(D)
g /= np.linalg.norm(g)
own = {c: rr.standard_normal(D) for c in range(N)}
for c in own:
    own[c] *= 0.9 / np.linalg.norm(own[c])
shared = rr.standard_normal(D)
shared *= 0.9 / np.linalg.norm(shared)
ident = {c: 0 for c in range(N)}             # which account (identity) client c uses
log = []


def models_for(rnd):
    ms = []
    for c in range(N):
        d = g + (shared if c in COLL else own[c]) + 0.15 * rr.standard_normal(D) / np.sqrt(D)
        u = 0.02 * d
        ms.append({"w": ag.reference_model["w"] + u[:200].reshape(10, 20), "b": ag.reference_model["b"] + u[200:]})
    return ms


for r in range(ROUNDS):
    if r == 5:                                # colluder 0 whitewashes: new account, new tag
        anon.rejoin(0)
        ident[0] += 1
    slots = anon.begin_round(r)
    ag.anon_slots = slots
    if r == 3:                                # client 7 gives the MPC a tag its proof does not bind
        s7 = slots.slot_of(7)
        ag.link_cheat = {s7: (Z.collusion_tag(Z.rand_field()), slots.rhos[s7])}
    ag.aggregate(models_for(r))
    ag.link_cheat = None
    anon.end_round(r, slots, ag.last_checks_accepted)
    log.append(dict(rnd=r, order=list(slots.order), coll=list(ag.last_collusion_rejected),
                    link=list(ag.last_link_rejected), ident=dict(ident), sum=ag.last_sum_check,
                    obs=[o["link"] for o in ag.mpc.last_observed_zk]))
    print(f"  round {r}: collusion flags {log[-1]['coll']}, tag mismatch {log[-1]['link']}", flush=True)

# =========================================================================== A
print("\nA. tag check")
check("honest rounds: every slot's MPC tag hash equals its chain link commitment",
      all(not x["link"] for x in log if x["rnd"] != 3))
check("round 3: client 7's wrong tag is caught and it is left out of the round", log[3]["link"] == [7])
check("all 5 committee observers received the same hashes (they attest them)",
      all(all(o == x["obs"][0] for o in x["obs"]) for x in log))

# =========================================================================== B
print("\nB. colluders on anonymous slots, MPC vs the rule on true identities")
dumps = sorted(glob.glob(os.path.join(DUMP, "round_*.npz")))
hist = []                                   # per round: {(client, identity): unit vector} and present set
ref_flags = []
for x, f in zip(log, dumps):
    z = np.load(f)
    V = z["sketches"]                        # per slot, unweighted float sketches
    order = x["order"]
    present = [s for s in range(N) if order[s] not in x["link"]]
    m = np.median(V[present], axis=0)
    U = {}
    for s in present:
        c = V[s] - m
        U[(order[s], x["ident"][order[s]])] = c / (np.linalg.norm(c) + 2 ** -24)
    hist.append(U)
    keys = list(U)
    window = hist[-W:]
    flags = []
    if len(hist) >= W:
        judged = [k for k in keys if all(k in h for h in window)]
        for k in judged:
            partners = 0
            for k2 in judged:
                if k2 == k:
                    continue
                avg = sum(float(h[k] @ h[k2]) for h in window) / W
                partners += avg > THR
            if partners >= GROUP - 1:
                flags.append(k[0])
    ref_flags.append(sorted(flags))
mpc_flags = [sorted(x["coll"]) for x in log]
check("MPC collusion flags = the plaintext rule on true identities, every round", mpc_flags == ref_flags,
      f"MPC {mpc_flags} vs ref {ref_flags}")
check("colluders flagged once the window is full (rounds 2-4), though slots change every round",
      all(set(x["coll"]) == set(COLL) for x in log[2:5]))
check("rounds 5-6: only 1 and 2 have W rounds of history -- a group of 2 < GROUP = 3 is not flagged "
      "(the rule's own behaviour, same as on true identities)", all(not x["coll"] for x in log[5:7]))
check("no honest client is ever flagged", all(set(x["coll"]) <= set(COLL) for x in log))

# =========================================================================== C
print("\nC. a new identity")
check("colluder 0 flagged in rounds 2-4 with its first account", all(0 in x["coll"] for x in log[2:5]))
check("after whitewashing (round 5) its new tag has no history: not judged in rounds 5, 6",
      all(0 not in x["coll"] for x in log[5:7]))
check("... and flagged again from round 7 (W rounds with the new tag)", all(0 in x["coll"] for x in log[7:]))
check("client 7's broken history: not judged until it has W valid rounds again (harmless, it is honest)",
      all(7 not in x["coll"] for x in log))

# =========================================================================== D
print("\nD. what is revealed")
check("the MPC reveals per round only the tag hashes (= the public link commitments) and the verdict "
      "bits; link commitments never repeat across rounds",
      len({h for x in log for h in x["obs"][0]}) == sum(len(x["obs"][0]) for x in log))
check("every kept round passes the sum check", all(x["sum"] is True for x in log if x["rnd"] != 3 or x["sum"]))
print(f"  MPC time per round: mean {ag.mpc.total_seconds / max(ag.mpc.rounds, 1):.1f}s")
ag.mpc.stop()
print(f"\n{passed}/{total} passed")
sys.exit(0 if passed == total else 1)
