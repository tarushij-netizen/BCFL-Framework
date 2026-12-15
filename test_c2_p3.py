"""
C2 hardening, Phase 3b: the hardened C1 round on anonymous slots, with AnonLedger on the local chain
(Anvil through Brownie) and real Groth16 proofs. Synthetic numpy updates (no training).

Six clients; 0 and 1 upload a sign-flipped (poisoned) update. Client 0 whitewashes after epoch 0
(new account, on probation) and then behaves honestly. Plaintext screening, hardened secure
aggregation with VSS, ZK (Phase 5) and server checks (Phase 4).

  A  slots: per-round keys bound on chain, slot order changes every round, nothing per client
  B  verdicts on chain = the round's checks; clients' own reputation = the rule over them
  C  tiers: tier 0 is screened but not aggregated (low reputation, probation)
  D  a round stopped by honest parties (malicious server) is void: nobody's reputation moves
  E  the model still learns; gas and proving time

Run from the repo root:  python test_c2_p3.py
"""
import sys
import types

import numpy as np

# the aggregator's base class imports the training client (torch); not needed here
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


N, BAD = 6, [0, 1]
anon = AnonSystem(N, malicious=BAD, out_prefix="results/c2p3/test", probation=5)
ag = sketchSecAggAggregator(sketch_dim=16, secagg="hardened", reputation=True, probation=5, seed=3)
ag.malicious, ag.attack = list(BAD), "signflip"
ag.anon, ag.reputation = anon, None
ag.board = ChainBoard(anon)
ag.beacon = BeaconCommittee(ag.board, n=len(anon.committee), t=anon.ledger.threshold())
ag.set_global_model({"w": np.zeros((10, 20)), "b": np.zeros(10)})

rr = np.random.default_rng(7)
base_w, base_b = rr.standard_normal((10, 20)), rr.standard_normal(10)
log = []
turned_honest = set()


def models_for(rnd):
    ms = []
    for c in range(N):
        dw = 0.01 * (base_w + 0.3 * rr.standard_normal((10, 20)))
        db = 0.01 * (base_b + 0.3 * rr.standard_normal(10))
        if c in BAD and c not in turned_honest:
            dw, db = -5 * dw, -5 * db
        ms.append({"w": ag.reference_model["w"] + dw, "b": ag.reference_model["b"] + db})
    return ms


def play(rnd, server_attack="none"):
    ag.server_attack = server_attack
    slots = anon.begin_round(rnd)
    ag.anon_slots = slots
    before = np.concatenate([ag.reference_model["w"].ravel(), ag.reference_model["b"]])
    agg = ag.aggregate(models_for(rnd))
    after = np.concatenate([agg["w"].ravel(), agg["b"]])
    step = float(np.dot(after - before, np.concatenate([base_w.ravel(), base_b])))
    acc_slots = ag.last_checks_accepted
    anon.end_round(rnd, slots, acc_slots)
    rec = dict(rnd=rnd, order=list(slots.order), tiers=list(slots.tiers), nul=list(slots.nullifiers),
               sig={s: slots.ids[s].pk for s in slots.ids}, checks=None if acc_slots is None else
               sorted(slots.order[s] for s in acc_slots), excluded=list(ag.last_rep_excluded),
               rejected=list(ag.rejected_last_round), sum=ag.last_sum_check, step=step,
               wallets=list(anon.wallets))
    log.append(rec)
    ag.server_attack = "none"
    return rec


# ---------------------------------------------------------------- epoch 0
for r in range(5):
    play(r)
# client 0 whitewashes: new account (stake), registered at round 5 -> on probation until round 10
anon.rejoin(0)
turned_honest.add(0)
for r in range(5, 10):
    play(r)
void = play(10, server_attack="drop_deal")
for r in range(11, 15):
    play(r)

# =========================================================================== A
print("A. slots and round keys")
check("every round: one upload proof per client recorded on chain",
      all(int(anon.ledger.uploadCount(r)) == N for r in range(15)))
orders = [tuple(x["order"]) for x in log]
check("slot order (sorted by round nullifier) changes from round to round",
      len(set(orders)) >= 12, f"{len(set(orders))} distinct orders in 15 rounds")
keys = [pk for x in log for pk in x["sig"].values()]
nuls = [n for x in log for n in x["nul"]]
check("round signing keys and nullifiers never repeat", len(set(keys)) == len(keys) and len(set(nuls)) == len(nuls))
reg = ag.relay.registry
check("registry: no long-term client key; each round's keys registered per slot",
      reg.keys["client"] == {} and all(set(reg.round_clients[r]) == set(range(N)) for r in range(15)))
authors = {a for r in range(15) for kind in ("secagg_deal", "upload_commit", "zk_commit")
           for a, _, _ in ag.relay.base.entries(kind, r)}
check("clients sign board posts as slot numbers only", authors <= set(range(N)))
check("the server holds no reputation", ag.reputation is None)

# =========================================================================== B
print("\nB. verdicts and the clients' reputation")
check("verdict root final on chain for every round", all(anon.ledger.verdictFinal(r) for r in range(15)))
anon.view.sync()
ok = True
for x in log:
    if x["checks"] is None:
        continue
    for s, (c, nul) in enumerate(zip(x["order"], x["nul"])):
        v, _ = anon.view.vtrees[x["rnd"]].lookup(nul)
        ok &= v == (Z.ACCEPTED if c in x["checks"] else Z.REJECTED)
check("each upload's on-chain verdict = whether its slot passed the round's checks", ok)
ok, reps = True, {}
for c in range(N):
    w = anon.wallets[c]
    first = min(w.w.states) * Z.E
    r_ = anon.params["initRep"]
    for x in log:
        if x["rnd"] < first or x["checks"] is None:
            continue
        r_ = Z.rep_step(r_, Z.ACCEPTED if c in x["checks"] else Z.REJECTED)
    last = max(w.w.states)
    ok &= w.w.states[last]["rep"] == r_ if last * Z.E >= 15 else True
    reps[c] = w.w.states[last]["rep"] / Z.SCALE
check("after 3 epochs each wallet's reputation = the rule over its own verdicts", ok,
      ", ".join(f"{c}: {v:.3f}" for c, v in reps.items()))
check("the attackers were rejected while poisoning (every round, plaintext screening)",
      all(1 not in x["checks"] for x in log if x["checks"] is not None)
      and all(0 not in x["checks"] for x in log[:5]))

# =========================================================================== C
print("\nC. tiers")
tier_of = lambda x, c: x["tiers"][x["order"].index(c)]
check("epoch 0: everyone starts at tier 2 (rep 0.75)", all(tier_of(log[0], c) == 2 for c in range(N)))
check("attacker 1 after epoch 0 (rep ~0.02): tier 0 -- still uploads and is screened, never aggregated",
      all(tier_of(x, 1) == 0 for x in log[5:]))
check("client 0's new account is on probation in rounds 5-9: tier 0 although its update is honest",
      all(tier_of(x, 0) == 0 for x in log[5:10]) and all(0 in x["checks"] and 0 in x["excluded"] for x in log[5:10]))
check("after probation (rounds 11-14) client 0 is aggregated", all(tier_of(x, 0) >= 1 and 0 not in x["rejected"]
                                                                   for x in log[11:]))
check("the abandoned account of client 0 no longer uploads (one upload per client per round)",
      all(int(anon.ledger.uploadCount(r)) == N for r in range(5, 15)))

# =========================================================================== D
print("\nD. void round")
check("round 10: the server hid a deal; clients refused, the round stopped", void["checks"] is None and
      ag.alarm_rounds >= 1)
check("its verdict root is the empty tree (every upload absent)",
      int(anon.ledger.verdictRoot(10)) == Z.VerdictTree({}).root)

# =========================================================================== E
print("\nE. learning and cost")
good = [x for x in log if x["checks"] is not None]
check("every kept round passes the sum check and moves the model the honest way",
      all(x["sum"] is True and x["step"] > 0 for x in good))
summary = anon.finish()
for op, gs in anon.gas.items():
    print(f"  {op:28s} mean {sum(gs) / len(gs):>10,.0f}   n={len(gs)}")
print(f"\n{passed}/{total} passed")
sys.exit(0 if passed == total else 1)
