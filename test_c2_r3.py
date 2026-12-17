"""
C2 R3: the C1 protocol attacks, with every client running its C1 part in its own process
(chainfl/c1client.py) and every committee member in its own process. One run, one attack per
round: the attackers (clients 0 and 1) or the server misbehave in the way C1's own tests check
in-process (test_phase3.py, test_phase5.py, test_phase4.py), and the same defences must hold when
nobody but the client itself holds its secrets:

  round  attack                     expected
  0      none                       everyone in, sum check passes
  1      sketchlie (clients)        the liars' proofs fail; named before screening; round kept
  2      commitlie (clients)        pass screening with the cover, caught by the upload relation
                                    after acceptance, holders confirm the claim themselves, removed
  3      pairlie (clients)          the pair dispute (DLEQ reveals) names the liars before
                                    screening; the honest partner is not blamed
  4      badshare (clients)         complaints, unanswered: the attackers are left out by VSS
  5      badreveal (clients)        their wrong shares at unmasking are named and skipped
  6      nullspace (clients)        the fresh sketch shows the poison: rejected by screening
  7      wrong_model (server)       one client gets a changed global model: it refuses it itself
  8      fake_accept (server)       sign-flip attackers are rejected by screening, the server puts one
                                    back in the accepted set: holders refuse to reveal
  9      drop_deal (server)         a deal hidden from some clients: their setup check fails
  10     split_accepted (server)    two accepted sets: holders refuse, no privacy breach
  11     forge_complaint (server)   forged complaints do not verify: the victim stays in

Synthetic updates (no training). Needs MP-SPDZ (BCFL_MPSPDZ) and the local chain.
    python test_c2_r3.py
"""
import os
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

from chainfl.anonprocs import ProcessAnonSystem                    # noqa: E402
from chainfl.chainboard import ChainBoard                          # noqa: E402
from mpc.screen_mpc import BN254_R                                 # noqa: E402
from server.aggregation_alg.similarityAgg import _float_keys       # noqa: E402
from server.aggregation_alg.sketchSecAgg import sketchSecAggAggregator   # noqa: E402

passed = total = 0


def check(name, cond, detail=""):
    global passed, total
    total += 1
    passed += bool(cond)
    print(f"  [{'ok' if cond else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))


N, MAL, D = 8, [0, 1], 210
PLAN = [("none", "none", "none"), ("sketchlie", "signflip", "none"), ("commitlie", "signflip", "none"),
        ("pairlie", "signflip", "none"), ("badshare", "none", "none"), ("badreveal", "none", "none"),
        ("nullspace", "signflip", "none"), ("none", "none", "wrong_model"), ("none", "signflip", "fake_accept"),
        ("none", "none", "drop_deal"), ("none", "none", "split_accepted"), ("none", "none", "forge_complaint")]
anon = ProcessAnonSystem(N, malicious=MAL, out_prefix="results/c2r3/test", probation=0, rep_tau=0.0)
ag = sketchSecAggAggregator(sketch_dim=16, secagg="hardened", reputation=True, seed=5, screening="mpc")
ag.malicious, ag.attack = list(MAL), "none"
ag.anon, ag.reputation = anon, None
ag.board = ChainBoard(anon)
ag.beacon = anon.beacon(ag.board)
ag.set_global_model({"w": np.zeros((10, 20)), "b": np.zeros(10)})
ref0 = ag.reference_model
anon.setup_remote(dict(n=N, d=D, t=None, rows=sketchSecAggAggregator._zk_rows(_float_keys(ref0), ref0, D), k=16,
                       prime=BN254_R, beacon_n=5, beacon_t=3, members_t=3, class_check=False, tier_w=anon.tier_w,
                       c1_attack="none", attack="none", attack_scale=5.0, seed=5,
                       mpc_root=os.environ["BCFL_MPSPDZ"], mpc_port=14000, mpc_parties=5),
                  training=None, global_state=ref0)

rr = np.random.default_rng(3)
g = rr.standard_normal(D)
g /= np.linalg.norm(g)


def models_for(signflip):
    ms = []
    for c in range(N):
        u = 0.02 * (g + 0.3 * rr.standard_normal(D) / np.sqrt(D))
        if signflip and c in MAL:
            u = -5.0 * u
        ms.append({"w": ag.reference_model["w"] + u[:200].reshape(10, 20), "b": ag.reference_model["b"] + u[200:]})
    return ms


res = []
for r, (c1a, atk, srv) in enumerate(PLAN):
    anon.set_c1_attack(c1a, atk)
    ag.server_attack = srv
    prev = {k: np.array(v, copy=True) for k, v in ag.reference_model.items()}
    anon.train(r, local_states=models_for(atk == "signflip"))
    slots = anon.begin_round(r)
    ag.anon_slots = slots
    agg = ag.aggregate()
    ag.deliver_global(agg, N)
    anon.end_round(r, slots, list(ag.last_checks_accepted) if ag.last_checks_accepted is not None else None,
                   getattr(ag, "anon_public", None))
    moved = not all(np.array_equal(prev[k], agg[k]) for k in prev)
    x = dict(rnd=r, order=list(slots.order), rejected=list(ag.rejected_last_round), zk=list(ag.last_zk_rejected),
             late=list(ag.last_zk_late), vss=list(ag.last_vss_rejected), bad_reveals=sorted(ag.last_bad_reveals),
             alarms=list(ag.last_alarms), sum=ag.last_sum_check, model_alarms=list(ag.last_model_alarms),
             breach=ag.last_privacy_breach, moved=moved, screen=list(ag.last_screen_rejected))
    res.append(x)
    print(f"  round {r} ({c1a}/{srv}): rejected {x['rejected']} zk {x['zk']} late {x['late']} vss {x['vss']} "
          f"bad reveals {x['bad_reveals']} alarms {len(x['alarms'])} sum {x['sum']} model alarms {x['model_alarms']}",
          flush=True)


def slots_of(x, clients):
    return sorted(x["order"].index(c) for c in clients)


print("\nC1 protocol attacks with every client in its own process")
x = res[0]
check("honest round: nobody rejected, sum check passes, the model moves", not x["rejected"] and x["sum"] is True
      and x["moved"])
x = res[1]
check("sketch lie: the liars' proofs fail, they are named before screening, the round is kept",
      sorted(x["zk"]) == MAL and x["sum"] is True and x["moved"], str(x))
x = res[2]
check("commit lie: caught by the upload relation after acceptance and removed; sum check passes",
      sorted(x["late"]) == MAL and x["sum"] is True and x["moved"], str(x))
x = res[3]
check("pair lie: the pair dispute names the liars before screening, the honest partner is not blamed",
      sorted(x["zk"]) == MAL and x["sum"] is True, str(x))
x = res[4]
check("bad shares, complaints unanswered: the attackers are left out by VSS; sum check passes",
      sorted(x["vss"]) == MAL and x["sum"] is True and x["moved"], str(x))
x = res[5]
check("bad reveals: the attackers' wrong shares are named and skipped; the round is kept",
      x["bad_reveals"] == slots_of(x, MAL) and x["sum"] is True and x["moved"], str(x))
x = res[6]
check("null-space poison: the fresh sketch shows it, the attackers are rejected by screening, sum check passes",
      set(MAL) <= set(x["rejected"]) and x["sum"] is True, str(x))
x = res[7]
check("wrong model: exactly one client refused the changed model it was sent (then took the honest one)",
      len(x["model_alarms"]) == 1 and x["model_alarms"][0] not in MAL, str(x))
x = res[8]
check("fake accept: the holders find a rejected client in the accepted set and refuse; round stopped",
      x["alarms"] and not x["moved"], str(x))
x = res[9]
check("drop deal: the clients that were not shown it refuse at the setup anchor; round stopped",
      x["alarms"] and not x["moved"], str(x))
x = res[10]
check("split accepted set: holders refuse to reveal, no privacy breach",
      x["alarms"] and not x["breach"] and not x["moved"], str(x))
x = res[11]
check("forged complaints do not verify: nobody left out, round kept", not x["vss"] and x["sum"] is True and x["moved"],
      str(x))
check("the server held no client secret in any round", ag._ids["client"] == {} and ag._box_keys is None
      and not getattr(ag, "model_pool", []))
anon.shutdown()
print(f"\n{passed}/{total} passed")
