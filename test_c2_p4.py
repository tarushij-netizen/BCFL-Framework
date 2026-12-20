"""
C2 hardening, Phase 4: every client and every committee member is its own OS process
(chainfl/c2agent.py, driven by chainfl/anonprocs.py). The clients' secrets, states, tags and rho
stay in their processes; each member runs its own MPC party (private input: the tag/rho shares it
got straight from the clients) and its own observer, and posts the verdict root from its own
account, computed from its own MPC outputs and the chain. The collusion check over anonymous slots
is linked by secret tag inside the MPC (BN254 field), with AnonLedger on the local chain and real
Groth16 proofs. Synthetic sketch-friendly updates (no training).

Eight clients. 0, 1, 2 collude: they push the same hidden direction every round. Honest clients each
pull their own way (non-IID-like). Client 7 secret-shares a wrong tag in round 3. Colluder 0
whitewashes after epoch 0 (new account = new tag). Member 2 changes a share in round 9.

  A  the tag check: honest tags match their chain link commitment; a wrong one is caught
  B  colluders are flagged although their slots change every round, and the MPC's flags equal the
     plaintext collusion rule run on the TRUE identities (which only this test knows)
  C  a new identity is not judged until it has W rounds of history
  D  nothing the MPC reveals links rounds
  E  separation: who holds what, and the members' own verdicts
  E1 the clients run their C1 part themselves: deals, masked uploads, ZK commitments and proofs,
     MPC inputs, share reveals and the model check (the server never gets an update)
  E2 the members check the MPC's public inputs themselves (board vs chain anchors, the proofs);
     a coordinator that drops a valid slot gets a void round
  E3 the members' signing keys, beacon dealers and attestations are in the member processes; a
     dealer that withholds its reveal is rebuilt from the others' shares
  F  a member that changes a client's share voids the round (no reputation moves)

Needs MP-SPDZ (BCFL_MPSPDZ) and the local chain.   python test_c2_p4.py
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
from chainfl.anonprocs import ProcessAnonSystem                   # noqa: E402
from chainfl.chainboard import ChainBoard                          # noqa: E402
from server.aggregation_alg.sketchSecAgg import sketchSecAggAggregator   # noqa: E402

passed = total = 0


def check(name, cond, detail=""):
    global passed, total
    total += 1
    passed += bool(cond)
    print(f"  [{'ok' if cond else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))


N, COLL, W, THR, GROUP = 8, [0, 1, 2], 3, 0.5, 3
RULE = os.environ.get("BCFL_P4_RULE", "pairs")     # group: the group collusion rule (THR 0.45)
if RULE == "group":
    THR = 0.45
ROUNDS = int(os.environ.get("BCFL_P4_ROUNDS", "10"))   # 25: also the claims and payouts (G2)
DUMP = "results/c2p4/dump"
VIEW = "results/c2p4/view"
shutil.rmtree(VIEW, ignore_errors=True)
BAD_MEMBER, BAD_ROUND = 2, 9
LIE_ROUND, LIE_CLIENT = 6, 5            # the coordinator marks honest client 5's valid slot invalid
WITHHOLD_ROUND, WITHHOLD_MEMBER = 4, 3  # a beacon dealer withholds its reveal: the others rebuild it
shutil.rmtree(DUMP, ignore_errors=True)
anon = ProcessAnonSystem(N, malicious=COLL, out_prefix="results/c2p4/test", probation=0)
ag = sketchSecAggAggregator(sketch_dim=16, secagg="hardened", reputation=True, seed=11, screening="mpc",
                            collusion_check=True, collusion_window=W, collusion_threshold=THR,
                            collusion_group=GROUP, collusion_rule=RULE, dump_screening=DUMP,
                            screen_excl_flagged=os.environ.get("BCFL_SXF") == "1")
ag.malicious, ag.attack = list(COLL), "none"
ag.anon, ag.reputation = anon, None
ag.board = ChainBoard(anon)
ag.beacon = anon.beacon(ag.board)                    # every dealer in its own member process
ag.set_global_model({"w": np.zeros((10, 20)), "b": np.zeros(10)})

# R3: every client runs its C1 part itself. The synthetic models below stand in for local
# training: each client process gets its own model and nothing else leaves the test for it.
from mpc.screen_mpc import BN254_R                                  # noqa: E402
from server.aggregation_alg.similarityAgg import _float_keys        # noqa: E402
_ref = ag.reference_model
_rows = sketchSecAggAggregator._zk_rows(_float_keys(_ref), _ref, 210)
anon.setup_remote(dict(n=N, d=210, t=None, rows=_rows, k=16, prime=BN254_R, beacon_n=5, beacon_t=3, members_t=3,
                       class_check=False, tier_w=anon.tier_w, c1_attack="none", attack="none", seed=11,
                       mpc_root=os.environ["BCFL_MPSPDZ"], mpc_port=14000, mpc_parties=5),
                  training=None, global_state=_ref)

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
model_alarms = []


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
    if r == 3:                                # client 7 shares a tag its upload proof does not bind
        anon.cheat(7, 3, "bad_tag")
    if r == WITHHOLD_ROUND:
        anon.beacon_fault(WITHHOLD_MEMBER, "withhold", r)
    if r == BAD_ROUND:                        # member 2 inputs a changed tag share for slot 0
        anon.corrupt_member(BAD_MEMBER, BAD_ROUND)
    reps_before = [anon.rep_of(c) for c in range(N)]
    anon.train(r, local_states=models_for(r))            # each client process holds its own model
    slots = anon.begin_round(r)
    ag.anon_slots = slots
    ag.c2_lie_valid = {r: slots.slot_of(LIE_CLIENT)} if r == LIE_ROUND else {}
    agg = ag.aggregate()                                  # the server gets no model at all
    ag.deliver_global(agg, N)                             # every client checks the model itself
    model_alarms.append(list(ag.last_model_alarms))
    acc = list(ag.last_checks_accepted) if ag.last_checks_accepted is not None else None
    anon.end_round(r, slots, acc, getattr(ag, "anon_public", None))
    anon.dump_view(r, slots, ag.mpc, VIEW, ag)
    if r == BAD_ROUND:                        # reputations right after that epoch's update
        reps_after_bad = [int(round(anon.rep_of(c) * Z.SCALE)) for c in range(N)]
    anon.view.sync()
    vt = anon.view.vtrees[r]
    log.append(dict(rnd=r, order=list(slots.order), coll=list(ag.last_collusion_rejected),
                    link=list(ag.last_link_rejected), ident=dict(ident), sum=ag.last_sum_check,
                    obs=[o["link"] for o in ag.mpc.last_observed_zk], acc=acc, nuls=list(slots.nullifiers),
                    vt=vt, seed=bytes(ag.last_sketch_seed), aborted=list(ag.last_alarms) if acc is None else None, reps=reps_before))
    print(f"  round {r}: collusion flags {log[-1]['coll']}, tag mismatch {log[-1]['link']}", flush=True)

# =========================================================================== A
print("\nA. tag check")
check("honest rounds: every slot's MPC tag hash equals its chain link commitment",
      all(not x["link"] for x in log[:BAD_ROUND] if x["rnd"] != 3))
check("round 3: client 7's wrong tag is caught and it is left out of the round", log[3]["link"] == [7])
check("all 5 committee observers received the same hashes (they attest them)",
      all(all(o == x["obs"][0] for o in x["obs"]) for x in log))

# =========================================================================== B
print("\nB. colluders on anonymous slots, MPC vs the rule on true identities")
dumps = sorted(glob.glob(os.path.join(DUMP, "round_*.npz")))
hist = []                                   # per round: {(client, identity): unit vector} and present set
ref_flags = []
for x, f in zip(log[:BAD_ROUND], dumps):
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
        av = {(a, b): sum(float(h[a] @ h[b]) for h in window) / W for a in judged for b in judged if a != b}
        if RULE == "group":
            import itertools
            for T in itertools.combinations(judged, GROUP):
                if np.mean([av[a, b] for a, b in itertools.combinations(T, 2)]) > THR:
                    flags += [k[0] for k in T]
            judged = []
            flags = sorted(set(flags))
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
mpc_flags = [sorted(x["coll"]) for x in log[:BAD_ROUND]]
check("MPC collusion flags = the plaintext rule on true identities, every round", mpc_flags == ref_flags,
      f"MPC {mpc_flags} vs ref {ref_flags}")
check("colluders flagged once the window is full (rounds 2-4), though slots change every round",
      all(set(x["coll"]) == set(COLL) for x in log[2:5]))
check("rounds 5-6: only 1 and 2 have W rounds of history -- a group of 2 < GROUP = 3 is not flagged "
      "(the rule's own behaviour, same as on true identities)", all(not x["coll"] for x in log[5:7]))
check("no honest client is ever flagged", all(set(x["coll"]) <= set(COLL) for x in log))
check(f"round {BAD_ROUND}: the changed share also breaks that slot's tag hash (it is the member, not the "
      "client: the share commitment shows it)", len(log[BAD_ROUND]["link"]) == 1)

# =========================================================================== C
print("\nC. a new identity")
check("colluder 0 flagged in rounds 2-4 with its first account", all(0 in x["coll"] for x in log[2:5]))
check("after whitewashing (round 5) its new tag has no history: not judged in rounds 5, 6",
      all(0 not in x["coll"] for x in log[5:7]))
check("... and flagged again from round 7 (W rounds with the new tag)",
      all(0 in x["coll"] for x in log[7:BAD_ROUND]))
check("client 7's broken history: not judged until it has W valid rounds again (harmless, it is honest)",
      all(7 not in x["coll"] for x in log))

# =========================================================================== D
print("\nD. what is revealed")
check("the MPC reveals per round only the tag hashes (= the public link commitments) and the verdict "
      "bits; link commitments never repeat across rounds",
      len({h for x in log for h in x["obs"][0][:len(x["order"])]}) == sum(len(x["order"]) for x in log))
check("every kept round passes the sum check", all(x["sum"] is True for x in log[:BAD_ROUND]))

# =========================================================================== E
print("\nE. separation")
check("the coordinator holds no client secret: no wallets, and the slots carry no tag or rho",
      not hasattr(anon, "wallets") and all(not getattr(x, "tags", None) for x in [ag.anon_slots]))
pids = {pr.pid for pr in anon._procs}
check("13 separate agent processes (8 clients, 5 members), none of them this one",
      len(pids) == 13 and os.getpid() not in pids)
check("each member's MPC party is its own child process (the coordinator started no party)",
      not ag.mpc.procs)
from brownie import web3                                            # noqa: E402
voters = {}
for ev in anon.ledger.events.get_sequence(0, web3.eth.block_number, "VerdictVote"):
    voters.setdefault(int(ev.args.round), set()).add(str(ev.args.member))
maddr = {str(p.hello["address"]) for p in anon.members}
check("verdict roots are posted by the members' own accounts (threshold reached every round)",
      all(len(voters.get(r, ())) >= 3 and voters[r] <= maddr for r in range(ROUNDS)))
ok = True
for x in log[:BAD_ROUND]:
    if x["rnd"] == LIE_ROUND:
        continue
    want = {x["nuls"][s]: (Z.ACCEPTED if s in set(x["acc"]) else Z.REJECTED) for s in range(len(x["nuls"]))}
    got = {n: x["vt"].lookup(n)[0] for n in x["nuls"]}
    ok &= want == got
check("the members' verdicts (from their own MPC outputs + chain) equal the screening's accepted set", ok)

# =========================================================================== E1
print("\nE1. the clients run their C1 part themselves (R3)")
check("the server received no model and no sketch: its upload pool is empty, it holds no client "
      "round key (only the public ones) and no class input",
      not getattr(ag, "model_pool", []) and ag._ids["client"] == {} and not ag.anon_slots.ids
      and ag._q_ints is None and ag._box_keys is None)
check("every round: each client checked the global model against the anchors itself and accepted it",
      all(a_ == [] for a_ in model_alarms))
check("every round: each client's own VSS deal, ZK commitment and upload signature are on the board, "
      "signed with its round key (signatures verify against the keys its upload proof bound)",
      all(len(ag.relay.view("server").entries("secagg_deal", r)) == N and
          len(ag.relay.view("server").entries("zk_commit", r)) == N and
          len(ag.relay.view("server").entries("upload_commit", r)) == N for r in range(ROUNDS)))

# =========================================================================== E2
print("\nE2. the members check the MPC's inputs themselves")
rep = anon.member_reports
honest_rounds = [r for r in range(ROUNDS) if r not in (LIE_ROUND, BAD_ROUND)]
check("in every other round each posting member checked the relayed board against the chain anchors and "
      "verified every qualified slot's proof itself, and agreed with the MPC",
      all(rr["checked"] is not None and not rr["void"] and rr["checked"]["proofs"] == rr["checked"]["qualified"]
          and rr["checked"]["qualified"] > 0 for r in honest_rounds for rr in rep[r]),
      str({r: [(rr["void"], rr["checked"]) for rr in rep[r]][:1] for r in honest_rounds[:2]}))
xl = log[LIE_ROUND]
check(f"round {LIE_ROUND}: the coordinator told the MPC that client {LIE_CLIENT}'s valid proof was invalid; "
      "every member saw that its own check differs and posted the void root",
      all(rr["void"] and (rr["why"] or "").startswith("MPC present bits") for rr in rep[LIE_ROUND])
      and xl["vt"].root == Z.VerdictTree({}).root, str([rr["why"] for rr in rep[LIE_ROUND]][:1]))

# =========================================================================== E3
print("\nE3. the committee's keys and the beacon live in the member processes")
check("the coordinator holds no member signing key and no beacon secret",
      ag._ids["member"] == {} and not hasattr(ag.beacon, "_secret") and not hasattr(ag.beacon, "keys"))
reg = ag.relay.registry.keys["member"]
check("the registry's member keys are the ones each member generated and reported itself",
      reg == {m + 1: p.hello["sign_pk"] for m, p in enumerate(anon.members)})
evs = {name: list(anon.ledger.events.get_sequence(0, web3.eth.block_number, name))
       for name in ("BeaconDeal", "BeaconReveal", "BeaconRecon")}
check("every round: 5 deals on chain, each from a member's own account",
      all(sum(1 for e in evs["BeaconDeal"] if int(e.args.round) == r) == 5 for r in range(ROUNDS))
      and {str(e.args.dealer) for e in evs["BeaconDeal"]} == maddr)
rev_w = {str(e.args.dealer) for e in evs["BeaconReveal"] if int(e.args.round) == WITHHOLD_ROUND}
rec_w = [e for e in evs["BeaconRecon"] if int(e.args.round) == WITHHOLD_ROUND]
wa = anon.members[WITHHOLD_MEMBER - 1].hello["address"]
check(f"round {WITHHOLD_ROUND}: member {WITHHOLD_MEMBER} withheld its reveal; the other members published "
      "their shares of its secret, the seed was rebuilt and the round went on",
      wa not in rev_w and len(rev_w) == 4 and len(rec_w) >= 3 and all(str(e.args.dealer) == wa for e in rec_w)
      and not log[WITHHOLD_ROUND]["vt"].root == Z.VerdictTree({}).root and log[WITHHOLD_ROUND]["sum"] is True)
from chainfl.beacon import seed_from_board                          # noqa: E402
check("the seed each round = the one anyone computes from the board (withheld round included)", all(
    seed_from_board(ag.relay, r, 5, 3) == log[r]["seed"] for r in range(ROUNDS)))
att_ok = True
for r in range(ROUNDS):
    for kind in ("verdict_attest",):
        for a_, k_, v_, sg in ag.relay.base.signed_entries(kind, r):
            att_ok &= isinstance(a_, int) and k_[1] == a_
check("the members' attestations on the board are signed by the members themselves (signatures verify)",
      att_ok and all(len(ag.relay.view("server").entries("verdict_attest", r)) ==
                     len(ag.relay.base.entries("verdict_attest", r)) for r in range(ROUNDS)))

# =========================================================================== F
print("\nF. a member that changes a share")
xb = log[BAD_ROUND]
check(f"round {BAD_ROUND}: member {BAD_MEMBER}'s changed share is caught and the round is discarded",
      bool(xb["aborted"]), str(xb["aborted"]))
check("the members posted a void verdict root (the empty tree): every upload is absent",
      xb["vt"].root == Z.VerdictTree({}).root)
e0 = (BAD_ROUND // Z.E) * Z.E
want, moved = [], 0
for c in range(N):
    rep = int(round(log[e0]["reps"][c] * Z.SCALE))
    for x in log[e0:BAD_ROUND + 1]:
        v = x["vt"].lookup(x["nuls"][x["order"].index(c)])[0]
        rep = Z.rep_step(rep, v)
    want.append(rep)
got = reps_after_bad
check(f"the epoch update counts round {BAD_ROUND} as absent for everyone: each client's new reputation "
      "is its chain verdicts of the other rounds applied to its old one", got == want, f"{got}")
print(f"  MPC time per round: mean {ag.mpc.total_seconds / max(ag.mpc.rounds, 1):.1f}s")
# =========================================================================== G
print("\nG. linkage attacks on this run (c2_linkage.py)")
import c2_linkage                                                   # noqa: E402
views = c2_linkage.load_run(VIEW, DUMP)
L = c2_linkage.analyse(views)
print("  " + ", ".join(f"{k} {v:.3f}" if isinstance(v, float) else f"{k} {v}" for k, v in L.items()))
check("every round's view was written, with the MPC outputs and both colluding members' shares",
      len(views) == ROUNDS and all(v["mpc"] and all(x is not None for x in v["members"].values())
                                   for r_, v in views.items() if r_ != BAD_ROUND or True))
check("the truth in the views matches the slots (client, account)",
      all(views[x["rnd"]]["truth"]["client"] == x["order"] for x in log))
check("plaintext sketches would link more uploads than the chain + MPC view (the reason screening is in the MPC)",
      L["plain_sketch"] > L["chain_mpc"], f"sketches {L['plain_sketch']:.3f} vs chain+MPC {L['chain_mpc']:.3f}")
check("the revealed field values and two members' shares add nothing over tier + decision bits (within 0.1)",
      L["field_values_nn"] <= L["chain_mpc"] + 0.1 and L["members_t1"] <= L["chain_mpc"] + 0.1,
      f"field values {L['field_values_nn']:.3f}, members {L['members_t1']:.3f}, chain+MPC {L['chain_mpc']:.3f}")

summ = anon.finish()                        # results CSVs, then stops the agents and the MPC
if ROUNDS >= 25:                            # epochs 0, 1 vested (claims from round 14), paid at rounds 24, 29
    print("\nG2. rewards")
    print("  " + ", ".join(f"{k} {v}" for k, v in summ.items() if "reward" in k or "claim" in k))
    check("claims were proved by the clients' own processes and relayed", len(anon.proof_ms.get("claim", [])) > 0,
          f"{len(anon.proof_ms.get('claim', []))} claims")
    check("payouts were withdrawn after the claim window", any(k == "withdraw" for k in anon.gas))
    check("the honest clients get the rewards, the colluders (flagged every round) none",
          summ["honest_reward_share"] > 0.99 and summ["attacker_reward_share"] == 0)
check("summary reports per-circuit proof times (as each client measured them) and the C2 wall time per round",
      all(isinstance(summ.get(f"proof_s_mean_{c}"), float) and summ[f"proof_s_mean_{c}"] > 0
          for c in ("join", "upload", "update")) and summ["c2_wall_s_per_round"] > 0,
      ", ".join(f"{k} {v}" for k, v in summ.items() if k.startswith(("proof", "c2_"))))
print(f"\n{passed}/{total} passed")
sys.exit(0 if passed == total else 1)
