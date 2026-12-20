"""
C2 committee upgrade, Step 1: member stake, penalty and standby replacement.

Every committee member and every standby deposits a stake. A seat is replaced only when
`threshold` members vote for the same (round, target, reason), never by the server:
  reason 1  the member changed a share in the MPC (its share commitment on chain shows it):
            the whole stake is cut
  reason 2  it missed a deadline or crashed (no proof, it may be the network): offlineFee is cut
The next standby takes the seat and committeeVersion goes up.

  A  the ledger (Anvil only)
  B  the full system (15 processes: 8 clients, 5 members, 2 standbys; MPC; needs BCFL_MPSPDZ):
       rounds 0-2  colluders 0, 1, 2 (same direction); flagged once the window is full
       round 3     member 2 changes a share: the round is void, the members vote it out (reason 1),
                   standby 6 takes seat 2, the MPC restarts with the new committee and rebuilds the
                   collusion history from the 4 old members' backup shares
       round 4     the new committee runs a normal round; the colluders are still flagged
       round 5     member 4's process is killed before the round (a crash): the round is void, the
                   members vote it out (reason 2), standby 7 takes seat 4; member 1 changes its
                   backup share before the restart
       rounds 6-8  normal rounds; the wrong share is caught, so the history starts over and the
                   colluders are flagged again once W rounds have passed

    python test_c2_s1.py            # A and B
    python test_c2_s1.py --ledger   # A only
"""
import os
import sys
import time
import types

import numpy as np

if "client.clients" not in sys.modules:
    try:
        import torch  # noqa: F401
    except ImportError:
        stub = types.ModuleType("client.clients")
        stub.Client = object
        sys.modules["client.clients"] = stub

from chainfl import zkstate as Z                                     # noqa: E402
from chainfl.anonledger import MEMBER_STAKE, OFFLINE_FEE, connect, deploy, send   # noqa: E402
# imported before the chain is connected (see test_c2_s0.py)
from chainfl.anonprocs import ProcessAnonSystem                     # noqa: E402
from chainfl.chainboard import ChainBoard                            # noqa: E402
from mpc.screen_mpc import BN254_R                                   # noqa: E402
from server.aggregation_alg.similarityAgg import _float_keys         # noqa: E402
from server.aggregation_alg.sketchSecAgg import sketchSecAggAggregator   # noqa: E402

passed = total = 0


def check(name, cond, detail=""):
    global passed, total
    total += 1
    passed += bool(cond)
    print(f"  [{'ok' if cond else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))


def reverts(fn, reason, name):
    try:
        fn()
        check(name, False, "did not revert")
    except Exception as e:
        msg = str(e)
        check(name, reason in msg, "" if reason in msg else msg.splitlines()[0][:90])


def part_a():
    print("A. the ledger: seats, stake, standby")
    connect()
    from brownie import accounts
    server = accounts[0]
    committee = [accounts.add() for _ in range(5)]
    spare = [accounts.add() for _ in range(3)]
    outsider = accounts.add()
    for a in committee + spare + [outsider]:
        server.transfer(a, "5 ether", silent=True)
    L = deploy(server, committee, threshold=3)
    addr = [str(m.address) for m in committee]
    check("stake and offline fee set at deployment",
          int(L.memberStake()) == MEMBER_STAKE and int(L.offlineFee()) == OFFLINE_FEE)

    for m in committee:
        send(L.depositStake, sender=m, value=MEMBER_STAKE)
    check("every member deposited its stake", all(int(L.stakeOf(a)) == MEMBER_STAKE for a in addr))
    reverts(lambda: send(L.depositStake, sender=outsider, value=MEMBER_STAKE), "not member or standby",
            "an outsider cannot deposit as a member")
    reverts(lambda: send(L.joinStandby, sender=spare[0], value=MEMBER_STAKE // 2), "stake too small",
            "a standby needs the full stake")
    send(L.joinStandby, sender=spare[0], value=MEMBER_STAKE)
    send(L.joinStandby, sender=spare[1], value=MEMBER_STAKE)
    reverts(lambda: send(L.joinStandby, sender=committee[0], value=MEMBER_STAKE), "already in",
            "a seated member cannot also be a standby")
    check("two standbys in the queue, the first one next", str(L.nextStandby()) == str(spare[0].address))

    # ---- votes
    reverts(lambda: send(L.voteReplace, 3, addr[1], 1, sender=outsider), "only committee",
            "an outsider cannot vote")
    reverts(lambda: send(L.voteReplace, 3, addr[1], 1, sender=server), "only committee",
            "the server cannot vote")
    reverts(lambda: send(L.voteReplace, 3, addr[1], 1, sender=committee[1]), "bad target",
            "a member cannot vote on itself")
    reverts(lambda: send(L.voteReplace, 3, addr[1], 3, sender=committee[0]), "bad reason",
            "only reasons 1 and 2")
    send(L.voteReplace, 3, addr[1], 1, sender=committee[0])
    reverts(lambda: send(L.voteReplace, 3, addr[1], 1, sender=committee[0]), "already voted",
            "one vote per member")
    send(L.voteReplace, 3, addr[1], 1, sender=committee[3])
    check("two votes change nothing (an honest member cannot be removed by a minority)",
          bool(L.isMember(addr[1])) and int(L.committeeVersion()) == 0 and int(L.stakeOf(addr[1])) == MEMBER_STAKE)
    send(L.voteReplace, 3, addr[1], 2, sender=committee[4])
    check("a vote with another reason does not add up with them", bool(L.isMember(addr[1])))
    tx = send(L.voteReplace, 3, addr[1], 1, sender=committee[2])
    ev = tx.events["SeatChanged"]
    check("the third vote replaces it: seat 1 goes to the first standby, version 1",
          not L.isMember(addr[1]) and L.isMember(spare[0].address) and str(L.committee(1)) == str(spare[0].address)
          and int(L.committeeVersion()) == 1 and int(ev["seat"]) == 1, str(dict(ev)))
    check("reason 1 (changed share) cuts the whole stake",
          int(L.stakeOf(addr[1])) == 0 and int(ev["cut"]) == MEMBER_STAKE and int(L.slashedTotal()) == MEMBER_STAKE)
    check("the committee size stays 5", int(L.committeeSize()) == 5 and len(L.committeeList()) == 5)
    reverts(lambda: send(L.postShareCheck, 4, [], sender=committee[1]), "only committee",
            "the removed member can no longer act as a member")
    reverts(lambda: send(L.voteReplace, 3, addr[1], 1, sender=committee[4]), "bad target",
            "a vote for a removed member is refused")

    # ---- the vote of the old committee version does not carry over
    send(L.voteReplace, 5, addr[2], 2, sender=committee[0])
    send(L.voteReplace, 5, addr[2], 2, sender=committee[3])
    new = spare[0]
    tx = send(L.voteReplace, 5, addr[2], 2, sender=new)
    ev = tx.events["SeatChanged"]
    check("the new member votes; reason 2 (offline) cuts only the fee, seat 2 to the second standby",
          not L.isMember(addr[2]) and L.isMember(spare[1].address) and int(ev["cut"]) == OFFLINE_FEE
          and int(L.stakeOf(addr[2])) == MEMBER_STAKE - OFFLINE_FEE and int(L.committeeVersion()) == 2)
    bal = committee[2].balance()
    send(L.withdrawStake, sender=committee[2])
    check("the removed member takes back what is left", committee[2].balance() > bal and int(L.stakeOf(addr[2])) == 0)
    reverts(lambda: send(L.withdrawStake, sender=committee[0]), "seated", "a seated member cannot withdraw")

    # ---- no standby left
    check("no standby left", str(L.nextStandby()) == "0x" + "0" * 40)
    for v in (committee[0], committee[3]):
        send(L.voteReplace, 7, addr[4], 2, sender=v)
    reverts(lambda: send(L.voteReplace, 7, addr[4], 2, sender=new), "no standby",
            "without a standby the seat cannot change (the member stays)")
    check("... and the member is still seated", bool(L.isMember(addr[4])))

    # ---- a standby that leaves the queue is skipped
    send(L.joinStandby, sender=spare[2], value=MEMBER_STAKE)
    send(L.joinStandby, sender=outsider, value=MEMBER_STAKE)
    send(L.withdrawStake, sender=spare[2])
    check("a standby that withdrew leaves the queue", str(L.nextStandby()) == str(outsider.address))
    tx = send(L.voteReplace, 8, addr[4], 2, sender=committee[0])
    send(L.voteReplace, 8, addr[4], 2, sender=committee[3])
    tx = send(L.voteReplace, 8, addr[4], 2, sender=new)
    check("... and the next one is seated", bool(L.isMember(outsider.address)) and not L.isMember(spare[2].address))
    gas = {"depositStake": None, "voteReplace (no change)": None, "voteReplace (seat change)": tx.gas_used}
    print(f"  gas: voteReplace with a seat change {tx.gas_used:,}")
    return gas


def part_b():
    print("\nB. the full system (15 processes, MPC)")
    N, COLL, W, ROUNDS = 8, [0, 1, 2], 3, 9
    anon = ProcessAnonSystem(N, malicious=COLL, out_prefix="results/c2s1/test", probation=0, base_port=15400,
                             standby=2)
    ag = sketchSecAggAggregator(sketch_dim=16, secagg="hardened", reputation=True, seed=11, screening="mpc",
                                collusion_check=True, collusion_window=W, collusion_threshold=0.5, collusion_group=3)
    ag.malicious, ag.attack = list(COLL), "none"
    ag.anon, ag.reputation = anon, None
    ag.board = ChainBoard(anon)
    ag.beacon = anon.beacon(ag.board)
    ag.set_global_model({"w": np.zeros((10, 20)), "b": np.zeros(10)})
    ref = ag.reference_model
    rows = sketchSecAggAggregator._zk_rows(_float_keys(ref), ref, 210)
    anon.setup_remote(dict(n=N, d=210, t=None, rows=rows, k=16, prime=BN254_R, beacon_n=5, beacon_t=3, members_t=3,
                           class_check=False, tier_w=anon.tier_w, c1_attack="none", attack="none", seed=11,
                           mpc_root=os.environ["BCFL_MPSPDZ"], mpc_port=14000, mpc_parties=5),
                      training=None, global_state=ref)
    L = anon.ledger
    rr = np.random.default_rng(21)
    D = 210
    g = rr.standard_normal(D)
    g /= np.linalg.norm(g)
    own = {c: rr.standard_normal(D) for c in range(N)}
    for c in own:
        own[c] *= 0.9 / np.linalg.norm(own[c])
    shared = rr.standard_normal(D)
    shared *= 0.9 / np.linalg.norm(shared)

    def models():
        out = []
        for c in range(N):
            u = 0.02 * (g + (shared if c in COLL else own[c]) + 0.15 * rr.standard_normal(D) / np.sqrt(D))
            out.append({"w": ag.reference_model["w"] + u[:200].reshape(10, 20), "b": ag.reference_model["b"] + u[200:]})
        return out

    addr0 = [str(p.hello["address"]) for p in anon.members]
    sb = [str(p.hello["address"]) for p in anon.standbys]
    check("2 standbys queued on chain with their stake, 5 seated members staked",
          str(L.nextStandby()) == sb[0] and all(int(L.stakeOf(a)) == MEMBER_STAKE for a in addr0 + sb))
    log = []
    for r in range(ROUNDS):
        if r == 5:
            anon.kill_member(4)
            anon.members[0].call("corrupt_backup")
        anon.train(r, local_states=models())
        t0 = time.time()
        slots = anon.begin_round(r)
        if r == 3:                                   # member 2 changes the share of an honest client's slot
            anon.members[1].call("corrupt", rnd=r, slot=next(s for s, c in enumerate(slots.order) if c not in COLL))
        ag.anon_slots = slots
        agg = ag.aggregate()
        ag.deliver_global(agg, N)
        acc = list(ag.last_checks_accepted) if ag.last_checks_accepted is not None else None
        anon.end_round(r, slots, acc, getattr(ag, "anon_public", None))
        anon.view.sync()
        vt = anon.view.vtrees[r]
        log.append(dict(rnd=r, slots=slots, acc=acc, coll=list(ag.last_collusion_rejected) if acc is not None else None,
                        alarms=list(ag.last_alarms or []), void=vt.root == Z.VerdictTree({}).root,
                        version=int(L.committeeVersion()), seats=[p.index for p in anon.members],
                        checks=int(L.shareCheckCount(r)), secs=time.time() - t0))
        print(f"  round {r}: void {log[-1]['void']}, collusion flags {log[-1]['coll']}, seats {log[-1]['seats']}, "
              f"version {log[-1]['version']}, {log[-1]['secs']:.0f}s", flush=True)

    x = log
    verdict_ok = lambda e: e["acc"] is not None and not e["void"]                # noqa: E731
    check("rounds 0-2 run; the colluders are flagged once the window is full (round 2)",
          all(verdict_ok(e) for e in x[:3]) and set(x[2]["coll"]) == set(COLL))
    check("round 3: member 2 changes a share: the round is void and member 2 is named",
          x[3]["void"] and any("member 2 input a tag share" in a for a in x[3]["alarms"]), str(x[3]["alarms"])[:100])
    ch = anon.seat_changes
    check("... the members voted it out (reason 1): seat 2 goes to standby 6, committee version 1",
          len(ch) >= 1 and ch[0][:5] == (3, 2, 2, 6, 1) and x[3]["version"] == 1, str(ch))
    check("... its whole stake is cut", int(L.stakeOf(addr0[1])) == 0)
    check("round 4: the new committee (with member 6) runs a normal round: 5 share checks, verdicts, MPC restarted",
          verdict_ok(x[4]) and x[4]["checks"] == 5 and x[4]["seats"] == [1, 6, 3, 4, 5]
          and getattr(ag.mpc, "restarts", 0) >= 1)
    rs = getattr(anon, "restores", [])
    check("the first restart rebuilt the history from 4 backup shares (seats 1, 3, 4, 5; checked by the 4th)",
          len(rs) >= 2 and rs[1]["kept"] and rs[1]["holders"] == [1, 3, 4, 5], str(rs))
    check("... so the colluders are still flagged right after the seat change (round 4; the share member 2 "
          "changed was an honest client's)", set(x[4]["coll"]) == set(COLL), str(x[4]["coll"]))
    check("round 5: member 4 crashed before the round: the round is void (no MPC, nothing used)",
          x[5]["void"] and x[5]["acc"] is None and any("did not answer" in a for a in x[5]["alarms"]), str(x[5]["alarms"]))
    check("... the members voted it out (reason 2): seat 4 goes to standby 7, committee version 2",
          len(ch) >= 2 and ch[1][:5] == (5, 4, 4, 7, 2) and x[5]["version"] == 2, str(ch))
    check("... only the offline fee is cut", int(L.stakeOf(addr0[3])) == MEMBER_STAKE - OFFLINE_FEE)
    check("rounds 6-8 run with the committee [1, 6, 3, 7, 5]",
          all(verdict_ok(e) and e["seats"] == [1, 6, 3, 7, 5] for e in x[6:]))
    check("the second restart: member 1's changed backup share is caught by the check share, the history "
          "is not used", len(rs) >= 3 and rs[2]["holders"] == [1, 2, 3, 5] and not rs[2]["kept"], str(rs))
    check("... the history started over: the colluders are flagged again once W rounds have passed (round 8), "
          "not before", set(x[8]["coll"]) == set(COLL) and all(not e["coll"] for e in x[6:8]),
          str([e["coll"] for e in x[6:]]))
    check("no honest client is ever flagged",
          all(e["coll"] is None or set(e["coll"]) <= set(COLL) for e in x))
    print(f"  MPC time per round (with the history backup): mean {ag.mpc.total_seconds / max(1, ag.mpc.rounds):.1f}s")
    g_ = anon.gas.get("voteReplace", [])
    print(f"  gas: voteReplace mean {sum(g_) // max(1, len(g_)):,} ({len(g_)} votes)")
    anon.shutdown()


if __name__ == "__main__":
    part_a()
    if "--ledger" not in sys.argv:
        if not os.environ.get("BCFL_MPSPDZ"):
            sys.exit("part B needs BCFL_MPSPDZ (or run with --ledger)")
        part_b()
    print(f"\n{passed}/{total} passed")
    sys.exit(0 if passed == total else 1)
