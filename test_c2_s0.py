"""
C2 committee upgrade, Step 0: a member checks the share it received before the round closes.

Each client splits its collusion tag and rho into one additive share per committee member and
binds a Poseidon commitment to every share in its upload proof. Before Step 0 a member only checked
the list of commitments against the chain, not that its own share opens its own commitment: a
client could send one member a wrong share, the mismatch then showed up inside the MPC as that
member's, and the round was void. Now every member posts a share check on chain naming the uploads
whose share is missing or wrong; the client can answer by publishing that one share; an unanswered
complaint drops the client's slot (verdict: rejected) and nobody else is blamed.

  A  the ledger (Anvil only): who may complain and answer, when, and that closeRound waits
  B  the full system (13 processes, MPC; needs BCFL_MPSPDZ):
       round 0  no fault
       round 1  client 4 sends member 2 a wrong share and does not answer: slot dropped, round kept
       round 2  client 5 sends member 2 a wrong share and answers: slot kept
       round 3  member 3 complains about a good share: the client answers, slot kept
       round 4  client 6 sends member 2 nothing and answers; member 4 posts no share check
       round 5  member 2 changes a share it got right: the round is void (it is the member's fault)

    python test_c2_s0.py            # A and B
    python test_c2_s0.py --ledger   # A only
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

from chainfl import sharecheck as SC                                 # noqa: E402
from chainfl import zkstate as Z                                     # noqa: E402
from chainfl.anonledger import (AnonClient, ChainView, close_round, connect, deploy,    # noqa: E402
                                send, submit_uploads)
from chainfl.anonsystem import round_key_hash                        # noqa: E402
from chainfl.c2agent import additive_shares                          # noqa: E402
# imported before the chain is connected, as in test_c2_p4.py: with torch installed, the training
# client loads the brownie project itself, which it cannot do once connect() has loaded it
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


# =========================================================================== A
def part_a():
    print("A. the ledger")
    connect()
    from brownie import accounts, chain
    server, relayer = accounts[0], accounts[1]
    committee = [accounts.add() for _ in range(5)]
    regs = [accounts.add() for _ in range(3)]
    for a in committee + regs:
        server.transfer(a, "1 ether", silent=True)
    WIN = 20                 # long enough that the reverts in between (mined on some setups) stay inside it
    L = deploy(server, committee, threshold=3, share_window=WIN)
    view = ChainView(L)
    C = [AnonClient(L, view) for _ in range(3)]
    for c, a in zip(C, regs):
        c.register(a)
        c.join(relayer)
    addr = [str(m.address) for m in committee]
    check("shareWindow set at deployment", int(L.shareWindow()) == WIN)

    def round_uploads(r):
        out = []
        for c in C:
            from secure.channel import KeyPair
            from secure.signing import Identity
            ident, box = Identity(), KeyPair()
            tag, rho = Z.rand_field(), Z.rand_field()
            tsh, rsh = additive_shares(tag, 5), additive_shares(rho, 5)
            salts = [Z.rand_field() for _ in range(5)]
            cms = [SC.share_commit(t, r_, s) for t, r_, s in zip(tsh, rsh, salts)]
            kh = round_key_hash(r, ident.pk, box.pk, cms)
            e, _ = c.upload_entry(r, kh)
            out.append(dict(entry=e, nul=int(e[4]), tsh=tsh, rsh=rsh, salts=salts, cms=cms, sig=ident.pk, box=box.pk))
        submit_uploads(L, server, r, [u["entry"] for u in out])
        view.sync()
        return out

    def answer(u, q):
        return SC.encode_answer(u["tsh"][q], u["rsh"][q], u["salts"][q], u["sig"], u["box"], u["cms"])

    # ---- round 0: complaint answered
    r = 0
    U = round_uploads(r)
    reverts(lambda: L.postShareCheck(r, [], {"from": regs[0], "silent": True}), "only committee",
            "a non-member cannot post a share check")
    reverts(lambda: L.postShareCheck(r, [12345], {"from": committee[0], "silent": True}), "no such upload",
            "a complaint about an upload that is not on chain is refused")
    send(L.postShareCheck, r, [U[0]["nul"]], sender=committee[0])
    for m in committee[1:4]:
        send(L.postShareCheck, r, [], sender=m)
    reverts(lambda: L.postShareCheck(r, [], {"from": committee[0], "silent": True}), "already checked",
            "one share check per member per round")
    reverts(lambda: L.answerShareComplaint(r, U[0]["nul"], addr[1], answer(U[0], 1), {"from": relayer, "silent": True}),
            "no such complaint", "an answer to a complaint nobody made is refused")
    reverts(lambda: L.closeRound(r, {"from": server, "silent": True}), "share window open",
            "closeRound right after a complaint (and with member 5's check missing) reverts")
    send(L.answerShareComplaint, r, U[0]["nul"], addr[0], answer(U[0], 0), sender=relayer)
    send(L.answerShareComplaint, r, U[0]["nul"], addr[0], b"\x00" * 200, sender=relayer)   # junk from anyone
    t0 = time.time()
    close_round(L, server, r)
    check("close_round waits for the window, then closes", bool(L.roundClosed(r)) and time.time() - t0 >= 1,
          f"waited {time.time() - t0:.1f}s")
    reverts(lambda: L.answerShareComplaint(r, U[0]["nul"], addr[0], answer(U[0], 0), {"from": relayer, "silent": True}),
            "round closed", "no answers after the round closed")
    reverts(lambda: L.postShareCheck(r, [], {"from": committee[4], "silent": True}), "not the open round",
            "no share checks after the round closed")
    view.sync()
    faulted, answers = SC.resolve(view, r, addr)
    u = U[0]
    check("a valid answer resolves the complaint (junk answers are ignored)",
          faulted == {} and answers == {(u["nul"], 0): (u["tsh"][0], u["rsh"][0], u["salts"][0])})

    # ---- round 1: complaints without valid answers
    r = 1
    U = round_uploads(r)
    send(L.postShareCheck, r, [U[0]["nul"], U[1]["nul"], U[2]["nul"]], sender=committee[1])
    for m in committee[2:]:
        send(L.postShareCheck, r, [], sender=m)
    wrong = dict(U[1], tsh=[(x + 1) % Z.P for x in U[1]["tsh"]])
    send(L.answerShareComplaint, r, U[1]["nul"], addr[1], answer(wrong, 1), sender=relayer)      # does not open
    other = dict(U[2], cms=U[1]["cms"])
    send(L.answerShareComplaint, r, U[2]["nul"], addr[1], answer(other, 1), sender=relayer)      # wrong round keys
    close_round(L, server, r)
    view.sync()
    faulted, answers = SC.resolve(view, r, addr)
    check("no answer, a share that does not open, and an answer with other round keys all leave the "
          "complaint open: the client's fault", faulted == {U[0]["nul"]: {1}, U[1]["nul"]: {1}, U[2]["nul"]: {1}}
          and answers == {}, str(faulted))

    # ---- round 2: every member checked, no complaint -> no wait
    r = 2
    U = round_uploads(r)
    for m in committee:
        send(L.postShareCheck, r, [], sender=m)
    check("all 5 checks in, no complaint: the round may close at once", int(L.closeAllowedAt(r)) == 0)
    send(L.closeRound, r, sender=server)
    check("... and closes without waiting", bool(L.roundClosed(r)))

    # ---- round 3: a member that never checks only delays the close by the window
    r = 3
    U = round_uploads(r)
    for m in committee[:4]:
        send(L.postShareCheck, r, [], sender=m)
    allowed = int(L.closeAllowedAt(r))
    check("4 of 5 checks: the close waits shareWindow after the last upload",
          allowed > 0 and allowed <= chain.time() + WIN + 1, f"{allowed - chain.time()}s from now")
    close_round(L, server, r)
    check("... then closes", bool(L.roundClosed(r)))


# =========================================================================== B
def part_b():
    print("\nB. the full system (13 processes, MPC)")
    N, W, ROUNDS = 8, 3, 6
    anon = ProcessAnonSystem(N, malicious=(), out_prefix="results/c2s0/test", probation=0, base_port=15300)
    ag = sketchSecAggAggregator(sketch_dim=16, secagg="hardened", reputation=True, seed=11, screening="mpc",
                                collusion_check=True, collusion_window=W, collusion_threshold=0.5, collusion_group=3)
    ag.malicious, ag.attack = [], "none"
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
    rr = np.random.default_rng(5)
    g = rr.standard_normal(210)
    g /= np.linalg.norm(g)

    def models():
        out = []
        for _ in range(N):
            u = 0.02 * (g + 0.15 * rr.standard_normal(210) / np.sqrt(210))
            out.append({"w": ref["w"] + u[:200].reshape(10, 20), "b": ref["b"] + u[200:]})
        return out

    faults = {1: ("client", 4, "bad_share_silent"), 2: ("client", 5, "bad_share"), 3: ("member", 3, "false_complaint"),
              4: ("client", 6, "no_share"), 5: ("corrupt", 2, None)}
    log = []
    for r in range(ROUNDS):
        f = faults.get(r)
        if f and f[0] == "client":
            anon.cheat(f[1], r, f[2])
        elif f and f[0] == "member":
            anon.members[f[1] - 1].call("share_fault", rnd=r, kind=f[2])
        elif f and f[0] == "corrupt":
            anon.corrupt_member(f[1], r)
        if r == 4:
            anon.members[3].call("share_fault", rnd=r, kind="no_check")
        anon.train(r, local_states=models())
        t0 = time.time()
        slots = anon.begin_round(r)
        ag.anon_slots = slots
        agg = ag.aggregate()
        ag.deliver_global(agg, N)
        acc = list(ag.last_checks_accepted) if ag.last_checks_accepted is not None else None
        anon.end_round(r, slots, acc, getattr(ag, "anon_public", None))
        anon.view.sync()
        vt = anon.view.vtrees[r]
        verdict = {c: vt.lookup(slots.nullifiers[slots.slot_of(c)])[0] for c in range(N)}
        whys = [x.get("why") for x in anon.member_reports.get(r, [])]
        log.append(dict(rnd=r, slots=slots, acc=acc, dropped=list(getattr(ag, "last_share_dropped", [])),
                        link_rej=list(getattr(ag, "last_link_rejected", []) or []),
                        alarms=list(getattr(ag, "last_alarms", []) or []), verdict=verdict, why=whys, void=vt.root == Z.VerdictTree({}).root,
                        complaints=dict(anon.share_reports.get(r, {})), secs=time.time() - t0))
        print(f"  round {r}: complaints {log[-1]['complaints']}, void {log[-1]['void']}, "
              f"rejected {[c for c, v in verdict.items() if v == Z.REJECTED]}, {log[-1]['secs']:.0f}s", flush=True)

    A_, R_ = Z.ACCEPTED, Z.REJECTED
    nul = lambda x, c: x["slots"].nullifiers[x["slots"].slot_of(c)]      # noqa: E731
    x0, x1, x2, x3, x4, x5 = log
    def follows(x):                      # the members' verdicts = the screening's accepted set
        return x["acc"] is not None and all(x["verdict"][c] == (A_ if x["slots"].slot_of(c) in set(x["acc"]) else R_)
                                            for c in range(N))
    check("round 0: every member posts its share check, no complaint, verdicts = the screening's",
          all(v == [] for v in x0["complaints"].values()) and len(x0["complaints"]) == 5 and follows(x0) and not x0["void"])
    check("round 1: member 2 complains about client 4's share (and only that one)",
          x1["complaints"][2] == [nul(x1, 4)] and all(x1["complaints"][m] == [] for m in (1, 3, 4, 5)))
    check("round 1: client 4 did not answer: its slot is dropped and rejected, the round is kept",
          x1["dropped"] == [x1["slots"].slot_of(4)] and x1["verdict"][4] == R_ and follows(x1) and not x1["void"])
    check("round 1: no member blamed: every posting member's verdicts came through (no 'changed a share')",
          all(w is None for w in x1["why"]), str(x1["why"]))
    check("round 2: client 5's wrong share is complained about, it answers, its slot is kept "
          "(judged by the screening like any other)",
          x2["complaints"][2] == [nul(x2, 5)] and x2["dropped"] == [] and x2["slots"].slot_of(5) not in x2["link_rej"]
          and follows(x2) and not x2["void"])
    check("round 3: member 3's false complaint is answered by the client: slot kept, round kept",
          len(x3["complaints"][3]) == 1 and x3["dropped"] == [] and follows(x3) and not x3["void"])
    check("round 4: the share client 6 never sent member 2 is complained about and answered, slot accepted",
          x4["complaints"][2] == [nul(x4, 6)] and x4["dropped"] == [] and x4["slots"].slot_of(6) not in x4["link_rej"] and follows(x4)
          and not x4["void"])
    check("round 4: member 4 posted no share check; the round still closed (after the window) and is kept",
          x4["complaints"][4] is None and not x4["void"])
    check("round 5: member 2 changes a share it received correctly: no complaint, the round is void and "
          "member 2 is named", x5["void"] and all(v == [] for v in x5["complaints"].values())
          and any("member 2 input a tag share" in a for a in x5["alarms"]), str(x5["alarms"])[:120])
    for fn in ("shutdown", "close", "stop"):
        if hasattr(anon, fn):
            getattr(anon, fn)()
            break


if __name__ == "__main__":
    part_a()
    if "--ledger" not in sys.argv:
        if not os.environ.get("BCFL_MPSPDZ"):
            sys.exit("part B needs BCFL_MPSPDZ (or run with --ledger)")
        part_b()
    print(f"\n{passed}/{total} checks passed")
    sys.exit(0 if passed == total else 1)
