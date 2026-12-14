"""
C2 hardening, Phase 2: AnonLedger.sol on the local chain (Anvil through Brownie), driven by real
Groth16 proofs from the Phase 1 circuits. No training: verdicts are scripted.

Six clients, 25 rounds (5 epochs of E = 5):
  0, 1, 2  honest (2 exits after epoch 4 with its stake back)
  3        attacker: rejected in rounds 2-4
  4        sleeper: honest until round 15, rejected from then on
  5        registers late (round 6): probation until round 11
Committee: 5 members, threshold 3; members 3 and 4 are malicious in round 2 (they vote a root
that accepts the attacker).

  A  deployment and registration          D  epoch updates and exits
  B  joins                                 E  rewards: vesting claims, payouts, rollover
  C  rounds: uploads and verdict roots     F  gas per operation

Run from the repo root:  python test_c2_p2.py      (needs zk/node_modules and zk/build, Phase 1)
"""
import sys

from eth_hash.auto import keccak

from chainfl import zkstate as Z
from chainfl.anonledger import (PARAMS, AnonClient, ChainView, close_round, connect, deploy,
                                post_verdicts, submit_uploads, verdict_root)
from secure.groth16 import ProofError

proj = connect()
from brownie import accounts, web3  # noqa: E402

passed = total = 0
gas = {}


def check(name, cond, detail=""):
    global passed, total
    total += 1
    passed += bool(cond)
    print(f"  [{'ok' if cond else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))


def reverts(fn, reason, name):
    """The call must revert with `reason` in its message."""
    try:
        fn()
        check(name, False, "did not revert")
    except Exception as e:
        msg = str(e)
        check(name, reason in msg, "" if reason in msg else msg.splitlines()[0][:90])


def unprovable(fn, name):
    """The client cannot even build the proof (the statement is false)."""
    try:
        fn()
        check(name, False, "proof was produced")
    except (ProofError, KeyError) as e:
        check(name, True, type(e).__name__)


def note_gas(op, g):
    gas.setdefault(op, []).append(int(g))


server, relayer = accounts[0], accounts[1]
committee = [accounts.add() for _ in range(5)]
regs = [accounts.add() for _ in range(6)]
payouts = [accounts.add() for _ in range(8)]
for a in committee + regs:
    server.transfer(a, "1 ether", silent=True)

# =========================================================================== A
print("A. deployment and registration")
reverts(lambda: deploy(server, committee, threshold=2), "threshold must be a majority",
        "threshold 2 of 5 is refused (not a majority)")
ledger = deploy(server, committee, threshold=3)
check("AnonLedger deployed with 4 verifiers, committee 5, threshold 3",
      ledger.threshold() == 3 and ledger.committeeSize() == 5)
view = ChainView(ledger)
C = [AnonClient(ledger, view) for _ in range(6)]
for i in range(5):
    C[i].register(regs[i])
    note_gas("register", C[i].last_gas)
view.sync()
check("5 accounts registered at round 0; member tree mirror = on-chain root",
      view.members.root == ledger.memberRoot() and all(c.w.reg_round == 0 for c in C[:5]))
reverts(lambda: ledger.register(C[0].w.idc, {"from": regs[0], "value": PARAMS["stake"], "silent": True}), "already registered",
        "same identity cannot register twice")
reverts(lambda: ledger.register(Z.rand_field(), {"from": regs[0], "value": PARAMS["stake"] // 2, "silent": True}), "wrong stake",
        "registration without the full stake")
check("stakes held by the contract", ledger.stakesHeld() == 5 * PARAMS["stake"])

# =========================================================================== B
print("\nB. joins")
for i in range(5):
    C[i].join(relayer)
    note_gas("join", C[i].last_gas)
check("5 joins at epoch 0; state tree mirror = on-chain root", view.states.root == ledger.stateRoot())
w = C[0].w
inp, _ = w.join_input(view.members, 0, PARAMS["initRep"])
a, b, c = C[0]._prove("join", inp)
reverts(lambda: ledger.join(a, b, c, inp["memberRoot"], inp["joinNullifier"], inp["newState"], {"from": relayer, "silent": True}),
        "already joined", "second join of the same account (join nullifier)")
reverts(lambda: ledger.join(a, b, c, 12345, inp["joinNullifier"] + 1, inp["newState"], {"from": relayer, "silent": True}),
        "unknown member root", "join against a member root the chain never had")
ghost = AnonClient(ledger, view)
ghost.w.reg_round, ghost.w.member_index = 0, 0
unprovable(lambda: ghost.join(relayer), "an unregistered secret cannot produce a join proof")
reverts(lambda: ledger.join(a, b, c, inp["memberRoot"], Z.join_nullifier(Z.rand_field()), inp["newState"],
                            {"from": relayer, "silent": True}), "invalid join proof", "proof reused with another nullifier")

# =========================================================================== C
print("\nC. rounds: uploads and verdict roots")
ledger.fund(0, {"from": server, "value": "1 ether", "silent": True})
ledger.fund(1, {"from": server, "value": "1 ether", "silent": True})


def verdict(i, r):
    if i == 3 and 2 <= r <= 4:
        return Z.REJECTED
    if i == 4 and r >= 15:
        return Z.REJECTED
    return Z.ACCEPTED


def uhash(r, i):
    return keccak(f"masked upload of client {i} in round {r}".encode())


EPOCHS = 5
round_checks = {}
for r in range(EPOCHS * Z.E):
    if r == 6:
        C[5].register(regs[5])
        C[5].join(relayer)
        round_checks["late"] = (C[5].w.reg_round, int(ledger.currentEpoch()))
    entries, who = [], {}
    for i, cl in enumerate(C):
        if not cl.can_upload(r):
            continue
        if r == 8 and i == 5:
            unprovable(lambda: cl.upload_entry(r, uhash(r, i)), "late account during probation (round 8)")
        if r == 5 and i == 3:
            unprovable(lambda: cl.upload_entry(r, uhash(r, i)), "attacker below tauAgg after epoch 0 (round 5)")
        if r == 20 and i == 4:
            unprovable(lambda: cl.upload_entry(r, uhash(r, i)), "sleeper below tauAgg after epoch 3 (round 20)")
        try:
            e, _ = cl.upload_entry(r, uhash(r, i))
        except ProofError:
            continue                                   # not eligible (probation or reputation)
        entries.append(e)
        who[e[4]] = i
    if r == 1:
        e0 = entries[0]
        reverts(lambda: ledger.submitUploads(r, [e0], {"from": relayer, "silent": True}), "only server", "only the server relays uploads")
        bad_tier = e0[:7] + (e0[7] % 3 + 1,)
        reverts(lambda: ledger.submitUploads(r, [bad_tier], {"from": server, "silent": True}), "invalid upload proof",
                "upload with a changed tier")
        swapped = e0[:5] + (uhash(r, 99),) + e0[6:]
        reverts(lambda: ledger.submitUploads(r, [swapped], {"from": server, "silent": True}), "invalid upload proof",
                "proof moved to another upload (signal binding)")
        reverts(lambda: ledger.submitUploads(r + 1, [e0], {"from": server, "silent": True}), "not the open round",
                "upload submitted for a future round")
    g = submit_uploads(ledger, server, r, entries)
    note_gas("submitUploads (per upload)", g / max(1, len(entries)))
    if r == 1:
        reverts(lambda: ledger.submitUploads(r, [entries[0]], {"from": server, "silent": True}), "nullifier used this round",
                "same nullifier twice in a round")
        reverts(lambda: ledger.postVerdictRoot(r, 5, b"", {"from": committee[0], "silent": True}), "round open",
                "verdict root before the round is closed")
    note_gas("closeRound", close_round(ledger, server, r).gas_used)
    if r == 1:
        reverts(lambda: ledger.submitUploads(r, [entries[0]], {"from": server, "silent": True}), "not the open round",
                "no uploads after the round is closed")
    view.sync()
    honest = {n: verdict(i, r) for n, i in who.items()}
    if r == 2:
        lie = {n: Z.ACCEPTED for n in honest}                 # members 3, 4 accept the attacker
        for m in committee[3:]:
            post_verdicts(ledger, view, m, r, lie)
        check("2 malicious members (same fake root) cannot finalise round 2", not ledger.verdictFinal(r))
        reverts(lambda: ledger.postVerdictRoot(r, 7, b"\x01" * len(honest), {"from": server, "silent": True}), "only committee",
                "the server cannot post verdicts")
        reverts(lambda: ledger.postVerdictRoot(r, 7, b"\x01", {"from": committee[0], "silent": True}), "one verdict per upload",
                "verdict list must cover every upload")
        reverts(lambda: post_verdicts(ledger, view, committee[3], r, honest), "already voted",
                "a member votes once per round")
    for m in committee[:3]:
        tx = post_verdicts(ledger, view, m, r, honest)
        note_gas("postVerdictRoot", tx.gas_used)
    if r == 2:
        view.sync()
        check("round 2 final with the honest root (3 of 5); clients use the honest list",
              ledger.verdictRoot(r) == verdict_root(view, r, honest)[0]
              and view.vtrees[r].lookup(Z.upload_nullifier(C[3].w.sk, 2))[0] == Z.REJECTED)
    if r == 3:
        reverts(lambda: ledger.update([0, 0], [[0, 0], [0, 0]], [0, 0], 1, 0, 1, 1, {"from": relayer, "silent": True}),
                "epoch not final", "update of an epoch that is not final")
    if r % Z.E == Z.E - 1:                                     # end of epoch: everyone updates
        ep = r // Z.E
        for i, cl in enumerate(C):
            if ep in cl.w.states:
                cl.update(ep, relayer)
                note_gas("update", cl.last_gas)
        view.sync()

check(f"25 rounds, {sum(int(ledger.uploadCount(r)) for r in range(25))} uploads accepted on chain, all final",
      all(ledger.verdictFinal(r) for r in range(25)))
check("late account: regRound 6, joined at epoch 1", round_checks["late"] == (6, 1))
check("state tree mirror = on-chain root after all updates", view.states.root == ledger.stateRoot())
reps = [cl.w.states[max(cl.w.states)]["rep"] for cl in C]
exp = []
for i in range(6):                     # the rule, with the eligibility the circuits enforce
    rr = PARAMS["initRep"]
    for ep in range(EPOCHS):
        start = rr
        for r in range(ep * Z.E, (ep + 1) * Z.E):
            if i == 5 and r < 6 + PARAMS["probation"]:
                continue
            if start < PARAMS["tauAgg"]:
                continue
            rr = Z.rep_step(rr, verdict(i, r))
    exp.append(rr)
check("each client's state = rule applied to its own on-chain verdicts", reps == exp,
      "reps " + ", ".join(f"{x / 1e6:.3f}" for x in reps))

# =========================================================================== D
print("\nD. epoch updates and exits")
cl = C[0]
inp, _ = cl._update_input(0)
a, b, c = cl._prove("update", inp)
reverts(lambda: ledger.update(a, b, c, inp["stateRoot"], 0, inp["stateNullifier"], inp["newState"], {"from": relayer, "silent": True}),
        "state already spent", "second update of the same epoch (state nullifier)")
st3 = C[3]
stale = dict(st3.w.states)
st3.w.states = {k: v for k, v in stale.items() if k <= 1}            # pretend it skipped epoch 1's update
unprovable(lambda: st3.upload_entry(10, uhash(10, 3)), "account that skipped an update cannot upload next epoch")
st3.w.states = stale
for r in range(25, 30):                                            # epoch 5: empty rounds, to move time
    close_round(ledger, server, r)
    for m in committee[:3]:
        post_verdicts(ledger, view, m, r, {})
bal = payouts[0].balance()
tx = C[2].exit(EPOCHS, payouts[0], relayer)
note_gas("exit", tx.gas_used)
check("honest client exits after epoch 5: stake returned to a fresh address",
      tx.events["Exited"]["refunded"] and payouts[0].balance() - bal == PARAMS["stake"])
reverts(lambda: C[2].update(EPOCHS, relayer), "state already spent", "no update after exit (state spent)")
pool_before = int(ledger.pool(ledger.currentEpoch()))
tx = C[4].exit(EPOCHS, payouts[1], relayer)
check("sleeper exits with rep < exitTau: no refund, stake goes to the pool",
      not tx.events["Exited"]["refunded"] and payouts[1].balance() == 0
      and int(ledger.pool(ledger.currentEpoch())) - pool_before == PARAMS["stake"])
check("stakes held: 6 registered, 2 exited", ledger.stakesHeld() == 4 * PARAMS["stake"])

# =========================================================================== E
print("\nE. rewards")
# Claims are checked against the current epoch, so this part runs on a second ledger where time
# is moved one round at a time (claim windows are 2 epochs wide).
L2 = deploy(server, committee, threshold=3)
v2 = ChainView(L2)
K = [AnonClient(L2, v2) for _ in range(5)]                    # 0, 1 honest, 2 sleeper, 3 attacker, 4 idle
for i, k in enumerate(K):
    k.register(regs[i])
    k.join(relayer)
L2.fund(0, {"from": server, "value": "1 ether", "silent": True})


def kverdict(i, r):
    if i == 2 and r >= 15:
        return Z.REJECTED
    if i == 3 and r <= 2:
        return Z.REJECTED
    return Z.ACCEPTED


def play_round(r):
    ents, who2 = [], {}
    for i, k in enumerate(K):
        if i == 4 or not k.can_upload(r):
            continue
        try:
            e, _ = k.upload_entry(r, uhash(r, i))
        except ProofError:
            continue                                   # below tauAgg
        ents.append(e)
        who2[e[4]] = i
    submit_uploads(L2, server, r, ents)
    close_round(L2, server, r)
    v2.sync()
    for m in committee[:3]:
        post_verdicts(L2, v2, m, r, {n: kverdict(i, r) for n, i in who2.items()})
    if r % Z.E == Z.E - 1:
        for k in K:
            if r // Z.E in k.w.states:
                k.update(r // Z.E, relayer)


for r in range(10):
    play_round(r)
reverts(lambda: L2.claim([0, 0], [[0, 0], [0, 0]], [0, 0], L2.stateRoot(), 0, 1, 1, 1, payouts[2], {"from": relayer, "silent": True}),
        "still vesting", "claim of epoch 0 at epoch 2 (still vesting)")
for r in range(10, 15):
    play_round(r)
claims0 = {}
for i in (0, 1, 2):
    tx, cn = K[i].claim(0, payouts[2 + i], relayer)
    note_gas("claim", tx.gas_used)
    claims0[i] = (cn, int(tx.events["Claimed"]["weight"]))
check("epoch 0 rewards vest for honest clients and the sleeper (honest through epoch 2)", len(claims0) == 3,
      "weights " + ", ".join(str(w_) for _, w_ in claims0.values()))
unprovable(lambda: K[3].claim(0, payouts[5], relayer), "attacker (rejected in epoch 0) cannot claim epoch 0")
unprovable(lambda: K[4].claim(0, payouts[6], relayer), "idle account (never uploaded) cannot claim")
reverts(lambda: K[0].claim(0, payouts[2], relayer), "already claimed", "second claim of the same epoch")
reverts(lambda: L2.claim([0, 0], [[0, 0], [0, 0]], [0, 0], L2.stateRoot(), 1, 1, 1, 1, payouts[7], {"from": relayer, "silent": True}),
        "still vesting", "epoch 1 claim before epoch 4")
for r in range(15, 20):
    play_round(r)
tx, _ = K[1].claim(1, payouts[7], relayer)
check("honest claim of epoch 1 at epoch 4", tx.events["Claimed"]["work"] == 5)
unprovable(lambda: K[2].claim(1, payouts[5], relayer), "sleeper's epoch 1 reward does not vest (attacked in epoch 3)")
reverts(lambda: L2.withdraw(0, claims0[0][0], {"from": relayer, "silent": True}), "claim window still open",
        "payout before the claim window closes")
for r in range(20, 25):
    play_round(r)
before = {i: payouts[2 + i].balance() for i in claims0}
for i, (cn, _) in claims0.items():
    tx = L2.withdraw(0, cn, {"from": relayer, "silent": True})
    note_gas("withdraw", tx.gas_used)
tw = sum(w_ for _, w_ in claims0.values())
got = {i: payouts[2 + i].balance() - before[i] for i in claims0}
check("payouts = pool * weight / total weight, to the bound addresses (relayer paid the gas)",
      all(got[i] == 10 ** 18 * claims0[i][1] // tw for i in claims0), ", ".join(f"{g_ / 1e18:.4f}" for g_ in got.values()))
reverts(lambda: L2.withdraw(0, claims0[0][0], {"from": relayer, "silent": True}), "already withdrawn", "second payout of a claim")
reverts(lambda: L2.rollover(0, {"from": relayer, "silent": True}), "withdraw window still open", "rollover before the withdraw window ends")
for r in range(25, 35):
    close_round(L2, server, r)
tx = L2.rollover(0, {"from": relayer, "silent": True})
check("rollover moves the unpaid remainder (rounding) to the current pool",
      int(tx.events["RolledOver"]["amount"]) == 10 ** 18 - sum(got.values()))

# =========================================================================== C1 board
print("\nC1 board (inherited, unchanged)")
r = int(L2.currentRound())
L2.postDeal(r, b"deal", {"from": committee[0], "silent": True})
reverts(lambda: L2.postReveal(r, b"\x01" * 32, {"from": committee[0], "silent": True}), "round open", "no reveal while the round is open")
L2.postAnchor(r, 0, b"\x02" * 32, {"from": server, "silent": True})
close_round(L2, server, r)
L2.postReveal(r, b"\x01" * 32, {"from": committee[0], "silent": True})
reverts(lambda: L2.postDeal(r, b"late", {"from": committee[1], "silent": True}), "round closed", "no deals after the round is closed")
check("beacon deal / anchor / reveal follow the round's open/closed state",
      int(str(L2.revealOf(r, committee[0])), 16) == int("01" * 32, 16))

# =========================================================================== F
print("\nF. gas")
for op, gs in gas.items():
    print(f"  {op:28s} mean {sum(gs) / len(gs):>10,.0f}   max {max(gs):>10,}   n={len(gs)}")

print(f"\n{passed}/{total} passed")
sys.exit(0 if passed == total else 1)
