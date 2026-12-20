"""
C2 (hardened): Python side of AnonLedger.sol (chainEnv/contracts/c2).

    proj = connect()                                     # Brownie project + local chain
    ledger = deploy(server, committee_accounts, threshold=3)
    view = ChainView(ledger)                             # member/state trees, verdict trees: from events only
    c = AnonClient(ledger, view)                         # one per client (its own Wallet / secret)
    c.register(reg_account); c.join(relayer)
    entry, rho = c.upload_entry(round, upload_hash)      # handed to the server with the upload
    submit_uploads(ledger, server, round, [entry, ...]); close_round(ledger, server, round)
    post_verdicts(ledger, member, round, {nullifier: ACCEPTED/REJECTED})   # each committee member
    c.update(epoch, relayer) / c.exit(epoch, recipient, relayer) / c.claim(epoch, recipient, relayer)

Everything a client needs (tree paths, other rounds' verdicts) is rebuilt from the chain's events,
never from another party's memory. Transactions that must not be linked to the client
(join, update, exit, claim) are sent by a relayer account; the registration account appears only
in `register`.
"""
import os
import time

from chainfl import zkstate as Z
from secure.groth16 import Groth16

STAKE = 10 ** 16                                  # 0.01 ETH, as in the old ledger
PARAMS = dict(stake=STAKE, initRep=750_000, tauAgg=600_000, probation=5, thr1=750_000, thr2=900_000,
              rewardTau=900_000, rt1=950_000, rt2=990_000, exitTau=500_000, claimWindow=2, withdrawWindow=2)
PARAM_ORDER = ["stake", "initRep", "tauAgg", "probation", "thr1", "thr2", "rewardTau", "rt1", "rt2",
               "exitTau", "claimWindow", "withdrawWindow"]
TIER_WEIGHT = [1, 2, 3]

_project = None
_prover = None


def prover():
    global _prover
    if _prover is None:
        _prover = Groth16()
    return _prover


def connect():
    """Load chainEnv as a Brownie project and connect to the local chain (Anvil on Mac/Linux;
    BCFL_CHAIN_PORT selects the port, as in chainfl/interact.py)."""
    global _project
    from brownie import network, project
    if _project is None:
        loaded = project.get_loaded_projects()        # training runs: chainfl/interact.py loaded it already
        if loaded:
            _project = loaded[0]
        else:
            _project = project.load(project_path=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                                             "chainEnv"), name="chainServer")
            _project.load_config()
    if not network.is_connected():
        if os.environ.get("BCFL_CHAIN_PORT"):
            from brownie._config import CONFIG
            CONFIG.networks["development"].setdefault("cmd_settings", {})["port"] = int(os.environ["BCFL_CHAIN_PORT"])
        network.connect("development")
    return _project


MEMBER_STAKE = 10 ** 18          # Step 1: a committee member's or standby's stake (1 ether)
OFFLINE_FEE = 10 ** 17           # cut for a missed deadline or crash (0.1 ether)


def deploy(server, committee, threshold=3, params=None, tier_weight=None, share_window=0,
           member_stake=MEMBER_STAKE, offline_fee=OFFLINE_FEE):
    """share_window: seconds closeRound waits for the members' share checks and the clients'
    answers to complaints (Step 0); 0 where the members do not check shares (in-process tests).
    member_stake, offline_fee: Step 1 (seats, stake, standby)."""
    p = connect()
    params = dict(PARAMS, **(params or {}))
    frm = {"from": server, "silent": True}
    if len(p.PoseidonT3) == 0:
        p.PoseidonT3.deploy(frm)
        p.PoseidonT4.deploy(frm)
    verifiers = [p.JoinVerifier.deploy(frm), p.UploadVerifier.deploy(frm),
                 p.UpdateVerifier.deploy(frm), p.ClaimVerifier.deploy(frm)]
    return p.AnonLedger.deploy([m.address for m in committee], threshold,
                               tuple(params[k] for k in PARAM_ORDER), tier_weight or TIER_WEIGHT,
                               [v.address for v in verifiers], int(share_window),
                               [int(member_stake), int(offline_fee)], frm)


def send(fn, *args, sender, value=0, gas_limit=None):
    """fn(*args) as a transaction from `sender`. Brownie sometimes reports a mined transaction
    as "dropped" (its nonce poll races the node's transaction index); then the receipt is
    fetched from the node instead of failing a transaction that went through."""
    from brownie import chain, web3
    from brownie.exceptions import TransactionError
    tx_args = {"from": sender, "silent": True}
    if value:
        tx_args["value"] = value
    if gas_limit:
        tx_args["gas_limit"] = int(gas_limit)
    try:
        return fn(*args, tx_args)
    except TransactionError as e:
        if "dropped" not in str(e):
            raise
        txid = str(e).split()[-1]
        web3.eth.wait_for_transaction_receipt(txid, timeout=120)
        tx = chain.get_transaction(txid)
        if tx.status != 1:
            raise
        return tx


def field_of_address(addr):
    return Z.field_of(bytes.fromhex(str(addr)[2:]))


def _ints(x):
    return [int(v) for v in x]


# --------------------------------------------------------------------------- chain view
class ChainView:
    """Member tree, state tree and verdict trees rebuilt from the ledger's events."""

    def __init__(self, ledger):
        self.ledger = ledger
        self.members = Z.MerkleTree(Z.DM)
        self.states = Z.MerkleTree(Z.DS)
        self.registrations = {}           # idc -> (regRound, memberIndex)
        self.uploads = {}                 # round -> [nullifier, ...] in event order
        self.upload_info = {}             # (round, nullifier) -> dict(uploadHash, linkCommit, tier)
        self.vtrees = {}                  # round -> VerdictTree with the final root
        self._block = 0
        self._votes = {}                  # round -> [(root, verdict bytes)]
        self.share_checks = {}            # round -> {member address}
        self.share_complaints = {}        # (round, nullifier) -> [member address]
        self.share_answers = {}           # (round, nullifier, member address lower) -> [answer bytes]

    def sync(self):
        from brownie import web3
        head = web3.eth.block_number
        if head < self._block:
            return self
        ev = self.ledger.events
        for e in ev.get_sequence(self._block, head, "Registered"):
            idx = self.members.insert(int(e.args.leaf))
            assert idx == int(e.args.memberIndex), "member tree out of sync"
            self.registrations[int(e.args.idc)] = (int(e.args.regRound), idx)
        # joins and updates insert into the same tree: replay them in log order
        st = [(e.blockNumber, e.logIndex, int(e.args.newState), int(e.args.stateIndex))
              for name in ("Joined", "Updated") for e in ev.get_sequence(self._block, head, name)]
        for _, _, leaf, index in sorted(st):
            assert self.states.insert(leaf) == index, "state tree out of sync"
        for e in ev.get_sequence(self._block, head, "UploadRecorded"):
            r, n = int(e.args.round), int(e.args.nullifier)
            self.uploads.setdefault(r, []).append(n)
            self.upload_info[(r, n)] = dict(uploadHash=e.args.uploadHash, linkCommit=int(e.args.linkCommit),
                                            tier=int(e.args.tier))
        for e in ev.get_sequence(self._block, head, "ShareChecked"):
            self.share_checks.setdefault(int(e.args.round), set()).add(str(e.args.member))
        for e in ev.get_sequence(self._block, head, "ShareComplaint"):
            self.share_complaints.setdefault((int(e.args.round), int(e.args.nullifier)), []).append(str(e.args.member))
        for e in ev.get_sequence(self._block, head, "ShareAnswer"):
            key = (int(e.args.round), int(e.args.nullifier), str(e.args.member).lower())
            self.share_answers.setdefault(key, []).append(bytes(e.args.data))
        for e in ev.get_sequence(self._block, head, "VerdictVote"):
            self._votes.setdefault(int(e.args.round), []).append((int(e.args.root), bytes(e.args.verdicts)))
        for e in ev.get_sequence(self._block, head, "VerdictFinal"):
            r, root = int(e.args.round), int(e.args.root)
            for vroot, vbytes in self._votes.get(r, []):
                if vroot != root:
                    continue
                tree = Z.VerdictTree(dict(zip(self.uploads.get(r, []), vbytes)))
                if tree.root == root:            # a list that really gives the agreed root
                    self.vtrees[r] = tree
                    break
            else:
                raise RuntimeError(f"round {r}: no posted verdict list gives the final root")
        self._block = head + 1
        return self


# --------------------------------------------------------------------------- server / committee
def submit_uploads(ledger, server, rnd, entries, batch=8):
    """entries: Upload tuples from AnonClient.upload_entry. Returns the gas used."""
    gas = 0
    for i in range(0, len(entries), batch):
        tx = send(ledger.submitUploads, rnd, entries[i:i + batch], sender=server)
        gas += tx.gas_used
    return gas


def close_round(ledger, server, rnd, max_wait=300):
    """closeRound, once the chain allows it (every member's share check is in and the answer
    window after the last complaint has passed; AnonLedger.closeAllowedAt)."""
    from brownie import chain
    end = time.time() + max_wait
    while time.time() < end:
        allowed = int(ledger.closeAllowedAt(rnd))
        if allowed == 0 or chain.time() >= allowed + 1:
            break
        time.sleep(0.5)
    return send(ledger.closeRound, rnd, sender=server)


def verdict_root(view, rnd, verdicts):
    """The root a committee member posts: tree over the round's recorded uploads. verdicts=None
    voids the round (empty tree: every upload absent, nothing changes)."""
    if verdicts is None:
        return Z.VerdictTree({}).root, b""
    ups = view.uploads.get(rnd, [])
    assert set(verdicts) == set(ups), "need exactly one verdict per recorded upload"
    tree = Z.VerdictTree({n: verdicts[n] for n in ups})
    return tree.root, bytes(verdicts[n] for n in ups)


def post_verdicts(ledger, view, member, rnd, verdicts):
    view.sync()
    root, vbytes = verdict_root(view, rnd, verdicts)
    return send(ledger.postVerdictRoot, rnd, root, vbytes, sender=member)


# --------------------------------------------------------------------------- client
class AnonClient:
    def __init__(self, ledger, view, wallet=None):
        self.ledger = ledger
        self.view = view
        self.w = wallet or Z.Wallet()
        self.params = {k: int(v) for k, v in zip(PARAM_ORDER, ledger.params())}
        self.last_gas = 0
        self.last_prove_ms = 0

    def _prove(self, circuit, inp):
        proof, pub, ms = prover().prove(circuit, inp)
        self.last_prove_ms = ms
        a, b, c, _ = prover().calldata(proof, pub)
        return a, b, c

    def _tx(self, fn, *args, sender, value=0):
        tx = send(fn, *args, sender=sender, value=value)
        self.last_gas = tx.gas_used
        return tx

    # ------------------------------------------------------------ account
    def register(self, account):
        tx = self._tx(self.ledger.register, self.w.idc, sender=account, value=self.params["stake"])
        self.view.sync()
        self.w.reg_round, self.w.member_index = self.view.registrations[self.w.idc]
        return tx

    def join(self, relayer):
        self.view.sync()
        epoch = int(self.ledger.currentEpoch())
        inp, st = self.w.join_input(self.view.members, epoch, self.params["initRep"])
        a, b, c = self._prove("join", inp)
        tx = self._tx(self.ledger.join, a, b, c, inp["memberRoot"], inp["joinNullifier"], inp["newState"],
                      sender=relayer)
        st["index"] = int(tx.events["Joined"]["stateIndex"])
        self.w.states[epoch] = st
        self.view.sync()
        return tx

    # ------------------------------------------------------------ round
    def can_upload(self, rnd):
        return rnd // Z.E in self.w.states

    def upload_entry(self, rnd, upload_hash: bytes):
        """The Upload tuple the server submits for this client in round rnd, and rho (which the
        client secret-shares to the committee MPC with its collusion tag, P3)."""
        self.view.sync()
        signal = Z.field_of(upload_hash)
        agg = {k: self.params[k] for k in ("tauAgg", "probation", "thr1", "thr2")}
        inp, rho = self.w.upload_input(self.view.states, rnd, signal, agg)
        a, b, c = self._prove("upload", inp)
        entry = (a, b, c, inp["stateRoot"], inp["nullifier"], upload_hash, inp["linkCommit"], inp["tier"])
        return entry, rho

    # ------------------------------------------------------------ epoch
    def _update_input(self, epoch, **kw):
        self.view.sync()
        trees = [self.view.vtrees[epoch * Z.E + j] for j in range(Z.E)]
        return self.w.update_input(self.view.states, epoch, trees, exit_tau=self.params["exitTau"], **kw)

    def update(self, epoch, relayer):
        inp, st = self._update_input(epoch)
        a, b, c = self._prove("update", inp)
        tx = self._tx(self.ledger.update, a, b, c, inp["stateRoot"], epoch, inp["stateNullifier"], inp["newState"],
                      sender=relayer)
        st["index"] = int(tx.events["Updated"]["stateIndex"])
        self.w.states[epoch + 1] = st
        self.view.sync()
        return tx

    def exit(self, epoch, recipient, relayer):
        inp, _ = self._update_input(epoch, is_exit=1, signal=field_of_address(recipient))
        a, b, c = self._prove("update", inp)
        return self._tx(self.ledger.exit, a, b, c, inp["stateRoot"], epoch, inp["stateNullifier"], inp["newState"],
                        inp["exitOk"], recipient, sender=relayer)

    def claim(self, epoch, recipient, relayer):
        self.view.sync()
        rw = {k: self.params[k] for k in ("rewardTau", "rt1", "rt2")}
        inp = self.w.claim_input(self.view.states, epoch, rw, field_of_address(recipient))
        a, b, c = self._prove("claim", inp)
        tx = self._tx(self.ledger.claim, a, b, c, inp["stateRoot"], epoch, inp["claimNullifier"], inp["tier"],
                      inp["work"], recipient, sender=relayer)
        return tx, inp["claimNullifier"]
