"""
C2 Phase 4: a client or a committee member as its own OS process.

    python -m chainfl.c2agent --role client --index 3 --coord-port 15100
    python -m chainfl.c2agent --role member --index 2 --coord-port 15100 --share-port 15102

ClientAgent holds the client's C2 secret and nothing leaves it: its Wallet (sk, reputation states),
its registration account, its own Groth16 prover and its own view of the chain (ChainView, events
only). Per round it makes the round's keys, splits its collusion tag and rho into one additive share
per committee member (each with a salt and a Poseidon commitment), binds the commitments and the
round keys in its upload proof, and sends each member its share directly. The coordinator gets the
public upload entry, the one-round C1 keys (for its simulation of the C1 client role) and, at epoch
ends, the update / claim / exit proofs to relay.

MemberAgent holds a committee member's chain account and runs the member's MPC party (its stdin is
the member's private input: the tag/rho shares it received) and its own MPC observer client. After
the MPC's decision it builds the round's verdict tree from its own observed outputs and the chain,
and posts the root from its own account; it also sends the member's C1 board posts.
"""
import argparse
import os
import secrets
import subprocess
import sys
import threading
import time
import traceback

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))

from chainfl import c2net                                # noqa: E402
from chainfl import zkstate as Z                         # noqa: E402
from secure.poseidon import P, poseidon                  # noqa: E402

T_SHARE = 11          # Poseidon domain of a share commitment: P(11, tag share, rho share, salt)


def share_commit(t, r, s):
    return poseidon(T_SHARE, t, r, s)


def additive_shares(x, n):
    sh = [secrets.randbelow(P) for _ in range(n - 1)]
    return sh + [(x - sum(sh)) % P]


class _Agent:
    def _new_account(self):
        """A fresh chain account whose key stays in this process (no mnemonic printed to the log)."""
        return self.accounts.add("0x" + secrets.token_hex(32))

    def _chain(self):
        from brownie import accounts
        from chainfl.anonledger import connect
        self.proj = connect()
        self.accounts = accounts

    def op_init(self, ledger, **kw):
        from chainfl.anonledger import PARAM_ORDER, ChainView
        self.ledger = self.proj.AnonLedger.at(ledger)
        self.view = ChainView(self.ledger)
        self.params = {k: int(v) for k, v in zip(PARAM_ORDER, self.ledger.params())}
        for k, v in kw.items():
            setattr(self, k, v)
        return True

    def op_stop(self):
        return True


# =============================================================================== client
class ClientAgent(_Agent):
    def __init__(self, index):
        self.index = index
        self._chain()
        self.acct = self._new_account()
        self.w = Z.Wallet()
        self.retired = []                    # wallets given up by whitewashing (they can still claim)
        self.pending = None
        self.cheat = {}                      # test hooks: {round: kind}

    def op_hello(self):
        return {"address": self.acct.address}

    def _prove(self, circuit, inp):
        from chainfl.anonledger import prover
        proof, pub, ms = prover().prove(circuit, inp)
        a, b, c, _ = prover().calldata(proof, pub)
        self.last_ms = ms
        return a, b, c

    def _index_of(self, leaf):
        self.view.sync()
        for i, v in self.view.states.levels[0].items():
            if v == leaf:
                return i
        raise RuntimeError("my new state is not on chain")

    # ------------------------------------------------------------ account
    def op_register(self):
        from chainfl.anonledger import send
        tx = send(self.ledger.register, self.w.idc, sender=self.acct, value=self.params["stake"])
        self.view.sync()
        self.w.reg_round, self.w.member_index = self.view.registrations[self.w.idc]
        return {"gas": int(tx.gas_used)}

    def op_join_payload(self):
        self.view.sync()
        epoch = int(self.ledger.currentEpoch())
        inp, st = self.w.join_input(self.view.members, epoch, self.params["initRep"])
        a, b, c = self._prove("join", inp)
        self.pending = (epoch, st, inp["newState"])
        return {"fn": "join", "args": [a, b, c, inp["memberRoot"], inp["joinNullifier"], inp["newState"]],
                "ms": self.last_ms}

    def op_joined(self):
        epoch, st, leaf = self.pending
        st["index"] = self._index_of(leaf)
        self.w.states[epoch] = st
        return True

    def op_rejoin(self):
        """Whitewashing: a new secret and a new registration account."""
        self.retired.append(self.w)
        self.w = Z.Wallet()
        self.acct = self._new_account()
        return {"address": self.acct.address}

    def op_rep(self):
        return self.w.states[max(self.w.states)]["rep"] if self.w.states else None

    def op_cheat(self, rnd, kind):
        self.cheat[rnd] = kind
        return True

    # ------------------------------------------------------------ round
    def op_round_entry(self, rnd):
        from chainfl.anonsystem import round_key_hash
        from secure.channel import KeyPair
        from secure.signing import Identity
        if rnd // Z.E not in self.w.states:
            return None
        self.view.sync()
        ident, box = Identity(), KeyPair()
        rho = Z.rand_field()
        tag = Z.collusion_tag(self.w.sk)
        if self.cheat.get(rnd) == "bad_tag":           # share another tag than the bound one
            tag = Z.collusion_tag(Z.rand_field())
        np_ = len(self.member_ports)
        tsh, rsh = additive_shares(tag, np_), additive_shares(rho, np_)
        salts = [Z.rand_field() for _ in range(np_)]
        cms = [share_commit(t, r, s) for t, r, s in zip(tsh, rsh, salts)]
        kh = round_key_hash(rnd, ident.pk, box.pk, cms)
        agg = {k: self.params[k] for k in ("tauAgg", "probation", "thr1", "thr2")}
        inp, _ = self.w.upload_input(self.view.states, rnd, Z.field_of(kh), agg, rho=rho)
        a, b, c = self._prove("upload", inp)
        entry = (a, b, c, inp["stateRoot"], inp["nullifier"], kh, inp["linkCommit"], inp["tier"])
        for p, port in enumerate(self.member_ports):   # each member gets its own share, directly
            conn = c2net.connect(port)
            conn.send({"rnd": rnd, "nullifier": inp["nullifier"], "tag": tsh[p], "rho": rsh[p], "salt": salts[p],
                       "commits": cms, "sig_pk": ident.pk, "box_pk": box.pk})
            conn.close()
        return {"entry": entry, "sig_sk": ident.private_bytes(), "box_sk": box.private_bytes(), "commits": cms,
                "ms": self.last_ms}

    # ------------------------------------------------------------ epoch
    def op_update_payload(self, epoch, exit_to=None):
        from chainfl.anonledger import field_of_address
        if epoch not in self.w.states or epoch + 1 in self.w.states:
            return None
        self.view.sync()
        trees = [self.view.vtrees[epoch * Z.E + j] for j in range(Z.E)]
        kw = {} if exit_to is None else {"is_exit": 1, "signal": field_of_address(exit_to)}
        inp, st = self.w.update_input(self.view.states, epoch, trees, exit_tau=self.params["exitTau"], **kw)
        a, b, c = self._prove("update", inp)
        if exit_to is None:
            self.pending = (epoch + 1, st, inp["newState"])
            return {"fn": "update", "args": [a, b, c, inp["stateRoot"], epoch, inp["stateNullifier"], inp["newState"]],
                    "ms": self.last_ms}
        return {"fn": "exit", "args": [a, b, c, inp["stateRoot"], epoch, inp["stateNullifier"], inp["newState"],
                                       inp["exitOk"], exit_to], "ms": self.last_ms}

    def op_updated(self):
        return self.op_joined()

    def op_claim_payloads(self, epoch):
        """Claims of every wallet of this client (current and retired) that is vested for `epoch`,
        each to a fresh payout address of the client's."""
        from chainfl.anonledger import field_of_address
        from secure.groth16 import ProofError
        self.view.sync()
        rw = {k: self.params[k] for k in ("rewardTau", "rt1", "rt2")}
        out = []
        for w in [self.w] + self.retired:
            if not all(epoch + 1 + k in w.states for k in range(Z.V)):
                continue
            dest = self._new_account().address
            inp = w.claim_input(self.view.states, epoch, rw, field_of_address(dest))
            try:
                a, b, c = self._prove("claim", inp)
            except ProofError:
                continue                               # nothing earned in that epoch
            out.append({"fn": "claim", "args": [a, b, c, inp["stateRoot"], epoch, inp["claimNullifier"],
                                                inp["tier"], inp["work"], dest],
                        "cn": inp["claimNullifier"], "dest": dest, "ms": self.last_ms})
        return out


# =============================================================================== member
class MemberAgent(_Agent):
    def __init__(self, index, share_port):
        self.index = index                   # 1..n
        self._chain()
        self.acct = self._new_account()
        self.inbox = {}                      # (round, nullifier) -> share message
        self.lock = threading.Lock()
        self.party = self.obs = None
        self.rounds = {}                     # round -> what this member input and observed
        self.cur = None
        self.corrupt = set()                 # test hook: rounds in which this member changes a share
        self.listener = c2net.listen(share_port)
        threading.Thread(target=self._receive_shares, daemon=True).start()

    def _receive_shares(self):
        while True:
            try:
                conn = self.listener.accept()
                msg = conn.recv()
                conn.close()
            except Exception:
                continue
            with self.lock:
                self.inbox[(int(msg["rnd"]), int(msg["nullifier"]))] = msg

    def op_hello(self):
        return {"address": self.acct.address}

    def op_tx(self, fn, args):
        from chainfl.anonledger import send
        return int(send(getattr(self.ledger, fn), *args, sender=self.acct).gas_used)

    def op_corrupt(self, rnd):
        self.corrupt.add(int(rnd))
        return True

    # ------------------------------------------------------------ MPC
    def op_start_party(self, argv, cwd, log):
        self.mpc_cfg = dict(cwd=cwd)
        self.party = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.PIPE, stdout=open(log, "w"),
                                      stderr=subprocess.STDOUT, text=True)
        return True

    def op_connect_observer(self, root, port, parties, client_id, n, k, c, zk):
        from mpc.screen_mpc import _cwd, _load_client_lib
        lib = _load_client_lib(root)
        with _cwd(root):
            self.obs = lib.Client(["localhost"] * parties, port, client_id)
        self.mcfg = dict(n=n, k=k, c=c, zk=zk, parties=parties)
        return True

    def op_feed(self, rnd):
        """Input this member's shares for round rnd's slots (zeros for a slot without a share whose
        round keys and share commitments match what the chain recorded for its nullifier)."""
        from chainfl.anonsystem import round_key_hash
        self.view.sync()
        nuls = sorted(self.view.uploads.get(rnd, []))
        n = self.mcfg["n"]
        tags, rhos, salts, commits = [0] * n, [0] * n, [0] * n, [None] * n
        deadline = time.time() + 30
        for s, nul in enumerate(nuls):
            while True:
                with self.lock:
                    msg = self.inbox.pop((rnd, nul), None)
                if msg is not None or time.time() > deadline:
                    break
                time.sleep(0.05)
            if msg is None:
                continue
            kh = round_key_hash(rnd, msg["sig_pk"], msg["box_pk"], msg["commits"])
            if bytes(self.view.upload_info[(rnd, nul)]["uploadHash"]) != kh:
                continue                              # not what the client's proof bound: ignored
            tags[s], rhos[s], salts[s], commits[s] = int(msg["tag"]), int(msg["rho"]), int(msg["salt"]), msg["commits"]
        if rnd in self.corrupt and nuls:              # a malicious member changes slot 0's share
            tags[0] = (tags[0] + 1) % P
        self.party.stdin.write(" ".join(str(x) for x in tags + rhos + salts) + "\n")
        self.party.stdin.flush()
        self.cur = rnd
        self.rounds[rnd] = {"nuls": nuls, "commits": commits, "shares": [tags, rhos, salts]}
        return True

    def op_received(self, rnd):
        """Evaluation only (a member colluding with the server): the shares this member input in
        round rnd, per slot: [tag shares], [rho shares], [salts]."""
        info = self.rounds.get(int(rnd))
        return None if info is None else [[int(x) for x in v] for v in info["shares"]]

    def op_observe(self, stage, count):
        out = [int(x) for x in self.obs.receive_outputs(count)]
        if self.cur is not None:
            self.rounds[self.cur][stage] = out
        return out

    def op_post_verdict(self, rnd, ran):
        """The member's own verdicts: from what its observer client received from the MPC and from
        the chain (link commitments), never from the coordinator."""
        from chainfl.anonledger import post_verdicts
        self.view.sync()
        if self.ledger.verdictFinal(rnd):
            return {"posted": False, "void": None}
        info = self.rounds.get(rnd)
        verdicts = None
        if ran and info is not None and "decide" in info:
            n, p_ = self.mcfg["n"], P
            nzk = (self.mcfg["k"] + self.mcfg["c"] + 3 * n) if self.mcfg["zk"] else 0
            beg, dec = info["begin"], info["decide"]
            h = [x % p_ for x in beg[nzk:nzk + n]]
            cm = [[x % p_ for x in beg[nzk + n * (1 + q):nzk + n * (2 + q)]] for q in range(self.mcfg["parties"])]
            s_ok, c_ok, flag, pres = dec[:n], dec[n:2 * n], dec[2 * n:3 * n], dec[3 * n:4 * n]
            nuls = info["nuls"]
            fault = any(info["commits"][s] is not None and cm[q][s] != int(info["commits"][s][q]) % p_
                        for s in range(len(nuls)) for q in range(self.mcfg["parties"]))
            if not fault:
                verdicts = {}
                for s, nul in enumerate(nuls):
                    link_ok = h[s] == int(self.view.upload_info[(rnd, nul)]["linkCommit"])
                    ok = pres[s] == 1 and s_ok[s] == 1 and c_ok[s] == 1 and flag[s] == 0 and link_ok
                    verdicts[nul] = Z.ACCEPTED if ok else Z.REJECTED
        try:
            tx = post_verdicts(self.ledger, self.view, self.acct, rnd, verdicts)
        except Exception as e:                        # finalised in the meantime by other members
            if "verdicts final" in str(e):
                return {"posted": False, "void": verdicts is None}
            raise
        return {"posted": True, "void": verdicts is None, "gas": int(tx.gas_used)}

    def op_stop(self):
        if self.party is not None:
            try:
                self.party.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.party.kill()
        return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", choices=["client", "member"], required=True)
    ap.add_argument("--index", type=int, required=True)
    ap.add_argument("--coord-port", type=int, required=True)
    ap.add_argument("--share-port", type=int)
    a = ap.parse_args()
    agent = ClientAgent(a.index) if a.role == "client" else MemberAgent(a.index, a.share_port)
    conn = c2net.connect(a.coord_port)
    conn.send({"role": a.role, "index": a.index, **agent.op_hello()})
    while True:
        req = conn.recv()
        op = req.pop("op")
        try:
            res = getattr(agent, "op_" + op)(**req)
        except Exception:
            res = {"error": traceback.format_exc(limit=6)}
        conn.send(res)
        if op == "stop":
            break


if __name__ == "__main__":
    main()
