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

import numpy as np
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
from chainfl import sharecheck as SC                     # noqa: E402
from chainfl.sharecheck import T_SHARE, share_commit     # noqa: E402,F401
from secure.poseidon import P                            # noqa: E402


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
        self.rkeys = getattr(self, "rkeys", {})
        self.rkeys[rnd] = {"ident": ident, "box": box, "nullifier": int(inp["nullifier"]), "tier": int(inp["tier"]),
                           "shares": (tsh, rsh, salts, cms)}
        self.rkeys = {r: v for r, v in self.rkeys.items() if r >= rnd - 1}
        cheat = self.cheat.get(rnd)
        for p, port in enumerate(self.member_ports):   # each member gets its own share, directly
            t_p = tsh[p]
            if p == 1 and cheat in ("bad_share", "bad_share_silent"):   # test: member 2 gets a share
                t_p = (t_p + 1) % P                                     # that does not open its commitment
            if p == 1 and cheat == "no_share":
                continue
            try:                                        # Step 1: a member that is down gets nothing
                conn = c2net.connect(port, timeout=5.0)
            except OSError:
                continue
            conn.send({"rnd": rnd, "nullifier": inp["nullifier"], "tag": t_p, "rho": rsh[p], "salt": salts[p],
                       "commits": cms, "sig_pk": ident.pk, "box_pk": box.pk})
            conn.close()
        out = {"entry": entry, "sig_pk": ident.pk, "box_pk": box.pk, "commits": cms, "ms": self.last_ms}
        if not getattr(self, "remote", False):         # C1's client role still simulated by the coordinator
            out.update(sig_sk=ident.private_bytes(), box_sk=box.private_bytes())
        return out

    def op_share_answers(self, rnd):
        """Step 0: the answers to the members' complaints about this client's upload of round rnd
        -- the complained share, opened -- as transactions for the relayer (the client's own
        account would link the upload to its registration)."""
        rk = getattr(self, "rkeys", {}).get(rnd)
        if rk is None or self.cheat.get(rnd) == "bad_share_silent":
            return []
        self.view.sync()
        nul = rk["nullifier"]
        tsh, rsh, salts, cms = rk["shares"]
        committee = SC.committee_addresses(self.ledger)
        out = []
        for addr in self.view.share_complaints.get((rnd, nul), []):
            q = [a.lower() for a in committee].index(str(addr).lower())
            data = SC.encode_answer(tsh[q], rsh[q], salts[q], rk["ident"].pk, rk["box"].pk, cms)
            out.append({"fn": "answerShareComplaint", "args": [rnd, nul, str(addr), data]})
        return out

    # ------------------------------------------------------------ C2 R3: training and the C1 client role
    def op_pin_keys(self, members, server, version=0, **_):
        """Pinned once; Step 1: pinned again only for a newer committee version that the chain
        has reached (a seat changed by the members' votes, never by the coordinator alone)."""
        keys = ({int(m): bytes(pk) for m, pk in members.items()}, bytes(server))
        version = int(version)
        if getattr(self, "pinned", None) is None or (version > self.pinned_version
                                                    and int(self.ledger.committeeVersion()) >= version
                                                    and keys[1] == self.pinned[1]):
            self.pinned, self.pinned_version = keys, version
        return self.pinned == keys

    def op_set_member_ports(self, member_ports):
        """Step 1: where each seat's member receives its shares, after a seat change."""
        self.member_ports = list(member_ports)
        return True

    def op_setup_c1(self, cfg):
        """Public parameters of the C1 round (and the MPC's address); and, if given, the training
        configuration (the client's data shard indices, model, trainer)."""
        self.c1cfg = dict(cfg)
        self.c1 = {}
        self.local = {}
        self.trainer = None
        if cfg.get("training") is not None:
            from chainfl.c2train import LocalTrainer
            self.trainer = LocalTrainer(dict(cfg["training"], index=self.index))
        else:
            _no_torch()
        return True

    def op_set_attack(self, c1_attack, attack):
        """Test hook: change this (malicious) client's protocol attack from the next round on."""
        self.c1cfg["c1_attack"], self.c1cfg["attack"] = c1_attack, attack
        return True

    def op_set_global(self, state):
        self.global_state = state
        if self.trainer is not None:
            self.trainer.load(state)
        return True

    def op_train(self, rnd, local_state=None):
        """Train this round locally (or, in the synthetic protocol test, take the given model);
        nothing is returned: the update stays here."""
        if self.trainer is not None:
            self.local[rnd] = self.trainer.train(rnd, self.global_state)
        else:
            self.local[rnd] = local_state
        self.local = {r: v for r, v in self.local.items() if r >= rnd - 1}
        return True

    def _attacking(self, rnd):
        from client.poisonedLoader import SCHEDULE, attack_on
        cfg = self.c1cfg
        SCHEDULE.update({"mode": cfg.get("attack_mode", "always"), "period": cfg.get("attack_period", 5),
                         "round": int(rnd)})
        return bool(cfg.get("malicious")) and attack_on(rnd)

    def _vectors(self, rnd, me, qualified):
        """What it masks, commits to and reports a sketch of (an attacker's cover, per c1_attack)."""
        from server.aggregation_alg import secaggField as sf
        from server.aggregation_alg.similarityAgg import _flatten, _float_keys
        from server.aggregation_alg.sketchSecAgg import count_sketch_params
        cfg = self.c1cfg
        keys = _float_keys(self.global_state)
        ref = _flatten(self.global_state, keys)
        u = _flatten(self.local[rnd], keys) - ref
        w = float(cfg["tier_w"][self.rkeys[rnd]["tier"]])
        atk = cfg.get("c1_attack", "none")
        x = sf.encode_int(w * u)
        if atk in ("none", "badshare", "badreveal") or not self._attacking(rnd):
            return x, x, x, {}
        if cfg.get("attack") != "signflip":
            raise ValueError("c1_attack needs attack='signflip' (the attacker's cover update is -u/scale)")
        cover = -u / float(cfg.get("attack_scale", 5.0))
        c = sf.encode_int(w * cover)
        if atk == "sketchlie":
            return x, x, c, {}
        if atk == "commitlie":
            return x, c, c, {}
        if atk == "pairlie":
            others = [j for j in qualified if j != me]
            return x, c, c, ({"pair_lie": {(me, others[0])}} if others else {})
        if atk == "nullspace":                       # poison only where the expected sketch is blind
            d = len(u)
            h, s_ = count_sketch_params(d, int(cfg["k"]), int(cfg["seed"] * 100003 + rnd) + 7)
            xn = sf.encode_int(w * (cover + sf.null_space_project(u - cover, h.astype(np.int64), s_, int(cfg["k"]))))
            return xn, xn, xn, {}
        raise ValueError(f"unknown c1_attack {atk!r}")

    def _slots(self, rnd, slot_pub):
        """The round's slot public keys, each checked against what its upload proof bound on chain."""
        from chainfl.anonsystem import round_key_hash
        self.view.sync()
        nuls = sorted(self.view.uploads.get(rnd, []))
        keys, boxes = {}, {}
        for s, (spk, bpk, cms) in slot_pub.items():
            s = int(s)
            if s < len(nuls) and bytes(self.view.upload_info[(rnd, nuls[s])]["uploadHash"]) == \
                    round_key_hash(rnd, spk, bpk, cms):
                keys[s], boxes[s] = spk, bpk
        return nuls.index(self.rkeys[rnd]["nullifier"]), keys, boxes

    def op_c1(self, rnd, step, log, slot_pub, **kw):
        """One step of this client's part of the C1 round (chainfl/c1client.py)."""
        from chainfl.c1client import AgentBoard, C1Client
        rnd = int(rnd)
        cfg = self.c1cfg
        from server.aggregation_alg import secaggField as sf
        me, keys, boxes = self._slots(rnd, slot_pub)
        n_r = len(self.view.uploads.get(rnd, []))     # this round's slots
        t_r = int(cfg.get("t") or sf.malicious_threshold(n_r))
        board = AgentBoard(self.ledger, rnd, log, self.pinned[0], self.pinned[1], keys, ("client", me))
        if step == "deal":
            atk = cfg.get("c1_attack", "none")
            faults = {}
            if atk in ("badshare", "badreveal") and self._attacking(rnd):
                faults = ({"bad_share": {(me, j) for j in range(n_r) if j != me}, "ignore_complaints": {me}}
                          if atk == "badshare" else {"wrong_reveal": {me}})
            r = self.rkeys[rnd]
            self.c1[rnd] = C1Client(me, n_r, cfg["d"], rnd, t_r, r["ident"], r["box"], boxes,
                                    cfg["rows"], cfg["k"], cfg["prime"], (cfg["beacon_n"], cfg["beacon_t"]),
                                    cfg["members_t"], faults)
            self.c1 = {q: v for q, v in self.c1.items() if q >= rnd - 1}
            return {"posts": self.c1[rnd].deal(board)}
        cl = self.c1[rnd]
        if step == "complain":
            return {"posts": cl.complain(board)}
        if step == "answer":
            return {"posts": cl.answer(board)}
        if step == "upload":
            from server.aggregation_alg.secaggVSS import qualified_clients
            qual = qualified_clients(board, rnd, n_r, t_r)
            x, com, rep, zf = self._vectors(rnd, me, qual)
            cl.zk.faults.update({k_: set(v) for k_, v in zf.items()})
            return cl.upload(board, x, com, rep)
        if step == "dispute":
            return {"posts": cl.dispute(board)}
        if step == "mpc_input":
            from mpc.screen_mpc import _load_client_lib, connect_slot, send_and_close
            vals = cl.mpc_values(board, cfg["class_check"])
            lib = _load_client_lib(cfg["mpc_root"])
            send_and_close(connect_slot(lib, cfg["mpc_root"], cfg["mpc_parties"], cfg["mpc_port"], me), vals)
            return {"posts": []}
        if step == "prove":
            return cl.prove(board, kw["outs"])
        if step == "reveal":
            return cl.reveal(board, kw["links"])
        if step == "liars":
            claims = [v for a, k_, v in board.entries("zk_liar", rnd) if k_ == "liars"]
            return cl.reveal_liars(board, claims[0] if claims else {})
        if step == "model":
            from server.aggregation_alg.sketchSecAgg import sketchSecAggAggregator as A
            state = kw["state"]
            ok = cl.check_model(board, A.model_hash(state, kw.get("keys")))
            if ok:
                self.global_state = state
                if self.trainer is not None:
                    self.trainer.load(state)
            return {"accepted": bool(ok), "posts": []}
        if step == "collude":                        # test: split_accepted, a colluding attacker
            return {"share": cl.holder_shares(int(kw["victim"])) if cfg.get("malicious") else None, "posts": []}
        if step == "eval_sketch":                    # evaluation only: what a plaintext screening would see
            from server.aggregation_alg.sketchSecAgg import sketchSecAggAggregator as A
            q = A._q_of(cl.rep, cfg["rows"]) if (cfg["class_check"] and cl.rep is not None) else []
            return {"sketch": [int(v) for v in getattr(cl, "sketch", [])], "q": [int(v) for v in q], "posts": []}
        raise ValueError(step)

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
    def __init__(self, index, share_port, standby=False):
        self.index = index                   # 1..n (a standby: its seat once it is seated)
        self.standby = bool(standby)         # Step 1: waits in the standby queue until seated
        self._chain()
        self.acct = self._new_account()
        self.inbox = {}                      # (round, nullifier) -> [share messages] (anyone can send one)
        self.lock = threading.Lock()
        self.party = self.obs = None
        self.rounds = {}                     # round -> what this member input and observed
        self.cur = None
        self.corrupt = set()                 # test hook: rounds in which this member changes a share
        from secure.channel import KeyPair
        from secure.signing import Identity
        self.sign = Identity()               # this member's post-signing key (only here)
        self.box = KeyPair()                 # its beacon box key (only here)
        self.beacon_state = {}               # round -> (secret, shares): its own dealer state
        self.beacon_faults = {}              # test hooks: {name: set(rounds)}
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
            try:
                key = (int(msg["rnd"]), int(msg["nullifier"]))
            except (KeyError, TypeError, ValueError):
                continue
            with self.lock:
                self.inbox.setdefault(key, []).append(msg)

    def op_hello(self):
        return {"address": self.acct.address, "sign_pk": self.sign.pk, "box_pk": self.box.pk,
                "standby": self.standby}

    def op_init(self, ledger, **kw):
        """Step 1: a seated member deposits its stake, a standby joins the queue with it."""
        super().op_init(ledger, **kw)
        from chainfl.anonledger import send
        stake = int(self.ledger.memberStake())
        if stake:
            if self.standby:
                send(self.ledger.joinStandby, sender=self.acct, value=stake)
            elif int(self.ledger.stakeOf(self.acct.address)) < stake:
                send(self.ledger.depositStake, sender=self.acct, value=stake)
        return True

    def op_take_seat(self, seat):
        """Step 1: the chain seated this standby (committee[seat-1] is its account); from now
        on it is member `seat` (its board posts, its MPC party seat-1)."""
        if str(self.ledger.committee(int(seat) - 1)) != str(self.acct.address):
            return False
        self.index, self.standby = int(seat), False
        self.pinned = None                   # pinned again with the new committee's keys
        return True

    def op_stop_party(self):
        """Step 1: end this member's MPC party and observer (the MPC restarts with the new seats)."""
        if self.party is not None:
            try:
                self.party.kill()
                self.party.wait(timeout=10)
            except Exception:
                pass
        self.party = None
        if self.obs is not None:
            for s in getattr(self.obs, "sockets", []):
                try:
                    s.close()
                except Exception:
                    pass
        self.obs, self.cur = None, None
        return True

    def op_fault_parties(self, rnd):
        """Step 1: the MPC parties (0-based) whose share commitment in round rnd differed from
        the chain's, from this member's own MPC outputs (also when the round was stopped)."""
        return self._fault_parties(int(rnd))

    def _fault_parties(self, rnd):
        from mpc.screen_mpc import parse_begin
        info = self.rounds.get(rnd)
        if not info or "begin" not in info:
            return []
        if "fault_parties" in info:
            return list(info["fault_parties"])
        cfg = self.mcfg
        n, p_ = cfg["n"], cfg["prime"]
        outs = parse_begin(info["begin"], n, cfg["k"], cfg["c"], cfg["zk"], True, cfg["parties"], p_)
        nuls = info["nuls"]
        faulted, _ = self._resolve(rnd)
        dropped = {s for s, nul in enumerate(nuls) if nul in faulted}
        info["fault_parties"] = sorted({q for s in range(len(nuls)) for q in range(cfg["parties"])
                                        if s not in dropped and info["commits"][s] is not None
                                        and outs["cm"][q][s] != int(info["commits"][s][q]) % p_})
        return list(info["fault_parties"])

    def op_vote_replace(self, rnd, seat, reason):
        """Step 1: vote to replace the member in `seat`, after checking the reason itself:
        1 = in round rnd that member's MPC share commitment differs from the one the client bound
            (this member's own MPC outputs against the chain);
        2 = that member posted no share check for round rnd (public on chain).
        Returns {"voted", "gas", "why"}."""
        from chainfl.anonledger import send
        rnd, seat, reason = int(rnd), int(seat), int(reason)
        target = str(self.ledger.committee(seat - 1))
        if reason == 1:
            ok = (seat - 1) in self._fault_parties(rnd)
            why = "its share commitment in the MPC differs from the chain" if ok else "no such fault seen"
        elif reason == 2:
            ok = not self.ledger.shareChecked(rnd, target)
            why = "no share check on chain" if ok else "it did post its share check"
        else:
            ok, why = False, "bad reason"
        if not ok or seat == self.index:
            return {"voted": False, "why": why}
        tx = send(self.ledger.voteReplace, rnd, target, reason, sender=self.acct)
        return {"voted": True, "gas": int(tx.gas_used), "why": why,
                "changed": "SeatChanged" in tx.events}

    def op_tx(self, fn, args):
        from chainfl.anonledger import send
        return int(send(getattr(self.ledger, fn), *args, sender=self.acct).gas_used)

    def op_corrupt(self, rnd, slot=0):
        self.corrupt.add(int(rnd))
        self.corrupt_slot = getattr(self, "corrupt_slot", {})
        self.corrupt_slot[int(rnd)] = int(slot)
        return True

    def op_share_fault(self, rnd, kind):
        """Test hook (Step 0): 'false_complaint' complains about slot 0's good share;
        'no_check' posts no share check this round."""
        self.share_test = getattr(self, "share_test", {})
        self.share_test[int(rnd)] = kind
        return True

    # ------------------------------------------------------------ Step 0: share check
    def _pick(self, rnd, nul):
        """(message, opens) for upload nul: a received message whose round keys and commitments
        match what the upload proof bound on chain, preferring one whose share opens this member's
        commitment; (None, False) if none matches."""
        from chainfl.anonsystem import round_key_hash
        kh = bytes(self.view.upload_info[(rnd, nul)]["uploadHash"])
        with self.lock:
            msgs = list(self.inbox.get((rnd, nul), []))
        good = []
        for m in msgs:
            try:
                if round_key_hash(rnd, m["sig_pk"], m["box_pk"], m["commits"]) == kh:
                    good.append(m)
            except Exception:
                continue
        for m in good:
            if SC.msg_opens(m, self.index - 1):
                return m, True
        return (good[0], False) if good else (None, False)

    def op_check_shares(self, rnd, wait=10, slot_pub=None):
        """Before the round closes: check that every upload's share opens this member's
        commitment, and post the share check naming the ones that do not (or never came).
        slot_pub: the round's public slot keys [(nullifier, sig_pk, box_pk, commits)] as the
        coordinator relays them; kept only where they give the upload's round-key hash (a member
        that got no share message still needs the slot's signing key to read the board)."""
        from chainfl.anonsystem import round_key_hash
        self.view.sync()
        nuls = sorted(self.view.uploads.get(rnd, []))
        self.pub_keys = {k: v for k, v in getattr(self, "pub_keys", {}).items() if k[0] >= rnd - 1}
        for nul, spk, bpk, cms in slot_pub or []:
            info = self.view.upload_info.get((rnd, int(nul)))
            if info is not None and round_key_hash(rnd, spk, bpk, cms) == bytes(info["uploadHash"]):
                self.pub_keys[(rnd, int(nul))] = (spk, bpk, list(cms))
        deadline = time.time() + wait
        bad = []
        for nul in nuls:
            while True:
                m, ok = self._pick(rnd, nul)
                if ok or time.time() > deadline:
                    break
                time.sleep(0.05)
            if not ok:
                bad.append(nul)
        test = getattr(self, "share_test", {}).get(int(rnd))
        if test == "no_check":
            return {"complaints": None, "gas": 0}
        if test == "false_complaint" and nuls and nuls[0] not in bad:
            bad.append(nuls[0])
        gas = self._btx("postShareCheck", rnd, bad)
        return {"complaints": bad, "gas": gas}

    def _resolve(self, rnd):
        self.view.sync()
        if not hasattr(self, "_committee"):
            self._committee = SC.committee_addresses(self.ledger)
        return SC.resolve(self.view, rnd, self._committee)

    # ------------------------------------------------------------ MPC
    def op_corrupt_backup(self):
        """Test hook: this member changes one value of its backup share before the next restore."""
        b = getattr(self, "backup", None)
        if b is not None and b["share"]:
            b["share"][0] = (b["share"][0] + 1) % P
        return b is not None

    def op_backup_share(self):
        """Test/evaluation only: this member's backup share (round, values)."""
        b = getattr(self, "backup", None)
        return None if b is None else (b["round"], list(b["share"]))

    def op_backup_round(self):
        """Step 1: the round of the collusion-history backup share this member holds (None)."""
        b = getattr(self, "backup", None)
        return None if b is None else b["round"]

    def op_start_party(self, argv, cwd, log, hb=0, restore_round=None):
        """Start this member's MPC party. hb > 0 (Step 1 backup): the party first inputs this
        member's backup share of round restore_round, or zeros. Returns whether it input a share."""
        self.mpc_cfg = dict(cwd=cwd)
        self.hb = int(hb)
        self.party = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.PIPE, stdout=open(log, "w"),
                                      stderr=subprocess.STDOUT, text=True)
        gave = False
        if self.hb:
            b = getattr(self, "backup", None)
            vals = [0] * self.hb
            if b is not None and restore_round is not None and b["round"] == int(restore_round) \
                    and len(b["share"]) == self.hb:
                vals, gave = list(b["share"]), True
            self.party.stdin.write(" ".join(str(int(x)) for x in vals) + "\n")
            self.party.stdin.flush()
        return gave

    def op_connect_observer(self, root, port, parties, client_id, n, k, c, zk, prime):
        from mpc.screen_mpc import _cwd, _load_client_lib
        lib = _load_client_lib(root)
        with _cwd(root):
            self.obs = lib.Client(["localhost"] * parties, port, client_id)
        self.mcfg = dict(n=n, k=k, c=c, zk=zk, parties=parties, prime=int(prime))
        return True

    def op_feed(self, rnd):
        """Input this member's shares for round rnd's slots (zeros for a slot without a share whose
        round keys and share commitments match what the chain recorded for its nullifier)."""
        from chainfl.anonsystem import round_key_hash
        self.view.sync()
        nuls = sorted(self.view.uploads.get(rnd, []))
        n = self.mcfg["n"]
        tags, rhos, salts, commits = [0] * n, [0] * n, [0] * n, [None] * n
        sig_pks = {}
        faulted, answers = self._resolve(rnd)
        me = self.index - 1
        deadline = time.time() + 30
        for s, nul in enumerate(nuls):
            while True:
                msg, ok = self._pick(rnd, nul)
                if ok or time.time() > deadline:
                    break
                time.sleep(0.05)
            pub = self._slot_pub(rnd, nul)
            with self.lock:
                self.inbox.pop((rnd, nul), None)
            if pub is not None:
                sig_pks[s] = pub[0]
            if msg is None and (nul, me) not in answers:
                continue                              # nothing that the client's proof bound: zeros
            if (nul, me) in answers:                  # complained and answered: the published share
                tags[s], rhos[s], salts[s] = answers[(nul, me)]
                commits[s] = None if pub is None else pub[2]
            elif ok:
                tags[s], rhos[s], salts[s], commits[s] = int(msg["tag"]), int(msg["rho"]), int(msg["salt"]), msg["commits"]
            # else: a share that does not open (complained, unanswered): zeros, the slot is dropped
        if rnd in self.corrupt and nuls:              # a malicious member changes a slot's share (0)
            s_ = getattr(self, "corrupt_slot", {}).get(rnd, 0)
            tags[s_] = (tags[s_] + 1) % P
        masks = [secrets.randbelow(P) for _ in range(getattr(self, "hb", 0))]   # Step 1: backup masks
        self.party.stdin.write(" ".join(str(x) for x in tags + rhos + salts + masks) + "\n")
        self.party.stdin.flush()
        self.cur = rnd
        self.rounds[rnd] = {"nuls": nuls, "commits": commits, "shares": [tags, rhos, salts], "sig_pks": sig_pks,
                            "masks": masks,
                            "share_faulted": sorted(s for s, nul in enumerate(nuls) if nul in faulted)}
        return True

    def op_received(self, rnd):
        """Evaluation only (a member colluding with the server): the shares this member input in
        round rnd, per slot: [tag shares], [rho shares], [salts]."""
        info = self.rounds.get(int(rnd))
        return None if info is None else [[int(x) for x in v] for v in info["shares"]]

    def op_observe(self, stage, count):
        out = [int(x) for x in self.obs.receive_outputs(count)]
        if stage == "backup":                         # Step 1: only this member's share, unmasked
            q, hb = self.index - 1, self.hb
            masks = self.rounds[self.cur]["masks"]
            share = [(int(v) - m) % P for v, m in zip(out[q * hb:(q + 1) * hb], masks)]
            self.backup = {"round": self.cur, "share": share}
            return True
        if stage == "restore":
            self.restored = bool(out[0]) if out else False
            return out
        if self.cur is not None:
            self.rounds[self.cur][stage] = out
        return out

    def op_pin_keys(self, members, server, boxes=None, addresses=None, version=0):
        """The committee's and the server's public keys (a registry on chain in a deployment),
        and the members' chain addresses. Pinned once: later calls may not change them, and this
        member's own entries must be its own keys."""
        keys = ({int(m): bytes(pk) for m, pk in members.items()}, bytes(server),
                {int(m): bytes(pk) for m, pk in (boxes or {}).items()}, dict(addresses or {}))
        if keys[0].get(self.index) != self.sign.pk or (keys[2] and keys[2].get(self.index) != self.box.pk):
            return False
        version = int(version)
        if getattr(self, "pinned", None) is None or (
                version > getattr(self, "pinned_version", 0) and int(self.ledger.committeeVersion()) >= version
                and keys[1] == self.pinned[1]):
            # Step 1: a newer committee only as the chain has it (addresses by seat)
            chain = [str(a) for a in self.ledger.committeeList()]
            if keys[3] and any(str(keys[3][m]) != chain[m - 1] for m in keys[3]):
                return False
            self.pinned, self.pinned_version = keys, version
        return self.pinned == keys

    # ------------------------------------------------------------ the member's board view
    def _slot_keys(self, rnd):
        """This round's slot signing keys: from the clients' own share messages, each checked
        against the round-key hash its upload proof bound on chain."""
        from chainfl.anonsystem import round_key_hash
        self.view.sync()
        out = {}
        if rnd in self.rounds and "sig_pks" in self.rounds[rnd]:
            return dict(self.rounds[rnd]["sig_pks"])
        for s, nul in enumerate(sorted(self.view.uploads.get(rnd, []))):
            pub = self._slot_pub(rnd, nul)
            if pub is not None:
                out[s] = pub[0]
        return out

    def _slot_pub(self, rnd, nul):
        """(sig_pk, box_pk, commits) of upload nul, each checked against its round-key hash on
        chain: from the client's own share message, else from the relayed public slot keys."""
        m, _ = self._pick(rnd, nul)
        if m is not None:
            return m["sig_pk"], m["box_pk"], list(m["commits"])
        return getattr(self, "pub_keys", {}).get((rnd, nul))

    def _board_view(self, rnd, log, clients=None):
        """A replica of the round's board from the relayed signed posts; signatures checked with
        the pinned keys (and the slot keys), anchors read from the chain."""
        from chainfl.board import ANCHOR_PHASES, MemoryBoard
        from chainfl.relay import RelayBoard, Registry
        ledger = self.ledger

        class Replica(MemoryBoard):
            def anchored(self_, r, phase):
                d = bytes(ledger.anchorOf(r, list(ANCHOR_PHASES).index(phase)))
                return None if d == bytes(32) else d
        rep = Replica()
        rep.log = [(i, kd, rnd, a, key, v, sg) for i, (kd, a, key, v, sg) in enumerate(log)]
        rep._closed = {rnd} if bool(ledger.roundClosed(rnd)) else set()
        reg = Registry({}, self.pinned[0], self.pinned[1])
        if clients:
            reg.set_round_clients(rnd, clients)
        return RelayBoard(rep, reg).view(("member", self.index))

    # ------------------------------------------------------------ beacon dealer (this member's own)
    def _bpost(self, kind, rnd, key, value):
        return (kind, rnd, self.index, key, value, self.sign.sign_post(kind, rnd, self.index, key, value))

    def _btx(self, fn, *args):
        """The members send their beacon transactions at the same time; with the default gas
        limit (= the block's) two of them cannot share a block and the second would wait for a
        block that automine never makes. So each takes its estimate (+ margin)."""
        from chainfl.anonledger import send
        f = getattr(self.ledger, fn)
        est = f.estimate_gas(*args, {"from": self.acct})
        return int(send(f, *args, sender=self.acct, gas_limit=int(est * 1.2) + 20000).gas_used)

    def _addr(self, m):
        return self.pinned[3][m]

    def _my_share(self, view, rnd, j):
        from chainfl.beacon import _ctx, deals_on_board
        from secure import ristretto as rt
        from secure import vss
        deal = deals_on_board(view, rnd).get(j)
        if deal is None:
            return None
        try:
            y = rt.scalar_from_bytes(self.box.decrypt(self.pinned[2][j], _ctx(rnd, j, self.index),
                                                      deal["boxes"][self.index]))
            if vss.verify(self.index, y, deal["commitments"]):
                return y
        except Exception:
            pass
        for author, (jj, mm), y in view.entries("beacon_open", rnd):
            if author == jj == j and mm == self.index and vss.verify(self.index, y, deal["commitments"]):
                return y
        return None

    def _refuses(self, view, rnd):
        from chainfl.relay import EquivocationError
        try:
            view.check(rnd, "setup")
            return None
        except EquivocationError as e:
            return str(e)

    def op_beacon_fault(self, name, rnd):
        self.beacon_faults.setdefault(name, set()).add(int(rnd))
        return True

    def op_beacon(self, rnd, step, log, n, t):
        """One step of the round's beacon for this member as dealer and as receiver (see
        chainfl/beacon.py for the protocol). Reads the relayed posts as its own verified view,
        sends its own transactions, and returns its signed posts for the board."""
        from chainfl.beacon import _ctx, deals_on_board, qualified_dealers, valid_reveals
        from chainfl.chainboard import _b32, encode_deal
        from secure import ristretto as rt
        from secure import vss
        rnd, me, members = int(rnd), self.index, list(range(1, n + 1))
        posts, gas, alarm = [], {}, None
        faults = {k for k, rs in self.beacon_faults.items() if rnd in rs}

        def g(label, v):
            gas.setdefault(label, []).append(v)
        if step == "deal":
            s_j = rt.random_scalar()
            shares, commitments = vss.deal(s_j, t, members)
            self.beacon_state[rnd] = (s_j, shares)
            boxes = {}
            for m in members:
                y = shares[m]
                if "bad_share" in faults and m != me:
                    y = (y + 1) % rt.L
                boxes[m] = self.box.encrypt(self.pinned[2][m], _ctx(rnd, me, m), rt.scalar_bytes(y))
            value = {"commitments": commitments, "boxes": boxes}
            posts.append(self._bpost("beacon_deal", rnd, me, value))
            g("beacon postDeal", self._btx("postDeal", rnd, encode_deal(value, n)))
        elif step == "complain":
            view = self._board_view(rnd, log)
            deals = deals_on_board(view, rnd)
            for j in members:
                if j != me and (j not in deals or self._my_share(view, rnd, j) is None):
                    posts.append(self._bpost("beacon_complaint", rnd, (me, j), None))
                    g("beacon postComplaint", self._btx("postComplaint", rnd, self._addr(j)))
        elif step == "answer":
            view = self._board_view(rnd, log)
            st = self.beacon_state.get(rnd)
            if st is not None and "ignore_complaints" not in faults:
                for author, (m, jj), _ in view.entries("beacon_complaint", rnd):
                    if jj == me and author == m:
                        posts.append(self._bpost("beacon_open", rnd, (me, m), st[1][m]))
                        g("beacon answerComplaint", self._btx("answerComplaint", rnd, self._addr(m), _b32(st[1][m])))
        elif step == "reveal":
            view = self._board_view(rnd, log, self._slot_keys(rnd))
            alarm = self._refuses(view, rnd)
            if alarm is None and me in qualified_dealers(view, rnd, n, t) and "withhold" not in faults:
                s_j = self.beacon_state[rnd][0]
                if "wrong_reveal" in faults:
                    s_j = (s_j + 1) % rt.L
                posts.append(self._bpost("beacon_reveal", rnd, me, s_j))
                g("beacon postReveal", self._btx("postReveal", rnd, _b32(s_j)))
        elif step == "recon":
            view = self._board_view(rnd, log, self._slot_keys(rnd))
            alarm = self._refuses(view, rnd)
            if alarm is None:
                revealed = valid_reveals(view, rnd, deals_on_board(view, rnd))
                for j in qualified_dealers(view, rnd, n, t):
                    if j in revealed or j == me:
                        continue
                    y = self._my_share(view, rnd, j)
                    if y is not None:
                        posts.append(self._bpost("beacon_recon", rnd, (j, me), y))
                        g("beacon postReconShare", self._btx("postReconShare", rnd, self._addr(j), _b32(y)))
        self.beacon_state = {r: v for r, v in self.beacon_state.items() if r >= rnd - 1}
        return {"posts": posts, "gas": gas, "alarm": alarm}

    # ------------------------------------------------------------ attestations of its own MPC outputs
    def op_attest(self, rnd, what):
        """Sign a digest of what this member's own observer client received from the MPC (the
        coordinator never signs for a member)."""
        import hashlib
        from mpc.screen_mpc import parse_begin
        from secure.signing import canon
        info = self.rounds.get(int(rnd))
        if info is None:
            return None
        cfg = self.mcfg
        if what in ("link", "zk"):
            if "begin" not in info:
                return None
            outs = parse_begin(info["begin"], cfg["n"], cfg["k"], cfg["c"], cfg["zk"], True, cfg["parties"],
                               cfg["prime"])
            if what == "link":
                dig = hashlib.sha256(b"bcfl-link|" + canon([int(x) for x in outs["link"]])).digest()
            else:
                dig = hashlib.sha256(b"bcfl-zkout|" + canon([outs["coef"], outs["V1"], outs["V2"],
                                                            [bool(b) for b in outs["in_range"]]])).digest()
            kind = "verdict_attest"
        elif what == "verdicts":
            if "decide" not in info:
                return None
            dig = hashlib.sha256(b"bcfl-verdicts|" + canon([int(x) for x in info["decide"]])).digest()
            kind = "verdict_attest"
        elif what == "total":
            if "total" not in info:
                return None
            dig = hashlib.sha256(b"bcfl-total|" + canon([int(x) for x in info["total"]])).digest()
            kind = "total_attest"
        else:
            raise ValueError(what)
        return self._bpost(kind, int(rnd), (what, self.index), dig)

    def _own_checks(self, rnd, info, pub, outs):
        """What the MPC's public 'present' and 'valid' inputs should have been, computed by this
        member from the round's board -- the signed posts the coordinator relayed, checked against
        the chain's anchors -- and from its own observer output. Returns (expected pres bits,
        what was checked) or raises RuntimeError (the round is then void for this member)."""
        from chainfl.beacon import seed_from_board
        from chainfl.relay import EquivocationError
        from server.aggregation_alg import secaggField as sf
        from server.aggregation_alg.secaggVSS import qualified_clients
        from server.aggregation_alg.zkSecAgg import ZKRound, pair_liars
        if getattr(self, "pinned", None) is None:
            raise RuntimeError("no pinned committee / server keys")
        n, k = self.mcfg["n"], self.mcfg["k"]
        view = self._board_view(rnd, pub["log"], info["sig_pks"])
        try:
            for phase in ("setup", "uploads", "outcome"):
                view.check(rnd, phase)
        except EquivocationError as e:
            raise RuntimeError(f"relayed board does not match the chain: {e}")
        t = pub.get("secagg_t")
        qualified = qualified_clients(view, rnd, n, t) if t else list(range(n))
        nuls = info["nuls"]
        qualified = [i for i in qualified if i < len(nuls)]
        checked = {"qualified": len(qualified), "proofs": 0}
        liars = set()
        valid = {i: True for i in qualified}
        if self.mcfg["zk"]:
            liars = set(pair_liars(view, rnd, qualified, pub["d"]))
            seed = seed_from_board(view, rnd, pub["beacon_n"], pub["beacon_t"])
            hs = sf.sketch_params_from_seed(seed, pub["d"], k)
            zr = ZKRound(n, pub["d"], pub["rows"], view, rnd, None, None, self.mcfg["prime"])
            zr.set_round_params(seed, hs)
            for i in qualified:
                if i in liars:
                    continue
                valid[i] = bool(zr.verify_mpc(i, outs, k))
                checked["proofs"] += 1
        exp = [0] * n
        for i in qualified:
            if i in liars or not valid[i]:
                continue
            link_ok = outs["link"][i] == int(self.view.upload_info[(rnd, nuls[i])]["linkCommit"]) % self.mcfg["prime"]
            exp[i] = int(link_ok)
        checked["liars"] = sorted(liars)
        checked["invalid"] = sorted(i for i in qualified if not valid[i])
        return exp, checked

    def op_post_verdict(self, rnd, ran, public=None):
        """The member's own verdicts: from what its observer client received from the MPC, from
        the chain (link commitments, anchors) and from its own check of the round's board (who is
        in the round, whose proof verifies) -- never from the coordinator's word. If the MPC's
        'present' bits differ from what this member computed, the coordinator fed the MPC wrong
        public inputs: the member posts the void root."""
        from chainfl.anonledger import post_verdicts
        from mpc.screen_mpc import parse_begin
        self.view.sync()
        if self.ledger.verdictFinal(rnd):
            return {"posted": False, "void": None}
        info = self.rounds.get(rnd)
        verdicts, why, checked = None, None, None
        if not ran or info is None or "decide" not in info:
            why = "no MPC decision this round"
        elif public is None:
            why = "no round data to check"
        else:
            cfg = self.mcfg
            n, p_ = cfg["n"], cfg["prime"]
            outs = parse_begin(info["begin"], n, cfg["k"], cfg["c"], cfg["zk"], True, cfg["parties"], p_)
            dec = info["decide"]
            s_ok, c_ok, flag, pres = dec[:n], dec[n:2 * n], dec[2 * n:3 * n], dec[3 * n:4 * n]
            nuls = info["nuls"]
            faulted, _ = self._resolve(rnd)          # Step 0: the clients' unanswered share complaints
            dropped = {s for s, nul in enumerate(nuls) if nul in faulted}
            info["share_faulted"] = sorted(dropped)
            fault_parties = sorted({q for s in range(len(nuls)) for q in range(cfg["parties"])
                                    if s not in dropped and info["commits"][s] is not None
                                    and outs["cm"][q][s] != int(info["commits"][s][q]) % p_})
            info["fault_parties"] = fault_parties        # Step 1: whom this member can vote out
            fault = bool(fault_parties)
            try:
                exp, checked = self._own_checks(rnd, info, public, outs)
                for s in dropped:
                    exp[s] = 0
                checked["share_faulted"] = sorted(dropped)
            except Exception as e:                    # cannot check: no verdicts from this member
                exp, why = None, f"own check failed: {e}"
            if fault:
                why = "a member changed a share"
            elif exp is not None and [int(x) for x in pres] != exp:
                why = (f"MPC present bits {[int(x) for x in pres]} differ from this member's own check {exp}")
            elif exp is not None:
                verdicts = {}
                for s, nul in enumerate(nuls):
                    ok = exp[s] == 1 and s_ok[s] == 1 and c_ok[s] == 1 and flag[s] == 0
                    verdicts[nul] = Z.ACCEPTED if ok else Z.REJECTED
        self.last_why = why
        out = {"void": verdicts is None, "why": why, "checked": checked}
        try:
            tx = post_verdicts(self.ledger, self.view, self.acct, rnd, verdicts)
        except Exception as e:                        # finalised in the meantime by other members
            if "verdicts final" in str(e):
                return dict(out, posted=False)
            raise
        return dict(out, posted=True, gas=int(tx.gas_used))

    def op_stop(self):
        if self.party is not None:
            try:
                self.party.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.party.kill()
        return True


def _no_legacy_chain():
    """The VeryFL client classes import chainfl.interact, which at import loads the Brownie
    project, connects and deploys the legacy contracts from the node's first account. An agent
    has its own chain connection (anonledger.connect) and must not do that, so the module is a
    stub here."""
    import types
    stub = types.ModuleType("chainfl.interact")

    class chainProxy:                                   # noqa: N801 - the name the trainers import
        pass
    stub.chainProxy, stub.chain_proxy = chainProxy, None
    sys.modules["chainfl.interact"] = stub


def _no_torch():
    """A process that never trains (a committee member; a client of the synthetic protocol
    test) does not need PyTorch: the aggregation helpers it imports only reach it through the
    VeryFL client base class, which is stubbed here (13 processes x torch does not fit small
    machines)."""
    import types
    if "client.clients" not in sys.modules:
        stub = types.ModuleType("client.clients")
        stub.Client = object
        sys.modules["client.clients"] = stub


def main():
    _no_legacy_chain()
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", choices=["client", "member"], required=True)
    ap.add_argument("--index", type=int, required=True)
    ap.add_argument("--coord-port", type=int, required=True)
    ap.add_argument("--share-port", type=int)
    ap.add_argument("--standby", action="store_true")
    a = ap.parse_args()
    if a.role == "member":
        _no_torch()
    agent = ClientAgent(a.index) if a.role == "client" else MemberAgent(a.index, a.share_port, a.standby)
    conn = c2net.connect(a.coord_port)
    conn.send({"role": a.role, "index": a.index, **agent.op_hello()})
    while True:
        req = conn.recv()
        op = req.pop("op")
        try:
            res = getattr(agent, "op_" + op)(**req)
        except Exception:
            res = {"error": traceback.format_exc(limit=6)}
        conn.send(c2net.to_wire(res))
        if op == "stop":
            break


if __name__ == "__main__":
    main()
