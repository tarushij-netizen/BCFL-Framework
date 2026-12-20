"""
C2 Phase 4: AnonSystem with every client and every committee member in its own process
(chainfl/c2agent.py). Same interface as AnonSystem (Task and the hardened round use either);
what changes is who holds what:

  coordinator (this object, in the training process): the server and relayer accounts; it submits
     the upload proofs, closes rounds, relays joins/updates/claims/exits and payouts, and funds
     accounts. It never holds a client's secret, states, tag or rho, and it does not post verdicts.
  client agents: one per client (plus idle Sybil accounts), see ClientAgent.
  member agents: one per committee member: its chain account (C1 board posts, verdict roots), its
     MPC party (its private input = the tag/rho shares it received) and its MPC observer.

Needs --screening mpc (the members' verdicts come from their own MPC outputs).
"""
import os

import numpy as np
import subprocess
import sys
import time

from chainfl import c2net
from chainfl import zkstate as Z
from chainfl.anonledger import PARAMS, ChainView, close_round, connect, deploy, send, submit_uploads
from chainfl.anonsystem import AnonSystem, RoundSlots, tier_weights
from secure.channel import KeyPair
from secure.signing import Identity

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class MemberProxy:
    """Stands for a committee member's account in ChainBoard: its posts go to the member's process."""

    def __init__(self, peer):
        self.peer = peer
        self.address = peer.hello["address"]

    def agent_tx(self, fn, args):
        return self.peer.call("tx", fn=fn, args=args)

    def __str__(self):
        return self.address


class RemoteBeacon:
    """BeaconCommittee's interface for the hardened round, with every dealer in its own member
    process (MemberAgent.op_beacon): each member draws its secret, deals it, decrypts its own
    shares, complains, answers, checks the setup anchor on chain, reveals and helps rebuild, and
    sends its own transactions. The coordinator only relays the members' signed posts to the board
    and hands each member the round's posts so far; the seed is computed from the board alone."""

    def __init__(self, system, board, n, t):
        self.sys, self.board, self.n, self.t = system, board, n, t
        self.members = list(range(1, n + 1))
        self.alarms = []
        self.ids = None                      # nothing to sign here: each member signs its own posts

    def _log(self, rnd):
        from chainfl.board import CLOSED_KINDS, OPEN_KINDS
        base = getattr(self.board, "base", self.board)
        return [(kind, a, k, v, sg) for kind in sorted(OPEN_KINDS | CLOSED_KINDS)
                for a, k, v, sg in base.signed_entries(kind, rnd)]

    def _step(self, rnd, step):
        log = [] if step == "deal" else self._log(rnd)
        replies = c2net.call_all(self.sys.members, "beacon", rnd=rnd, step=step, log=log, n=self.n, t=self.t)
        for m, r in zip(self.members, replies):
            for label, gs in r["gas"].items():
                self.sys.gas.setdefault(label, []).extend(gs)
            if r["alarm"]:
                from chainfl.relay import EquivocationError
                self.alarms.append((m, EquivocationError(("member", m), rnd, "setup", r["alarm"])))
            for kind, _r, author, key, value, sig in r["posts"]:
                self.board.post(kind, rnd, author, key, value, sig)

    def run_open_phase(self, rnd):
        for step in ("deal", "complain", "answer"):
            self._step(rnd, step)

    def run_closed_phase(self, rnd):
        from chainfl.beacon import seed_from_board
        self._step(rnd, "reveal")
        self._step(rnd, "recon")
        return seed_from_board(self.board, rnd, self.n, self.t)


SHARE_WINDOW = 10      # seconds closeRound waits for share checks / answers (Step 0; AnonLedger.shareWindow)


class ProcessAnonSystem(AnonSystem):
    def __init__(self, n_clients, malicious=(), epoch_len=Z.E, out_prefix="results/run_onchain", sybil=0,
                 rep_init=0.75, rep_tau=0.6, probation=0, reward_tau=0.9, fund_per_epoch=10 ** 18,
                 committee_size=5, threshold=3, beta=0.7, penalty=0.5, base_port=None, log_dir=None,
                 remote_clients=True, standby=0, member_deadline=None, history_backup=None):
        if epoch_len != Z.E:
            raise ValueError(f"--epoch-len must be {Z.E}: the circuits are compiled for E = {Z.E}")
        if abs(beta - Z.BN / Z.BD) > 1e-9 or abs(penalty - Z.PN / Z.PD) > 1e-9:
            raise ValueError(f"the circuits use beta {Z.BN}/{Z.BD} and penalty {Z.PN}/{Z.PD}")
        self.proj = connect()
        from brownie import accounts
        self.n, self.malicious, self.out_prefix = n_clients, set(malicious), out_prefix
        self.remote_clients = bool(remote_clients)       # R3: every client runs its C1 part itself
        self.fund_per_epoch = fund_per_epoch
        self.server, self.relayer = accounts[0], accounts[1]
        sc = Z.SCALE
        self.params = dict(PARAMS, initRep=int(round(rep_init * sc)), tauAgg=int(round(rep_tau * sc)),
                           probation=int(probation), rewardTau=int(round(reward_tau * sc)))
        self.params["thr1"] = max(self.params["thr1"], self.params["tauAgg"])
        self.params["thr2"] = max(self.params["thr2"], self.params["thr1"])
        self.params["rt1"] = max(self.params["rt1"], self.params["rewardTau"])
        self.params["rt2"] = max(self.params["rt2"], self.params["rt1"])
        self.tier_w = tier_weights(self.params)
        self.gas, self.rejoins, self.paid_to, self.claims = {}, {}, {}, {}
        self.proof_seconds = 0.0
        self.proof_ms = {}                               # circuit -> each proof's time, as its client measured it
        self.c2_wall = []                                # per round: wall time of begin_round + end_round
        self.member_reports = {}                         # round -> each posting member's report (void, why, checked)
        self._mpc_rounds = set()
        self.mpc = None

        # ---------------------------------------------------------------- the processes
        c2net.authkey()                                  # one key for this run's channels
        base = int(base_port or os.environ.get("BCFL_C2_PORT", 15100))
        self.log_dir = log_dir or os.path.join(os.path.dirname(out_prefix) or ".", "c2agents")
        os.makedirs(self.log_dir, exist_ok=True)
        listener = c2net.listen(base)
        # Step 1: `standby` extra member processes wait in the chain's standby queue
        n_all = committee_size + int(standby)
        all_ports = [base + 1 + m for m in range(n_all)]
        self.member_ports = all_ports[:committee_size]
        self._procs, self._member_proc = [], {}
        roles = [("member", m + 1) for m in range(n_all)] + \
                [("client", c) for c in range(n_clients)] + [("client", n_clients + s) for s in range(sybil)]
        env = dict(os.environ)
        for role, idx in roles:
            cmd = [sys.executable, "-m", "chainfl.c2agent", "--role", role, "--index", str(idx),
                   "--coord-port", str(base)]
            if role == "member":
                cmd += ["--share-port", str(all_ports[idx - 1])] + (["--standby"] if idx > committee_size else [])
            log = open(os.path.join(self.log_dir, f"{role}{idx}.log"), "w")
            # own session: a member and its MPC party can be stopped together (a crash, Step 1 test)
            pr = subprocess.Popen(cmd, cwd=_ROOT, env=env, stdout=log, stderr=subprocess.STDOUT,
                                  start_new_session=(role == "member"))
            self._procs.append(pr)
            if role == "member":
                self._member_proc[idx] = pr
        peers = {}
        for _ in roles:
            conn = listener.accept()
            hello = conn.recv()
            peers[(hello["role"], hello["index"])] = c2net.Peer(conn, hello["role"], hello["index"], hello)
        listener.close()
        deadline = member_deadline if member_deadline is not None else float(os.environ.get("BCFL_C2_DEADLINE", 600))
        for (role, idx), p in peers.items():
            if role == "member":
                p.deadline = deadline                    # Step 1: a member that does not answer is down
                p.port = all_ports[idx - 1]
        self.members = [peers[("member", m + 1)] for m in range(committee_size)]
        self.standbys = [peers[("member", m + 1)] for m in range(committee_size, n_all)]
        self.committee_version = 0
        self.seat_changes = []                           # Step 1: [(round, seat, old idx, new idx, reason)]
        self.committee_listeners = []                    # called after a seat change (the aggregator)
        self.down = set()                                # seats whose member is down this round
        # Step 1: back up the MPC's collusion history with the members (on when there are standbys)
        self.history_backup = bool(standby) if history_backup is None else bool(history_backup)
        self.client_peers = [peers[("client", c)] for c in range(n_clients)]
        self.sybil_peers = [peers[("client", n_clients + s)] for s in range(sybil)]
        self.sybils = self.sybil_peers
        self.committee = [MemberProxy(p) for p in self.members]

        # ---------------------------------------------------------------- chain
        for p in self.members + self.standbys:
            self.server.transfer(p.hello["address"], "10 ether", silent=True)
        for p in self.client_peers + self.sybil_peers:
            self.server.transfer(p.hello["address"], self.params["stake"] + 10 ** 17, silent=True)
        self.ledger = deploy(self.server, self.committee, threshold, self.params, share_window=SHARE_WINDOW)
        self.share_reports = {}                          # round -> each member's complaints (Step 0)
        self.view = ChainView(self.ledger)
        for p in self.members + self.standbys:
            p.call("init", ledger=self.ledger.address)
        for p in self.client_peers + self.sybil_peers:
            p.call("init", ledger=self.ledger.address, member_ports=self.member_ports, remote=self.remote_clients)
        self.owner = [(c, p) for c, p in enumerate(self.client_peers)] + [("sybil", p) for p in self.sybil_peers]
        for who, p in self.owner:
            self._enrol(p)

    # ------------------------------------------------------------------ helpers
    def _relay(self, payload, label):
        tx = send(getattr(self.ledger, payload["fn"]), *payload["args"], sender=self.relayer)
        self._gas(label, tx)
        self._proof(label, payload.get("ms", 0))
        return tx

    def _proof(self, label, ms):
        circuit = "update" if label in ("update", "exit") else label
        self.proof_seconds += ms / 1000
        self.proof_ms.setdefault(circuit, []).append(ms)

    def _enrol(self, p):
        self.gas.setdefault("register", []).append(p.call("register")["gas"])
        self._relay(p.call("join_payload"), "join")
        p.call("joined")

    def rep_of(self, c):
        r = self.client_peers[c].call("rep")
        return r / Z.SCALE

    def rejoin(self, c):
        p = self.client_peers[c]
        self.rejoins[c] = self.rejoins.get(c, 0) + 1
        addr = p.call("rejoin")["address"]
        self.server.transfer(addr, self.params["stake"] + 10 ** 17, silent=True)
        self._enrol(p)

    # ------------------------------------------------------------------ MPC (the members run it)
    def attach_mpc(self, mpc):
        """Start the screening MPC with the committee: every member runs its own party and
        observer; this side only connects the coordinator and the clients' sketch inputs."""
        mpc.prepare()
        os.makedirs(mpc.log_dir, exist_ok=True)
        hb = getattr(mpc, "hb", 0)
        restore_round = None
        if hb:                                           # Step 1: the newest backup most members hold
            held = [r for r in c2net.call_all(self.members, "backup_round") if r is not None]
            if held:
                restore_round = max(set(held), key=lambda r: (held.count(r), r))
        holders = []
        tag = f"_{mpc.restarts}" if getattr(mpc, "restarts", 0) else ""
        for q, p in enumerate(self.members):
            argv, cwd = mpc.party_command(q)
            if p.call("start_party", argv=argv, cwd=cwd, log=os.path.join(mpc.log_dir, f"party{q}{tag}.log"),
                      hb=hb, restore_round=restore_round):
                holders.append(q)
        mpc.start()
        for o, p in enumerate(self.members):
            p.call("connect_observer", root=mpc.root, port=mpc.port, parties=mpc.parties,
                   client_id=mpc.n + 1 + o, n=mpc.n, k=mpc.k, c=mpc.c, zk=mpc.zk, prime=mpc.prime)
        mpc.feed = self._feed
        mpc.observe = lambda stage, cnt: c2net.call_all(self.members, "observe", stage=stage, count=cnt)
        if hb:
            ok = mpc.restore(holders)
            self.restores = getattr(self, "restores", [])
            self.restores.append(dict(round=restore_round, holders=[q + 1 for q in holders], kept=ok))
        if self.remote_clients:                          # R3: each slot's process inputs its own sketch
            mpc.client_input = self.c1_mpc_input
        self.mpc = mpc
        return mpc

    def _feed(self, rnd):
        self._mpc_rounds.add(rnd)
        c2net.call_all(self.members, "feed", rnd=rnd)

    # ------------------------------------------------------------------ rounds
    def begin_round(self, rnd):
        t0 = time.perf_counter()
        slots = self._begin_round(rnd)
        self.c2_wall.append(time.perf_counter() - t0)
        return slots

    def _begin_round(self, rnd):
        if rnd % Z.E == 0:
            self._gas("fund", send(self.ledger.fund, rnd // Z.E, sender=self.server, value=self.fund_per_epoch))
        replies = c2net.call_all(self.client_peers, "round_entry", rnd=rnd)
        rows = []
        for c, r in enumerate(replies):
            if r is None:
                continue
            self._proof("upload", r["ms"])
            rows.append((r["entry"][4], c, r))
        g = submit_uploads(self.ledger, self.server, rnd, [r["entry"] for _, _, r in rows])
        self.gas.setdefault("submitUploads (per upload)", []).append(g // max(1, len(rows)))
        self.view.sync()
        slots = RoundSlots(rnd)
        from chainfl.anonsystem import round_key_hash
        slots.sig_pks, slots.box_pks, slots.pub = {}, {}, {}
        for s, (nul, c, r) in enumerate(sorted(rows, key=lambda x: x[0])):
            if bytes(self.view.upload_info[(rnd, nul)]["uploadHash"]) != round_key_hash(rnd, r["sig_pk"], r["box_pk"],
                                                                                     r["commits"]):
                raise RuntimeError(f"round {rnd}: slot {s}'s round keys differ from the chain")
            slots.order.append(c)
            slots.nullifiers.append(nul)
            slots.tiers.append(r["entry"][7])
            slots.links.append(r["entry"][6])
            slots.sig_pks[s], slots.box_pks[s] = r["sig_pk"], r["box_pk"]
            slots.pub[s] = (r["sig_pk"], r["box_pk"], list(r["commits"]))
            if not self.remote_clients:            # C1's client role simulated here: the keys are given
                slots.ids[s], slots.boxes[s] = Identity(r["sig_sk"]), KeyPair(r["box_sk"])
            slots.share_commits[s] = list(r["commits"])
        self._share_check(rnd, slots, [self.client_peers[c] for _, c, _ in rows])
        return slots

    def _share_check(self, rnd, slots, peers):
        """Step 0, before the round closes: every member checks its shares and posts its share
        check; the clients complained about answer (the opened share, through the relayer)."""
        pub = [(slots.nullifiers[s], *slots.pub[s]) for s in range(len(slots.nullifiers))]
        reps, down = c2net.call_alive(self.members, "check_shares", rnd=rnd, slot_pub=pub)
        if down:                                         # Step 1: the round cannot run without them
            self.down |= {m + 1 for m in down}
            slots.void = f"member(s) {sorted(m + 1 for m in down)} did not answer"
            return
        self.share_reports[rnd] = {m + 1: r.get("complaints") for m, r in enumerate(reps)}
        for r in reps:
            if r.get("gas"):
                self.gas.setdefault("postShareCheck", []).append(r["gas"])
        if not any(r.get("complaints") for r in reps):
            return
        for pays in c2net.call_all(peers, "share_answers", rnd=rnd):
            for pay in pays or []:
                self._gas("answerShareComplaint", send(getattr(self.ledger, pay["fn"]), *pay["args"],
                                                       sender=self.relayer))

    # ------------------------------------------------------------------ C2 R3: clients run their C1 part
    def setup_remote(self, cfg, training=None, global_state=None):
        """Every client agent gets the round's public parameters (and its training setup: shard
        indices, model, trainer) and the initial global model."""
        self._c1cfg = dict(cfg)
        for c, p in enumerate(self.client_peers):
            cc = dict(cfg, malicious=c in self.malicious,
                      training=None if training is None else training[c])
            p.call("setup_c1", cfg=cc)
            if global_state is not None:
                p.call("set_global", state=global_state)
        for p in self.sybil_peers:
            p.call("setup_c1", cfg=dict(cfg, malicious=True, training=None))

    def set_c1_attack(self, c1_attack, attack):
        """Test hook: every malicious client switches its C1 attack."""
        for c, p in enumerate(self.client_peers):
            if c in self.malicious:
                p.call("set_attack", c1_attack=c1_attack, attack=attack)

    def train(self, rnd, local_states=None):
        """Every client trains (in parallel, in its own process); local_states: the synthetic
        protocol test hands each client its model instead."""
        for c, p in enumerate(self.client_peers):
            p.send("train", rnd=rnd, local_state=None if local_states is None else local_states[c])
        for p in self.client_peers:
            p.recv()

    @staticmethod
    def _log_for(relay, rnd, reader):
        from chainfl.board import CLOSED_KINDS, OPEN_KINDS
        view = relay.view(reader)
        return [(kind, a, k, v, sg) for kind in sorted(OPEN_KINDS | CLOSED_KINDS)
                for a, k, v, sg in view.signed_entries(kind, rnd)]

    def c1_step(self, rnd, step, relay, slots, only=None, **kw):
        """One C1 step of every slot (or of `only`), run by each slot's own process with its own
        view of the relayed board; their signed posts go to the board. The coordinator reaches a
        slot's process by the order it knows (one machine; in a deployment an anonymous channel
        per slot). Returns {slot: reply}."""
        self._cur = (relay, slots)
        targets = list(range(slots.n)) if only is None else sorted(only)
        peers = {s: self.client_peers[slots.order[s]] for s in targets}
        for s in targets:
            peers[s].send("c1", rnd=rnd, step=step, log=self._log_for(relay, rnd, ("client", s)),
                          slot_pub=slots.pub, **kw)
        out = {s: peers[s].recv() for s in targets}
        for s in targets:
            for kind, _r, author, key, value, sig in out[s].get("posts", []):
                relay.post(kind, rnd, author, key, value, sig)
        return out

    def c1_mpc_input(self, rnd, present):
        """The MPC's callback: each present slot's process inputs its own sketch."""
        relay, slots = self._cur
        self.c1_step(rnd, "mpc_input", relay, slots, only=[s for s, p in enumerate(present) if p and s < slots.n])

    def dump_plain(self, rnd, out_dir, weights, accepted, extra=None):
        """Evaluation only (linkage attacks, test references): the sketches and class inputs the
        slots fed the MPC, as a plaintext screening would have seen them; the server itself never
        has them. Same file layout as sketchSecAgg._dump."""
        from server.aggregation_alg import secaggField as sf
        from server.aggregation_alg.sketchSecAgg import sketchSecAggAggregator as A
        relay, slots = self._cur
        out = self.c1_step(rnd, "eval_sketch", relay, slots)
        n, k = self.mpc.n, self.mpc.k
        w = [1.0] * n if weights is None else [max(float(x), 1e-12) for x in weights]
        sk = [np.array(out[s]["sketch"] or [0] * k, dtype=np.int64) if s in out else np.zeros(k, dtype=np.int64)
              for s in range(n)]
        qs = [out[s]["q"] if s in out else [] for s in range(n)]
        prof = [A._profile_from_q(q) for q in qs] if all(qs) else None
        os.makedirs(out_dir, exist_ok=True)
        np.savez(os.path.join(out_dir, f"round_{rnd:03d}.npz"),
                 sketches=np.stack([sf.decode_int(v) / w[i] for i, v in enumerate(sk)]),
                 sketch_ints=np.stack(sk), weights=np.asarray(w, dtype=np.float64),
                 profiles=np.stack(prof) if prof else np.zeros((0,)), accepted=np.array(accepted, dtype=int),
                 **(extra or {}))

    def c1_collude(self, rnd, victim, malicious_slots):
        relay, slots = self._cur
        out = self.c1_step(rnd, "collude", relay, slots, only=sorted(malicious_slots), victim=victim)
        return {s: r.get("share") for s, r in out.items()}

    def c1_deliver(self, rnd, sent, keys, honest):
        """Each slot's process checks the model it was sent against the anchors itself; one that
        refuses then gets the honest model (any honest party can serve it) and checks that."""
        relay, slots = self._cur
        refused = []
        for s in range(slots.n):
            self.client_peers[slots.order[s]].send("c1", rnd=rnd, step="model", log=self._log_for(relay, rnd, ("client", s)),
                                                   slot_pub=slots.pub, state=sent[s], keys=keys)
        for s in range(slots.n):
            if not self.client_peers[slots.order[s]].recv()["accepted"]:
                refused.append(s)
        for s in refused:
            r = self.client_peers[slots.order[s]].call("c1", rnd=rnd, step="model", log=self._log_for(relay, rnd, ("client", s)),
                                                       slot_pub=slots.pub, state=honest, keys=keys)
            if not r["accepted"]:
                raise RuntimeError(f"round {rnd}: slot {s} refused the honest global model too")
        return refused

    members_send_beacon = True                           # ChainBoard: members send their own beacon txs

    def member_keys(self):
        """{m: signing pk} of the members (each generated its key in its own process)."""
        return {m + 1: p.hello["sign_pk"] for m, p in enumerate(self.members)}

    def beacon(self, board):
        return RemoteBeacon(self, board, len(self.members), int(self.ledger.threshold()))

    def pin_keys(self, members, server, version=0):
        """The committee's signing and box keys, the server's signing key and the members'
        addresses, pinned in every member once (a key registry on chain in a deployment).
        Step 1: pinned again after a seat change, for the chain's new committee version."""
        boxes = {m + 1: p.hello["box_pk"] for m, p in enumerate(self.members)}
        addrs = {m + 1: p.hello["address"] for m, p in enumerate(self.members)}
        ok = c2net.call_all(self.members, "pin_keys", members=members, server=server, boxes=boxes, addresses=addrs,
                            version=version)
        if not all(ok):
            raise RuntimeError("a member refused the keys (not its own, or they differ from the pinned ones)")
        if self.remote_clients:
            ok = c2net.call_all(self.client_peers + self.sybil_peers, "pin_keys", members=members, server=server,
                                version=version)
            if not all(ok):
                raise RuntimeError("a client refused the keys (they differ from the pinned ones)")

    def attest(self, m, rnd, what):
        """Member m's own signed attestation of what its observer received (None: it saw nothing)."""
        return self.members[m - 1].call("attest", rnd=rnd, what=what)

    def beacon_fault(self, m, name, rnd):
        return self.members[m - 1].call("beacon_fault", name=name, rnd=rnd)

    @staticmethod
    def _round_payload(rnd, public):
        """The round's signed posts as the coordinator relays them (each member checks them
        against the chain's anchors and the signatures itself) and the public round parameters."""
        if public is None or public.get("rnd") != rnd:
            return None
        from chainfl.board import CLOSED_KINDS, OPEN_KINDS
        base = public["board"]
        log = [(kind, a, k, v, sg) for kind in sorted(OPEN_KINDS | CLOSED_KINDS)
               for a, k, v, sg in base.signed_entries(kind, rnd)]
        return dict({k: public[k] for k in ("rows", "d", "secagg_t", "beacon_n", "beacon_t")}, log=log)

    def end_round(self, rnd, slots, accepted_slots, public=None):
        """The members post the verdict root themselves (from their own MPC outputs); a round
        without an MPC run (stopped before it) is void."""
        t0 = time.perf_counter()
        self._end_round(rnd, self._round_payload(rnd, public))
        if self.c2_wall:
            self.c2_wall[-1] += time.perf_counter() - t0

    def _end_round(self, rnd, payload=None):
        if not self.ledger.roundClosed(rnd):
            self._gas("closeRound", close_round(self.ledger, self.server, rnd))
        ran = rnd in self._mpc_rounds and (self.mpc is None or rnd not in self.mpc.closed_early)
        for m, p in enumerate(self.members):
            if self.ledger.verdictFinal(rnd):
                break
            if (m + 1) in self.down:
                continue
            try:
                r = p.call("post_verdict", rnd=rnd, ran=ran, public=payload)
            except c2net.AgentDown:
                self.down.add(m + 1)
                continue
            self.member_reports.setdefault(rnd, []).append(dict(r, member=m + 1))
            if r.get("posted"):
                self.gas.setdefault("postVerdictRoot", []).append(r["gas"])
        if not self.ledger.verdictFinal(rnd):
            raise RuntimeError(f"round {rnd}: the committee did not finalise the verdict root")
        self._replace_seats(rnd)
        if (rnd + 1) % Z.E == 0:
            self._end_epoch(rnd // Z.E)

    # ------------------------------------------------------------------ Step 1: seat changes
    def _replace_seats(self, rnd):
        """After a void round: the members vote out a member that is down (reason 2) or that
        changed a share (reason 1); each checks the reason itself before it votes. A seat changes
        only when `threshold` of them agree; then the next standby takes it."""
        faults = {}
        for m in sorted(self.down):
            faults[m] = 2
        alive = [(m, p) for m, p in enumerate(self.members) if (m + 1) not in self.down]
        seen, _ = c2net.call_alive([p for _, p in alive], "fault_parties", rnd=rnd)
        for qs in seen:                                  # each member's own view (it votes on that)
            for q in qs or []:
                faults.setdefault(q + 1, 1)
        if not faults:
            return
        self.seat_faults = getattr(self, "seat_faults", {})
        self.seat_faults[rnd] = dict(faults)
        if int(self.ledger.memberStake()) == 0 or int(str(self.ledger.nextStandby()), 16) == 0:
            return                                       # no standby: nobody can take the seat
        before = int(self.ledger.committeeVersion())
        for seat, reason in sorted(faults.items()):
            if int(str(self.ledger.nextStandby()), 16) == 0:
                break
            voters = [p for m, p in enumerate(self.members) if (m + 1) != seat and (m + 1) not in self.down]
            for p in voters:
                if str(self.ledger.committee(seat - 1)) != str(self.members[seat - 1].hello["address"]):
                    break                                # replaced already
                try:
                    v = p.call("vote_replace", rnd=rnd, seat=seat, reason=reason)
                except c2net.AgentDown:
                    continue
                if v.get("voted"):
                    self.gas.setdefault("voteReplace", []).append(v["gas"])
        if int(self.ledger.committeeVersion()) != before:
            self._reseat(rnd, faults)

    def _reseat(self, rnd, faults):
        """The chain changed seats: the standby processes take them, the MPC restarts with the
        new committee, and every member, client and the board registry pin the new keys."""
        chain = [str(a) for a in self.ledger.committeeList()]
        by_addr = {str(p.hello["address"]): p for p in self.members + self.standbys}
        mpc = self.mpc
        if mpc is not None:                              # every party stops; the MPC restarts below
            for p in self.members:
                try:
                    p.call("stop_party")
                except c2net.AgentDown:
                    pass
            mpc.stop()
        for seat in range(len(self.members)):
            new = by_addr.get(chain[seat])
            if new is None:
                raise RuntimeError(f"seat {seat + 1}: its chain account {chain[seat]} is no agent here")
            old = self.members[seat]
            if new is old:
                continue
            if not new.call("take_seat", seat=seat + 1):
                raise RuntimeError(f"seat {seat + 1}: the standby refused it (not its account on chain)")
            self.members[seat] = new
            self.committee[seat] = MemberProxy(new)
            self.member_ports[seat] = new.port
            if new in self.standbys:
                self.standbys.remove(new)
            self.seat_changes.append((rnd, seat + 1, old.index, new.index, faults.get(seat + 1)))
        self.down = set()
        self.committee_version = int(self.ledger.committeeVersion())
        if self.remote_clients:
            c2net.call_all(self.client_peers + self.sybil_peers, "set_member_ports", member_ports=self.member_ports)
        for f in self.committee_listeners:
            f(self.committee_version)
        if mpc is not None:
            mpc.restart_base()
            self.attach_mpc(mpc)

    def kill_member(self, seat):
        """Test hook: member `seat`'s process and its MPC party stop at once (a crash)."""
        import signal
        pr = self._member_proc[self.members[seat - 1].index]
        try:
            os.killpg(pr.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        pr.wait(timeout=30)

    def _end_epoch(self, ep):
        live = [p for p in self.client_peers + self.sybil_peers]
        pays = c2net.call_all(live, "update_payload", epoch=ep)
        for p, pay in zip(live, pays):
            if pay is None:
                continue
            self._relay(pay, "update")
            p.call("updated")
        now = ep + 1
        e = now - Z.V
        if e >= 0:
            for (who, p), pays in zip(self.owner, c2net.call_all([p for _, p in self.owner], "claim_payloads", epoch=e)):
                for pay in pays:
                    self._relay(pay, "claim")
                    self.claims[(e, pay["cn"])] = who
                    self.paid_to[str(pay["dest"])] = who
        e2 = now - Z.V - self.params["claimWindow"]
        if e2 >= 0:
            for (e_, cn), who in self.claims.items():
                if e_ == e2:
                    self._gas("withdraw", send(self.ledger.withdraw, e2, cn, sender=self.relayer))

    # ------------------------------------------------------------------ evaluation: adversary view
    def dump_view(self, rnd, slots, mpc, out_dir, server=None, colluding_members=(1, 2)):
        """One JSON per round for c2_linkage.py.
        public:   what anyone reads on chain (per slot: nullifier, tier, linkCommit, uploadHash,
                  verdict, share commitments) and what the MPC reveals (tag hashes, share
                  commitments, ZK binding outputs, the decision bits), in slot order; and the
                  round's sketch seed (the beacon output), so that the sketches of a plaintext
                  screening (from --dump-screening) can be compared across rounds.
        members:  the shares the colluding members (t - 1 = 2 of the 5) input that round.
        truth:    which client and which of its accounts (0 = first, +1 per whitewash) each slot is
                  -- known here only because one machine runs every process; no attack may use it."""
        import json
        os.makedirs(out_dir, exist_ok=True)
        self.view.sync()
        vt = self.view.vtrees.get(rnd)
        slot = []
        for s, nul in enumerate(slots.nullifiers):
            info = self.view.upload_info[(rnd, nul)]
            slot.append({"nullifier": str(nul), "tier": int(info["tier"]), "linkCommit": str(info["linkCommit"]),
                         "uploadHash": bytes(info["uploadHash"]).hex(),
                         "verdict": None if vt is None else int(vt.lookup(nul)[0]),
                         "shareCommits": [str(c) for c in slots.share_commits.get(s, [])]})
        seed = getattr(server, "last_sketch_seed", None) if server is not None else None
        sk = None if seed is None else {"seed": bytes(seed).hex(), "d": int(server.last_d), "k": int(server.k)}
        out = {"round": rnd, "epoch": rnd // Z.E, "n_slots": len(slot), "slots": slot, "mpc": None,
               "sketch_params": sk,
               "members": {}, "truth": {"client": list(slots.order),
                                        "account": [self.rejoins.get(c, 0) for c in slots.order]}}
        if mpc is not None and rnd in self._mpc_rounds:
            zk = mpc.last_observed_zk[0] if getattr(mpc, "last_observed_zk", None) else {}
            dec = mpc.last_observed[0] if getattr(mpc, "last_observed", None) else []
            n = mpc.n
            out["mpc"] = {k: [str(x) for x in zk[k]] for k in ("link", "V1", "V2") if k in zk}
            out["mpc"]["cm"] = [[str(x) for x in row] for row in zk.get("cm", [])]
            out["mpc"]["in_range"] = [bool(x) for x in zk.get("in_range", [])]
            out["mpc"]["decide"] = [int(x) for x in dec[:4 * n]]
        for m in colluding_members:
            out["members"][str(m)] = self.members[m - 1].call("received", rnd=rnd)
        with open(os.path.join(out_dir, f"round_{rnd:03d}.json"), "w") as f:
            json.dump(out, f)

    # ------------------------------------------------------------------ test hooks
    def cheat(self, c, rnd, kind="bad_tag"):
        return self.client_peers[c].call("cheat", rnd=rnd, kind=kind)

    def corrupt_member(self, m, rnd):
        return self.members[m - 1].call("corrupt", rnd=rnd)

    def finish(self, extra=None):
        """proof_seconds is the sum of every client's own proving time. The clients prove in
        parallel, each on its own device in a deployment; on one machine they share its cores, so
        each proof here is slower than alone. Per-circuit means and the C2 wall time per round
        (what the clients' proving and the chain steps add to a round) are reported as well."""
        extra = dict(extra or {})
        for c in ("join", "upload", "update", "claim"):
            ms = self.proof_ms.get(c, [])
            extra[f"proof_s_mean_{c}"] = round(sum(ms) / len(ms) / 1000, 2) if ms else ""
        extra["c2_wall_s_per_round"] = round(sum(self.c2_wall) / len(self.c2_wall), 1) if self.c2_wall else ""
        out = super().finish(extra)
        self.shutdown()
        return out

    def shutdown(self):
        if self.mpc is not None:
            self.mpc.stop()
            self.mpc = None
        for p in self.members + self.client_peers + self.sybil_peers:
            try:
                p.call("stop")
            except Exception:
                pass
        for pr in self._procs:
            try:
                pr.wait(timeout=60)
            except subprocess.TimeoutExpired:
                pr.kill()
