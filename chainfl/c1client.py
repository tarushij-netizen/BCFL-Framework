"""
C2 R3: the client's part of the hardened C1 round, run by each client in its own process
(chainfl/c2agent.py) for the round's anonymous slot.

A client never hands its update, its mask secrets, its ZK openings or its round keys to anyone.
Per round it
  setup     deals its mask key sk and self-mask seed b (Feldman VSS, boxes to the other slots),
            complains about bad boxes it received, answers complaints against itself;
  upload    checks the anchored setup, masks its (reputation-weighted) update, commits to it
            (ZK commitments), signs the upload commitment, and hands the server only the masked
            vector, the commitment and its signed posts;
  dispute   reveals its DH point (DLEQ proof) for a pair whose commitments disagree;
  input     computes the round's seed itself from the board, sketches its update and inputs the
            sketch, its class input and its MPC masks to the committee MPC over its own
            connection;
  prove     checks that the committee attested the MPC's binding outputs, then posts its proof;
  reveal    as share holder: checks the outcome anchor and the accepted set against the
            committee's attestations (and every accepted proof) itself, then posts its shares;
  liars     for a client the server names a liar after acceptance, checks the claim itself
            before revealing its sk-share;
  model     checks the global model it receives against the anchored hash and the public sum
            check before using it.

Everything it reads comes from AgentBoard: the round's signed posts as the coordinator relays
them, each signature checked against the pinned committee / server keys and the slot keys that
the chain binds (upload proofs), and every anchor read from the chain itself.
"""
import hashlib

import numpy as np

from chainfl.relay import EquivocationError
from secure.signing import canon


# ====================================================================== the verified board
class AgentBoard:
    """One party's view of one round's board: the relayed signed posts, verified; anchors and
    the round's closed flag from the chain. post() collects this party's own signed posts (sent
    back to the coordinator) and adds them to the view."""

    def __init__(self, ledger, rnd, log, members, server, slot_keys, reader):
        from chainfl.board import ANCHOR_PHASES, MemoryBoard
        from chainfl.relay import RelayBoard, Registry

        class Replica(MemoryBoard):
            def anchored(self_, r, phase):
                d = bytes(ledger.anchorOf(r, list(ANCHOR_PHASES).index(phase)))
                return None if d == bytes(32) else d
        self.rnd = int(rnd)
        self._rep = Replica()
        self._rep.log = [(i, kd, self.rnd, a, k, v, sg) for i, (kd, a, k, v, sg) in enumerate(log)]
        self._rep._closed = {self.rnd} if bool(ledger.roundClosed(self.rnd)) else set()
        reg = Registry({}, members, server)
        reg.set_round_clients(self.rnd, dict(slot_keys))
        self._relay = RelayBoard(self._rep, reg)
        self._view = self._relay.view(reader)
        self.outbox = []

    def post(self, kind, rnd, author, key, value, sig=None):
        self.outbox.append((kind, int(rnd), author, key, value, sig))
        self._rep.log.append((len(self._rep.log), kind, int(rnd), author, key, value, sig))

    def view(self, reader):
        return self

    def entries(self, kind, rnd):
        return self._view.entries(kind, rnd)

    def signed_entries(self, kind, rnd):
        return self._view.signed_entries(kind, rnd)

    def upload_commitments(self, rnd):
        return self._view.upload_commitments(rnd)

    def closed(self, rnd):
        return self._view.closed(rnd)

    def anchored(self, rnd, phase):
        return self._view.anchored(rnd, phase)

    def digest(self, rnd, phase):
        return self._view.digest(rnd, phase)

    def check(self, rnd, phase):
        self._view.check(rnd, phase)


# ====================================================================== public checks (shared)
def validate_outcome(j, view, rnd, n, t, zr, k, links, memo=None):
    """A share holder's check of the round's outcome before it reveals anything: the accepted
    set posted by the server must be backed by t committee attestations of the MPC's verdict
    bits (and of the ZK binding outputs and tag hashes), every accepted client's proof must
    verify, and every accepted slot's tag hash must equal its link commitment on chain. Raises
    EquivocationError on any failure. (In-process the server simulates the holders with this
    same function; in C2 R3 each client runs it itself.)"""
    posts = [v for a, kk, v in view.entries("round_accepted", rnd) if kk == "accepted"]
    if not posts:
        raise EquivocationError(("client", j), rnd, "outcome", "no accepted set posted")
    post = posts[0]
    bits = post.get("verdicts")
    if bits is None:
        return                                  # plaintext screening: server-trusted
    dig = hashlib.sha256(b"bcfl-verdicts|" + canon(bits)).digest()
    att = [m for a, (kk, m), v in view.entries("verdict_attest", rnd) if kk == "verdicts" and a == m and v == dig]
    if len(set(att)) < t:
        raise EquivocationError(("client", j), rnd, "outcome",
                                f"verdicts attested by {len(set(att))} committee members, need {t}")
    ok = {i for i in post.get("present", range(n)) if bits[i] and bits[n + i] and not bits[2 * n + i]}
    zko = post.get("zk")
    if zko is not None:                         # Phase 5: the binding outputs, attested
        dz = hashlib.sha256(b"bcfl-zkout|" + canon([zko["coef"], zko["V1"], zko["V2"], zko["in_range"]])).digest()
        attz = {m for a, (kk, m), v in view.entries("verdict_attest", rnd) if kk == "zk" and a == m and v == dz}
        if len(attz) < t:
            raise EquivocationError(("client", j), rnd, "outcome",
                                    f"ZK binding outputs attested by {len(attz)} members, need {t}")
        for i in post["accepted"]:              # the holder checks each accepted proof itself
            key = (rnd, i)
            if memo is None or key not in memo:
                r = zr.verify_mpc(i, zko, k, reader=("client", j))
                if memo is None:
                    if not r:
                        raise EquivocationError(("client", j), rnd, "outcome", f"accepted client {i} has no valid proof")
                    continue
                memo[key] = r
            if not memo[key]:
                raise EquivocationError(("client", j), rnd, "outcome", f"accepted client {i} has no valid proof")
    lko = post.get("link")
    if lko is not None:                         # C2: tag check, attested, against the chain
        dl = hashlib.sha256(b"bcfl-link|" + canon(lko)).digest()
        attl = {m for a, (kk, m), v in view.entries("verdict_attest", rnd) if kk == "link" and a == m and v == dl}
        if len(attl) < t:
            raise EquivocationError(("client", j), rnd, "outcome",
                                    f"MPC link outputs attested by {len(attl)} members, need {t}")
        bad = [i for i in post["accepted"] if int(lko[i]) != int(links[i])]
        if bad:
            raise EquivocationError(("client", j), rnd, "outcome",
                                    f"accepted slots {bad} gave the MPC a tag their upload proof does not bind")
    if not set(post["accepted"]) <= ok:
        raise EquivocationError(("client", j), rnd, "outcome",
                                f"accepted set has clients the screening rejected: {sorted(set(post['accepted']) - ok)}")


def model_ok(view, rnd, model_hash, hs, k, t):
    """A client's check of the global model it received: the final anchor, the server's signed
    aggregate post naming this model's hash, and (MPC screening) the public sum check of the
    posted sum against the total that t committee members attested."""
    from server.aggregation_alg import secaggField as sf
    try:
        view.check(rnd, "final")
    except EquivocationError:
        return False
    posts = [v for a, kk, v in view.entries("aggregate", rnd) if kk == "aggregate"]
    if len(posts) != 1 or posts[0]["model"] != model_hash:
        return False
    post = posts[0]
    if post.get("updated") and post.get("total") is not None:
        dig = hashlib.sha256(b"bcfl-total|" + canon(post["total"])).digest()
        att = {m for a, (kk, m), v in view.entries("total_attest", rnd) if kk == "total" and a == m and v == dig}
        h, s = hs
        if len(att) < t or not sf.sum_check_total(np.array(post["sum"], dtype=np.int64), post["total"], h, s, k):
            return False
    return True


def liar_claim_holds(zr, view, rnd, i, claim, qualified, t, d, box_pk):
    """A holder's own check of the server's claim that accepted client i lied (Phase 5): the
    upload the server names must be the one i committed to on the board, and then either its
    upload relation fails with i's b rebuilt from the revealed shares, or one of its pair
    commitments fails against a rejected client's rebuilt key."""
    from server.aggregation_alg.secaggVSS import VSSSecAggRound, deals_on_board, upload_hash
    y = claim.get("uploads", {}).get(str(i))
    if y is None:
        return False
    y = np.array([int(v) for v in y], dtype=object)
    from server.aggregation_alg.zkSecAgg import commit_digest
    deals = deals_on_board(view, rnd)
    com = zr.commits().get(i)
    if com is None or i not in deals:
        return False
    expect = hashlib.sha256(upload_hash(rnd, i, y, deals[i]) + commit_digest(com)).digest()
    if view.upload_commitments(rnd).get(i) != expect:
        return False                            # not the upload i committed to
    rb = VSSSecAggRound(len(box_pk), d, view, rnd, t, {}, None, None, box_pk)
    try:
        b_i = rb.rebuild("b", i)
    except RuntimeError:
        return False
    if not zr.relation_ok(i, y, b_i, qualified):
        return True
    posted = [v for a, kk, v in view.entries("round_accepted", rnd) if kk == "accepted"]
    acc = set(posted[0]["accepted"]) if posted else set()
    for j in qualified:
        if j in acc:
            continue
        try:
            sk_j = rb.rebuild("sk", j)
        except RuntimeError:
            continue
        if not zr.audit_ok(i, j, sk_j):
            return True
    return False


# ====================================================================== the client's round
class C1Client:
    """Client `me`'s secrets and steps for one round (one slot). Holds only its own VSS secrets,
    its own ZK openings and its own round keys."""

    def __init__(self, me, n, d, rnd, t, ident, box, box_pk, rows, k, prime, beacon_nt,
                 members_t, faults=None, zk_faults=None):
        from server.aggregation_alg.secaggVSS import VSSSecAggRound
        from server.aggregation_alg.zkSecAgg import ZKRound
        self.me, self.n, self.d, self.rnd, self.t, self.k = me, n, d, rnd, t, k
        self.rows, self.prime, self.beacon_nt, self.members_t = rows, prime, beacon_nt, members_t
        self.box_pk = dict(box_pk)
        self.vss = VSSSecAggRound(n, d, None, rnd, t, {me: box}, faults or {}, {me: ident}, box_pk)
        self.zk = ZKRound(n, d, rows, None, rnd, self.vss, {me: ident}, prime, zk_faults or {})
        self.qualified = None
        self.rep = None                          # the vector it reports a sketch of
        self.hs = None
        self.alarms = []

    def _bind(self, board):
        self.vss.board = board
        self.zk.board = board
        return board

    # ------------------------------------------------------------ setup
    def deal(self, board):
        self._bind(board)
        self.vss.deal([self.me])
        return board.outbox

    def complain(self, board):
        self._bind(board)
        self.vss.complain([self.me])
        return board.outbox

    def answer(self, board):
        self._bind(board)
        self.vss.answer([self.me])
        return board.outbox

    # ------------------------------------------------------------ upload
    def upload(self, board, x_upload, x_committed, x_reported):
        """x_upload: what it masks; x_committed: what it commits to (= x_upload if honest);
        x_reported: what it reports a sketch of (= x_upload if honest)."""
        from server.aggregation_alg.secaggVSS import qualified_clients
        self._bind(board)
        try:
            board.check(self.rnd, "setup")
        except EquivocationError as e:
            self.alarms.append(str(e))
            return {"alarm": str(e)}
        qual = qualified_clients(board, self.rnd, self.n, self.t)
        self.vss.qualified = qual
        self.qualified = qual
        if self.me not in qual:
            return {"absent": True}
        y = self.vss.client_upload_int(self.me, x_upload)
        zdig = self.zk.commit(self.me, x_committed, x_upload, qual)
        hsh = hashlib.sha256(self.vss.upload_hash(self.me, y) + zdig).digest()
        sig = self.vss.upload_sig(self.me, hsh)
        self.rep = x_reported
        return {"upload": [int(v) for v in y], "hash": hsh, "sig": sig, "posts": board.outbox}

    # ------------------------------------------------------------ after the seed
    def _seed(self, board):
        from chainfl.beacon import seed_from_board
        from server.aggregation_alg import secaggField as sf
        if self.hs is None:
            seed = seed_from_board(board, self.rnd, *self.beacon_nt)
            self.hs = sf.sketch_params_from_seed(seed, self.d, self.k)
            self.zk.set_round_params(seed, self.hs)
        return self.hs

    def dispute(self, board):
        self._bind(board)
        self._seed(board)
        self.zk.dispute(self.me, self.qualified or [])
        return board.outbox

    def mpc_values(self, board, class_check):
        """Its private MPC input: [sketch k, class input c, masks 2]."""
        from server.aggregation_alg import secaggField as sf
        from server.aggregation_alg.sketchSecAgg import sketchSecAggAggregator as A
        self._bind(board)
        h, s = self._seed(board)
        sketch = sf.sketch_int(self.rep, h, s, self.k)
        self.sketch = sketch
        vals = [int(x) for x in sketch]
        if class_check:
            vals += [int(x) for x in A._q_of(self.rep, self.rows)]
        if self.prime is not None:
            vals += [int(m) for m in self.zk.mpc_masks(self.me)]
        return vals

    def prove(self, board, outs):
        """Post its proof, after checking that t committee members attested these MPC outputs."""
        self._bind(board)
        self._seed(board)
        dz = hashlib.sha256(b"bcfl-zkout|" + canon([outs["coef"], outs["V1"], outs["V2"],
                                                   [bool(b) for b in outs["in_range"]]])).digest()
        att = {m for a, (kk, m), v in board.entries("verdict_attest", self.rnd) if kk == "zk" and a == m and v == dz}
        if len(att) < self.members_t:
            self.alarms.append(f"MPC binding outputs attested by {len(att)} members only")
            return {"alarm": self.alarms[-1], "posts": []}
        self.zk.prove_mpc(self.me, self.sketch, outs)
        return {"posts": board.outbox}

    # ------------------------------------------------------------ as holder
    def reveal(self, board, links):
        self._bind(board)
        self._seed(board)
        n_alarms = len(self.vss.alarms)

        def validate(j, view):
            validate_outcome(j, view, self.rnd, self.n, self.members_t, self.zk, self.k, links)
        self.vss.holders_reveal(holders=[self.me], validate=validate)
        new = [str(e) for e in self.vss.alarms[n_alarms:]]
        self.alarms += new
        return {"posts": board.outbox, "alarm": new[0] if new else None}

    def reveal_liars(self, board, claim):
        self._bind(board)
        self._seed(board)
        liars = [int(i) for i in claim.get("liars", [])]
        verdict = {i: liar_claim_holds(self.zk, board, self.rnd, i, claim, self.qualified or [], self.t,
                                       self.d, self.box_pk) for i in liars}
        self.vss.holders_reveal_liars(liars, check=lambda j, i: verdict.get(i, False), holders=[self.me])
        return {"posts": board.outbox, "confirmed": sorted(i for i, v in verdict.items() if v)}

    def check_model(self, board, model_hash):
        self._bind(board)
        return model_ok(board, self.rnd, model_hash, self._seed(board), self.k, self.members_t)

    def holder_shares(self, victim):
        """Test hook (split_accepted server attack): a colluding attacker hands the server its
        shares of a victim."""
        return self.vss.holder_share(self.me, victim)
