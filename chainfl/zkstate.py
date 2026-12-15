"""
C2 (hardened): client-side anonymous reputation -- the Python mirror of zk/circuits.

Nobody holds the pseudonym -> account link any more (this replaces linkEscrow.py). A client's
reputation lives on chain only as a hiding commitment (a leaf of the state tree); the client
itself applies its verdicts and proves every step with a Groth16 proof:

  register  contract stores member leaf P(2, P(1, sk), regRound), takes the stake
  join      first state S = P(3, sk, initRep, e0, regRound, salt, acc = 0)      (join.circom)
  upload    per round: nullifier N_r = low248(P(5, sk, r)), tier (0 = screened but not
            aggregated: rep < tauAgg or on probation), link commitment for the
            MPC collusion check                                                  (upload.circom)
  update    end of epoch e: apply the verdicts of N_r for every round of e,
            publish S_{e+1} (acc = rounds accepted in e); or exit (stake back
            if rep >= exitTau)                                                   (update.circom)
  claim     reward of epoch e after vesting: rep >= rewardTau in S_{e+1..e+V},
            paid by tier and work = acc of S_{e+1} >= 1                          (claim.circom)

Everything here must give bit-for-bit the values the circuits compute (test_c2_p1.py checks
it): the integer reputation rule, the hashes, the Merkle trees (Poseidon(2) nodes, empty leaf
0, the same as the on-chain incremental tree) and the sorted verdict trees.
"""
import secrets

from secure.poseidon import P, poseidon

# --------------------------------------------------------------------------- parameters
# compile-time parameters of the circuits (zk/circuits/*.circom main components)
SCALE = 10 ** 6                 # reputation 1.0
BN, BD = 7, 10                  # beta = 0.7       (accepted: r <- beta r + (1 - beta))
PN, PD = 1, 2                   # penalty = 0.5    (rejected: r <- penalty r)
E = 5                           # rounds per epoch
DS = 16                         # state tree depth
DM = 10                         # member tree depth
DV = 7                          # verdict tree depth (2^7 - 2 = 126 uploads per round)
V = 3                           # vesting epochs of a reward

T_ID, T_MEMBER, T_STATE, T_SN, T_UP, T_JOIN, T_TAG, T_LINK, T_VLEAF, T_CLAIM = range(1, 11)
MAX_KEY = (1 << 248) - 1        # upper sentinel of a verdict tree

ABSENT, ACCEPTED, REJECTED = 0, 1, 2


def rand_field():
    return secrets.randbelow(P - 1) + 1


# --------------------------------------------------------------------------- hashes
def id_commit(sk):
    return poseidon(T_ID, sk)


def member_leaf(idc, reg_round):
    return poseidon(T_MEMBER, idc, reg_round)


def state_leaf(sk, rep, epoch, reg_round, salt, acc):
    return poseidon(T_STATE, sk, rep, epoch, reg_round, salt, acc)


def state_nullifier(sk, epoch):
    return poseidon(T_SN, sk, epoch)


def upload_nullifier(sk, rnd):
    return poseidon(T_UP, sk, rnd) & MAX_KEY      # low 248 bits (hash < P < 2^254: canonical)


def join_nullifier(sk):
    return poseidon(T_JOIN, sk)


TAG_BITS = 60


def collusion_tag(sk):
    """low60(P(7, sk)): the secret tag the MPC links one client's rounds by."""
    return poseidon(T_TAG, sk) & ((1 << TAG_BITS) - 1)


def link_commit(tag, rho):
    return poseidon(T_LINK, tag, rho)


def verdict_leaf(key, verdict):
    return poseidon(T_VLEAF, key, verdict)


def claim_nullifier(sk, epoch):
    return poseidon(T_CLAIM, sk, epoch)


def field_of(data: bytes):
    """Signal hash: keccak256(data) mod P (the contract computes the same)."""
    from eth_hash.auto import keccak
    return int.from_bytes(keccak(data), "big") % P


# --------------------------------------------------------------------------- reputation rule
def rep_step(r, v):
    if v == ACCEPTED:
        return (BN * r + (BD - BN) * SCALE) // BD
    if v == REJECTED:
        return (PN * r) // PD
    return r


def rep_epoch(r, verdicts):
    for v in verdicts:
        r = rep_step(r, v)
    return r


def tier(rep, thr1, thr2):
    return 1 + int(rep >= thr1) + int(rep >= thr2)


def upload_tier(rep, reg_round, rnd, params):
    """Tier an upload proves: 0 = screened, not aggregated (rep < tauAgg, or on probation);
    1..3 = aggregated. params: tauAgg, probation, thr1, thr2."""
    eligible = reg_round == 0 or rnd >= reg_round + params["probation"]
    if not eligible or rep < params["tauAgg"]:
        return 0
    return tier(rep, params["thr1"], params["thr2"])


# --------------------------------------------------------------------------- trees
class MerkleTree:
    """Append-only binary Merkle tree, Poseidon(2) nodes, empty leaf 0 (same as the contract)."""

    def __init__(self, depth):
        self.depth = depth
        self.zeros = [0]
        for _ in range(depth):
            self.zeros.append(poseidon(self.zeros[-1], self.zeros[-1]))
        self.levels = [dict() for _ in range(depth + 1)]    # level -> {index: node}
        self.n = 0

    def _node(self, level, idx):
        return self.levels[level].get(idx, self.zeros[level])

    def insert(self, leaf):
        if self.n >= 1 << self.depth:
            raise OverflowError("tree full")
        idx = self.n
        self.n += 1
        self.levels[0][idx] = leaf
        for lvl in range(self.depth):
            idx >>= 1
            self.levels[lvl + 1][idx] = poseidon(self._node(lvl, 2 * idx), self._node(lvl, 2 * idx + 1))
        return self.n - 1

    @property
    def root(self):
        return self._node(self.depth, 0)

    def path(self, index):
        sib = []
        for lvl in range(self.depth):
            sib.append(self._node(lvl, index ^ 1))
            index >>= 1
        return sib

    def leaf(self, index):
        return self.levels[0][index]


def merkle_root_from(leaf, index, siblings):
    cur = leaf
    for s in siblings:
        cur = poseidon(s, cur) if index & 1 else poseidon(cur, s)
        index >>= 1
    return cur


class VerdictTree:
    """One round's verdicts, sorted by key between sentinels 0 and MAX_KEY (padding = MAX_KEY).
    Built by the committee from the round's recorded uploads; every member builds it from the
    same public data and attests the root on chain."""

    def __init__(self, verdicts, depth=DV):
        """verdicts: {upload nullifier: ACCEPTED or REJECTED}"""
        keys = sorted(verdicts)
        if len(keys) > (1 << depth) - 2:
            raise OverflowError(f"{len(keys)} uploads do not fit a depth-{depth} verdict tree")
        if keys and (keys[0] <= 0 or keys[-1] >= MAX_KEY):
            raise ValueError("key collides with a sentinel")
        if any(verdicts[k] not in (ACCEPTED, REJECTED) for k in keys):
            raise ValueError("verdicts must be 1 (accepted) or 2 (rejected)")
        self.depth = depth
        self.keys = [0] + keys + [MAX_KEY] * ((1 << depth) - 1 - len(keys))
        self.vals = [0] + [verdicts[k] for k in keys] + [0] * ((1 << depth) - 1 - len(keys))
        self.levels = [[verdict_leaf(k, v) for k, v in zip(self.keys, self.vals)]]
        for _ in range(depth):
            prev = self.levels[-1]
            self.levels.append([poseidon(prev[2 * i], prev[2 * i + 1]) for i in range(len(prev) // 2)])

    @property
    def root(self):
        return self.levels[-1][0]

    def path(self, index):
        sib = []
        for lvl in range(self.depth):
            sib.append(self.levels[lvl][index ^ 1])
            index >>= 1
        return sib

    def lookup(self, key):
        """Witness for VerdictLookup: the adjacent pair with keys[i] <= key < keys[i+1]."""
        i = max(j for j, k in enumerate(self.keys) if k <= key)
        if i + 1 >= len(self.keys):
            raise ValueError("key above the upper sentinel")
        verdict = self.vals[i] if self.keys[i] == key else ABSENT
        return verdict, {"idxLo": i, "keyLo": self.keys[i], "vLo": self.vals[i], "pathLo": self.path(i),
                         "keyHi": self.keys[i + 1], "vHi": self.vals[i + 1], "pathHi": self.path(i + 1)}


EMPTY_VERDICT_TREE_ROOT = None   # filled lazily by empty_verdict_root()


def empty_verdict_root():
    global EMPTY_VERDICT_TREE_ROOT
    if EMPTY_VERDICT_TREE_ROOT is None:
        EMPTY_VERDICT_TREE_ROOT = VerdictTree({}).root
    return EMPTY_VERDICT_TREE_ROOT


# --------------------------------------------------------------------------- client wallet
class Wallet:
    """What one client keeps locally: its secret, registration round and its states.
    states: {epoch: dict(rep, salt, acc, index)}; index = leaf index in the state tree."""

    def __init__(self, sk=None):
        self.sk = sk if sk is not None else rand_field()
        self.reg_round = None
        self.member_index = None
        self.states = {}

    @property
    def idc(self):
        return id_commit(self.sk)

    # ------------------------------------------------------------ circuit inputs
    def join_input(self, members: MerkleTree, epoch, init_rep):
        salt = rand_field()
        new_state = state_leaf(self.sk, init_rep, epoch, self.reg_round, salt, 0)
        inp = {"memberRoot": members.root, "epoch": epoch, "initRep": init_rep,
               "joinNullifier": join_nullifier(self.sk), "newState": new_state,
               "sk": self.sk, "regRound": self.reg_round, "memberIndex": self.member_index,
               "memberPath": members.path(self.member_index), "salt": salt}
        return inp, dict(rep=init_rep, salt=salt, acc=0, epoch=epoch)

    def upload_input(self, states: MerkleTree, rnd, signal, params, rho=None):
        """params: tauAgg, probation, thr1, thr2. Returns (input, rho); rho and the tag go to the
        MPC as secret shares (rho may be chosen beforehand: the share commitments are bound in
        the signal)."""
        e = rnd // E
        st = self.states[e]
        rho = rand_field() if rho is None else rho
        inp = {"stateRoot": states.root, "round": rnd, "epoch": e,
               "nullifier": upload_nullifier(self.sk, rnd), "signalHash": signal,
               "linkCommit": link_commit(collusion_tag(self.sk), rho),
               "tauAgg": params["tauAgg"], "probation": params["probation"],
               "thr1": params["thr1"], "thr2": params["thr2"],
               "tier": upload_tier(st["rep"], self.reg_round, rnd, params),
               "sk": self.sk, "rep": st["rep"], "regRound": self.reg_round, "salt": st["salt"],
               "acc": st["acc"], "stateIndex": st["index"], "statePath": states.path(st["index"]), "rho": rho}
        return inp, rho

    def update_input(self, states: MerkleTree, epoch, verdict_trees, exit_tau=0, is_exit=0, signal=0):
        """verdict_trees: the E VerdictTrees of the rounds of `epoch` (in order)."""
        st = self.states[epoch]
        r, acc = st["rep"], 0
        look = {k: [] for k in ("idxLo", "keyLo", "vLo", "pathLo", "keyHi", "vHi", "pathHi")}
        for j, vt in enumerate(verdict_trees):
            v, w = vt.lookup(upload_nullifier(self.sk, epoch * E + j))
            r = rep_step(r, v)
            acc += v == ACCEPTED
            for k in look:
                look[k].append(w[k])
        new_salt = rand_field()
        inp = {"stateRoot": states.root, "epoch": epoch, "verdictRoots": [vt.root for vt in verdict_trees],
               "stateNullifier": state_nullifier(self.sk, epoch),
               "newState": state_leaf(self.sk, r, epoch + 1, self.reg_round, new_salt, acc),
               "isExit": is_exit, "exitTau": exit_tau, "exitOk": int(is_exit and r >= exit_tau),
               "signalHash": signal,
               "sk": self.sk, "rep": st["rep"], "regRound": self.reg_round, "salt": st["salt"],
               "acc": st["acc"], "stateIndex": st["index"], "statePath": states.path(st["index"]),
               "newSalt": new_salt}
        inp.update(look)
        return inp, dict(rep=r, salt=new_salt, acc=acc, epoch=epoch + 1)

    def claim_input(self, states: MerkleTree, epoch, params, signal):
        """params: rewardTau, rt1, rt2. Uses the states after epochs epoch .. epoch + V - 1."""
        sts = [self.states[epoch + 1 + k] for k in range(V)]
        return {"stateRoot": states.root, "epoch": epoch, "claimNullifier": claim_nullifier(self.sk, epoch),
                "rewardTau": params["rewardTau"], "rt1": params["rt1"], "rt2": params["rt2"],
                "tier": tier(sts[0]["rep"], params["rt1"], params["rt2"]), "work": sts[0]["acc"],
                "signalHash": signal, "sk": self.sk, "regRound": self.reg_round,
                "rep": [s["rep"] for s in sts], "salt": [s["salt"] for s in sts], "acc": [s["acc"] for s in sts],
                "stateIndex": [s["index"] for s in sts], "statePath": [states.path(s["index"]) for s in sts]}
