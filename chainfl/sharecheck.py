"""
C2 Step 0: share complaints (AnonLedger.postShareCheck / answerShareComplaint).

Each client splits its collusion tag and rho into one additive share per committee member, commits
to every share (Poseidon, share_commit) and binds the commitments in its upload proof through the
round-key hash. Before the round closes, every member checks that the share it received opens its
own commitment; it names the uploads whose share is missing or wrong in its share check on chain.
The client may answer by publishing that one share. Readers (every member) check an answer
off chain: the round keys and commitments must give the upload's round-key hash, and the share
must open the complaining member's commitment.

A slot with a complaint that has no valid answer by the time the round closes is the client's
fault: every member drops it (its verdict is "rejected") and skips it in the share-mismatch check,
so no member is blamed for a share it never had. A valid answer keeps the slot; the complaining
member then inputs the published share, so a mismatch inside the MPC afterwards is that member's.
"""
from secure.poseidon import poseidon

T_SHARE = 11          # Poseidon domain of a share commitment: P(11, tag share, rho share, salt)
W = 32


def share_commit(t, r, s):
    return poseidon(T_SHARE, t, r, s)


def encode_answer(tag, rho, salt, sig_pk, box_pk, commits):
    return (b"".join(int(x).to_bytes(W, "big") for x in (tag, rho, salt)) + bytes(sig_pk) + bytes(box_pk)
            + b"".join(int(c).to_bytes(W, "big") for c in commits))


def decode_answer(data, n):
    data = bytes(data)
    if len(data) != (5 + n) * W:
        return None
    word = [data[i:i + W] for i in range(0, len(data), W)]
    return {"tag": int.from_bytes(word[0], "big"), "rho": int.from_bytes(word[1], "big"),
            "salt": int.from_bytes(word[2], "big"), "sig_pk": word[3], "box_pk": word[4],
            "commits": [int.from_bytes(w, "big") for w in word[5:]]}


def answer_opens(data, rnd, upload_hash, q, n):
    """(tag, rho, salt) if `data` is a valid answer for member q (0-based) of an upload whose
    round-key hash on chain is `upload_hash`; else None."""
    from chainfl.anonsystem import round_key_hash
    a = decode_answer(data, n)
    if a is None:
        return None
    if round_key_hash(rnd, a["sig_pk"], a["box_pk"], a["commits"]) != bytes(upload_hash):
        return None
    if share_commit(a["tag"], a["rho"], a["salt"]) != a["commits"][q]:
        return None
    return a["tag"], a["rho"], a["salt"]


def msg_opens(msg, q):
    """Does a client's share message open its own commitment for member q (0-based)?"""
    try:
        return share_commit(int(msg["tag"]), int(msg["rho"]), int(msg["salt"])) == int(msg["commits"][q])
    except (KeyError, IndexError, TypeError, ValueError):
        return False


def committee_addresses(ledger):
    return [str(ledger.committee(i)) for i in range(int(ledger.committeeSize()))]


def resolve(view, rnd, committee):
    """From the chain (view synced after the round closed): per upload nullifier of round rnd,
    the members (0-based) whose complaint has no valid answer ("faulted": the client's fault),
    and the valid answers {(nullifier, q): (tag, rho, salt)}."""
    n = len(committee)
    index = {a.lower(): q for q, a in enumerate(committee)}
    faulted, answers = {}, {}
    for (r, nul), members in view.share_complaints.items():
        if r != rnd:
            continue
        info = view.upload_info.get((rnd, nul))
        for addr in members:
            q = index.get(str(addr).lower())
            if q is None:
                continue
            ok = None
            for data in view.share_answers.get((rnd, nul, str(addr).lower()), []):
                ok = answer_opens(data, rnd, info["uploadHash"], q, n) if info else None
                if ok is not None:
                    break
            if ok is None:
                faulted.setdefault(nul, set()).add(q)
            else:
                answers[(nul, q)] = ok
    return faulted, answers
