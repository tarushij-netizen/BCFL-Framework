"""
C2 evaluation: linkage attacks. Can an adversary link a client's uploads across rounds?

Input: the per-round adversary views written by an --onchain run with --c2-dump DIR (and, for the
sketch attack, the screening dump of the same run, --dump-screening DIR). Each view holds what the
chain and the MPC make public, the shares that 2 colluding committee members (t - 1) received, and
the ground truth (client, account) per slot, which only the evaluation uses.

For every pair of consecutive rounds (r, r+1) and every slot of round r+1 whose account also
uploaded in round r, the adversary names the slot of round r it thinks is the same account.

  C1 (identities public)    the old, non-anonymous system: the uploader is named -> always right.
  chain + MPC               server and chain view: tiers, verdicts, share commitments and what the
                            MPC reveals (tag hashes, ZK binding values, decision bits).
                            Candidates = the slots of round r whose tier can turn into this slot's
                            tier (within an epoch the tier is fixed, except 0 -> k when probation
                            ends; across an epoch boundary any), then those with the same revealed
                            decision bits and verdict (if any). Accuracy = expected accuracy of a
                            uniform guess among them (1/|candidates| when the right one is in);
                            anonymity set = |candidates|. The revealed field elements (tag hashes,
                            commitments, ZK binding values) are tried as well, by nearest
                            neighbour: they are fresh per round, so they should not help.
  + t-1 members             nearest neighbour on the two colluding members' tag/rho shares (their
                            sums), inside the candidates. Additive 5-of-5 sharing: any 4 shares are
                            uniform, so this should not help.
  + plaintext screening     what the server would see if screening were not inside the MPC:
                            (a) the clients' sketches -- each round has its own CountSketch (from
                            the beacon seed), so the server maps each sketch back to model space
                            with that round's (h, s); (b) the class-check profiles (per-class
                            norms, the same basis every round). Optimal one-to-one matching
                            (Hungarian) on the cosine, inside the tier constraint.

Random baseline: 1 / (number of slots of round r).

    python c2_linkage.py results/c2eval                       # every run below it with a view dump
    python c2_linkage.py results/c2eval --out results/c2eval/linkage
"""
import argparse
import csv
import glob
import json
import math
import os

import numpy as np

P = 21888242871839275622220884826741834699045548308095624345215573024451061412353  # BN254 r


def load_run(view_dir, sketch_dir=None):
    rounds = {}
    for f in sorted(glob.glob(os.path.join(view_dir, "round_*.json"))):
        v = json.load(open(f))
        if sketch_dir:
            p = os.path.join(sketch_dir, f"round_{v['round']:03d}.npz")
            if os.path.exists(p):
                z = np.load(p)
                v["sketches"] = z["sketches"]
                if z["profiles"].size:
                    v["profiles"] = z["profiles"]
        rounds[v["round"]] = v
    return rounds


def keys_of(v):
    return list(zip(v["truth"]["client"], v["truth"]["account"]))


def tier_ok(t_prev, t_next, same_epoch):
    if not same_epoch:
        return True
    return t_next == t_prev or t_prev == 0


def _decision(v):
    """Per slot: the MPC's revealed decision bits (screen ok, class ok, flagged, present) and the
    chain verdict -- public, and the same kind of client tends to get the same bits."""
    n = v["n_slots"]
    dec = (v.get("mpc") or {}).get("decide", [])
    N = len(dec) // 4 if dec else 0
    return [tuple(dec[j * N + s] for j in range(4)) + (v["slots"][s]["verdict"],) if N else
            (v["slots"][s]["verdict"],) for s in range(n)]


def _field_feats(v, with_shares):
    """Per slot: the revealed field elements (tag hash, share commitments, ZK binding values,
    link commitment, upload hash), as floats in [0, 1); with_shares: only the two colluding
    members' share sums."""
    n = v["n_slots"]
    rows = [[] for _ in range(n)]
    if with_shares:
        sh = list(v["members"].values())
        if sh and all(x is not None for x in sh):
            for s in range(n):
                rows[s].append(sum(int(x[0][s]) for x in sh) % P / P)       # tag shares of 2 members
                rows[s].append(sum(int(x[1][s]) for x in sh) % P / P)       # rho shares
        return np.array(rows)
    m = v.get("mpc") or {}
    for k in ("link", "V1", "V2"):
        for s, x in enumerate(m.get(k, [])[:n]):
            rows[s].append(int(x) / P)
    for q in m.get("cm", []):
        for s, x in enumerate(q[:n]):
            rows[s].append(int(x) / P)
    for s, sl in enumerate(v["slots"]):
        rows[s].append(int(sl["linkCommit"]) / P)
        rows[s].append(int(sl["uploadHash"], 16) / 2 ** 256)
        rows[s] += [int(c) / P for c in sl["shareCommits"]]
    width = max(len(r) for r in rows) if rows else 0
    return np.array([r + [0.0] * (width - len(r)) for r in rows])


def _centred_unit(S):
    S = np.asarray(S, dtype=np.float64)
    c = S - np.median(S, axis=0)
    return c / (np.linalg.norm(c, axis=1, keepdims=True) + 1e-12)


def _backproject(v, n):
    """The CountSketch estimate of each update in model space, x^[c] = s[c] * sketch[h[c]], from
    the round's public seed: sketches of different rounds use different (h, s), so they are
    compared after this (median-centred in sketch space first)."""
    import hashlib
    sp = v["sketch_params"]
    seed, d, k = bytes.fromhex(sp["seed"]), sp["d"], sp["k"]
    hb = np.frombuffer(hashlib.shake_256(b"bcfl-sketch-h|" + seed).digest(4 * d), dtype="<u4")
    h = (hb % np.uint32(k)).astype(np.int64)
    bits = np.unpackbits(np.frombuffer(hashlib.shake_256(b"bcfl-sketch-s|" + seed).digest((d + 7) // 8),
                                       dtype=np.uint8))[:d]
    sg = np.where(bits == 1, 1.0, -1.0)
    S = np.asarray(v["sketches"][:n], dtype=np.float64)
    S = S - np.median(S, axis=0)
    X = S[:, h] * sg
    return X / (np.linalg.norm(X, axis=1, keepdims=True) + 1e-12)


def _match(ua, ub, ta, tb, same_epoch):
    cos = ua @ ub.T
    cost = -cos + 10.0 * np.array([[0.0 if tier_ok(ta[i], tb[j], same_epoch) else 1.0
                                    for j in range(len(tb))] for i in range(len(ta))])
    return _assign(cost)


def _assign(cost):
    try:
        from scipy.optimize import linear_sum_assignment
        r, c = linear_sum_assignment(cost)
        return dict(zip(c, r))                  # next slot -> previous slot
    except ImportError:                         # greedy fallback
        out, used = {}, set()
        for idx in np.argsort(cost, axis=None):
            i, j = np.unravel_index(idx, cost.shape)
            if i in used or j in out:
                continue
            out[j] = i
            used.add(i)
        return out


def attack_pair(a, b):
    """a, b: views of rounds r and r+1. Returns per-target records."""
    ka, kb = keys_of(a), keys_of(b)
    same_epoch = a["epoch"] == b["epoch"]
    ta = [s["tier"] for s in a["slots"]]
    tb = [s["tier"] for s in b["slots"]]
    na = len(ka)
    fa0, fb0 = _field_feats(a, False), _field_feats(b, False)
    fa1, fb1 = _field_feats(a, True), _field_feats(b, True)
    nb = len(kb)
    matches = {}
    if all(x.get("sketch_params") and "sketches" in x for x in (a, b)):
        matches["sketch"] = _match(_backproject(a, na), _backproject(b, nb), ta, tb, same_epoch)
    if "profiles" in a and "profiles" in b:
        matches["profile"] = _match(_centred_unit(a["profiles"][:na]), _centred_unit(b["profiles"][:nb]),
                                    ta, tb, same_epoch)
    da, db = _decision(a), _decision(b)
    recs = []
    for j, k in enumerate(kb):
        if k not in ka:
            continue
        truth = ka.index(k)
        cand = [i for i in range(na) if tier_ok(ta[i], tb[j], same_epoch)]
        same = [i for i in cand if da[i] == db[j]]
        c2 = same or cand                         # tier, then the revealed decision bits
        rec = {"round": b["round"], "n_prev": na, "anon_tier": len(cand), "anon_set": len(c2),
               "uniform": (1.0 / len(cand)) if truth in cand else 0.0,
               "chain_mpc": (1.0 / len(c2)) if truth in c2 else 0.0, "random": 1.0 / na}
        for name, fa, fb in (("field_nn", fa0, fb0), ("members", fa1, fb1)):
            if fa.ndim == 2 and fa.shape[1] > 0 and fa.shape[1] == fb.shape[1]:
                d = [float(np.abs(fa[i] - fb[j]).sum()) for i in c2]
                rec[name] = float(c2[int(np.argmin(d))] == truth)
            else:
                rec[name] = float("nan")
        for name, m in matches.items():
            rec[name] = float(m.get(j) == truth)
        recs.append(rec)
    return recs


def analyse(rounds):
    recs = []
    rs = sorted(rounds)
    for r in rs:
        if r + 1 in rounds:
            recs += attack_pair(rounds[r], rounds[r + 1])
    if not recs:
        return None
    out = {"targets": len(recs), "c1_identities_public": 1.0,
           "random": np.mean([x["random"] for x in recs]),
           "uniform_in_tier": np.mean([x["uniform"] for x in recs]),
           "chain_mpc": np.mean([x["chain_mpc"] for x in recs]),
           "field_values_nn": np.nanmean([x["field_nn"] for x in recs]),
           "members_t1": np.nanmean([x["members"] for x in recs]),
           "anon_tier_mean": np.mean([x["anon_tier"] for x in recs]),
           "anon_set_mean": np.mean([x["anon_set"] for x in recs]),
           "anon_set_bits": np.mean([math.log2(x["anon_set"]) for x in recs]),
           "linkable_frac": np.mean([x["anon_set"] == 1 for x in recs])}
    for name in ("sketch", "profile"):
        if all(name in x for x in recs):
            out["plain_" + name] = np.mean([x[name] for x in recs])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root", nargs="?", default="results/c2eval")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    rows = []
    for vd in sorted(glob.glob(os.path.join(a.root, "**", "*_view"), recursive=True)):
        sd = vd[:-len("_view")] + "_sketch"
        res = analyse(load_run(vd, sd if os.path.isdir(sd) else None))
        if res is None:
            continue
        rows.append(dict(run=os.path.relpath(vd[:-len("_view")], a.root), **res))
    if not rows:
        print("no adversary views found (run with --onchain --c2-dump DIR)")
        return
    out = a.out or os.path.join(a.root, "linkage")
    cols = ["run", "targets", "c1_identities_public", "random", "uniform_in_tier", "chain_mpc", "field_values_nn",
            "members_t1", "plain_sketch", "plain_profile", "anon_tier_mean", "anon_set_mean", "anon_set_bits", "linkable_frac"]
    with open(out + ".csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({c: (f"{r[c]:.4f}" if isinstance(r.get(c), float) else r.get(c, "")) for c in cols})
    print(f"wrote {out}.csv ({len(rows)} runs)")
    for r in rows:
        print(f"  {r['run']}: random {r['random']:.3f} | tier {r['uniform_in_tier']:.3f} | chain+MPC "
              f"{r['chain_mpc']:.3f} (field values NN {r['field_values_nn']:.3f}) | +2 members "
              f"{r['members_t1']:.3f} | plaintext sketches {r.get('plain_sketch', float('nan')):.3f}, class profiles "
              f"{r.get('plain_profile', float('nan')):.3f} | anonymity set {r['anon_set_mean']:.1f}")


if __name__ == "__main__":
    main()
