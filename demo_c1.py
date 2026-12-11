"""
C1 demo: one command that runs the hardened C1 round (Phases 1-5) on a small model and shows, step by
step, what every phase does - first with honest parties, then against each attack, and (with
--compare) what the same attack does when the phase that stops it is switched off.

    python demo_c1.py                 # plaintext screening, about 1-2 minutes
    python demo_c1.py --mpc           # screening inside the 5-party committee MPC (needs BCFL_MPSPDZ)
    python demo_c1.py --compare       # also run every attack with its fix switched off
    python demo_c1.py --only commitlie split_accepted

The model is a small stand-in for the last layer of simple_cnn (10 x 20 weights + 10 biases, 210
numbers), so a round takes about a second; the protocol code is exactly the code test.py and
phase6.py run. 10 clients, clients 0, 1, 2 are the attackers, Shamir threshold t = 7.
"""
import argparse
import contextlib
import hashlib
import io
import importlib
import logging
import os
import sys
import types

import numpy as np

if "brownie" not in sys.modules:                       # the demo never touches the chain
    try:
        import brownie  # noqa: F401
    except ImportError:
        from unittest.mock import MagicMock
        b = types.ModuleType("brownie")
        b.project, b.network, b.accounts = MagicMock(), MagicMock(), [MagicMock() for _ in range(30)]
        sys.modules["brownie"] = b
        pj = types.ModuleType("brownie.project")
        cs = types.ModuleType("brownie.project.chainServer")
        cs.watermarkNegotiation = cs.clientManager = MagicMock()
        sys.modules["brownie.project"], sys.modules["brownie.project.chainServer"] = pj, cs

logging.disable(logging.WARNING)
sk = importlib.import_module("server.aggregation_alg.sketchSecAgg")
from server.aggregation_alg import secaggField as sf   # noqa: E402
import chainfl.beacon as beacon_mod                    # noqa: E402

N, BAD = 10, [0, 1, 2]

# record the beacon seed of every round (it is only computed after the uploads are fixed)
SEEDS = {}
_orig_closed = beacon_mod.BeaconCommittee.run_closed_phase


def _closed(self, rnd):
    s = _orig_closed(self, rnd)
    SEEDS[rnd] = s
    return s


beacon_mod.BeaconCommittee.run_closed_phase = _closed

# name: (what the attackers do, how they train, aggregator options, the option that switches the fix off, expectation)
SCENARIOS = {
    "honest": ("Everyone follows the protocol; nobody attacks.",
               "honest", {}, None,
               "all 10 accepted, every proof verifies, sum check passes, no alarm"),
    "poison": ("Clients 0-2 upload sign-flipped updates (x -5) and report them honestly.",
               "poison", {}, None,
               "screening rejects 0, 1, 2 every round; the model still moves the honest way"),
    "sketchlie": ("Gap 3: clients 0-2 upload poison but report the sketch of a harmless update.",
                  "poison", {"c1_attack": "sketchlie"}, {"secagg_zk": False},
                  "Phase 5: their proofs fail, they are named before screening, the round is kept"),
    "commitlie": ("Clients 0-2 commit to a harmless update (and prove its sketch) but upload poison.",
                  "poison", {"c1_attack": "commitlie"}, {"secagg_zk": False},
                  "Phase 5: they pass screening, fail the upload relation, are removed; the round is kept"),
    "badshare": ("Gap 1: clients 0-2 deal wrong Shamir shares and ignore the complaints.",
                 "honest", {"c1_attack": "badshare"}, {"secagg_vss": False},
                 "Phase 3: complaints prove it, 0-2 are left out, the sum over the rest is exact"),
    "badreveal": ("Clients 0-2, as share holders, reveal wrong shares at unmasking.",
                  "honest", {"c1_attack": "badreveal"}, {"secagg_vss": False},
                  "Phase 3: the wrong shares fail the VSS check, holders 0-2 are named, the round is kept"),
    "split_accepted": ("Malicious server (with clients 0-2) shows half the holders an accepted set with a "
                       "victim and half without, to get both of the victim's secrets.",
                       "honest", {"server_attack": "split_accepted"},
                       [{"server_checks": False}, {"server_checks": False, "secagg_threshold": 6}],
                       "Phase 4: holders see the mismatch with the anchor and refuse; no update is unmasked alone"),
    "wrong_model": ("Malicious server sends one client a different global model.",
                    "honest", {"server_attack": "wrong_model"}, {"server_checks": False},
                    "Phase 4: that client sees the hash mismatch and takes the anchored model"),
}


def run(name, screening, opts, n_rounds, quiet=False):
    desc, train, extra, _, _ = SCENARIOS[name]
    kw = dict(sketch_dim=16, secagg="hardened", reputation=True, class_check=True, screening=screening)
    kw.update(extra)
    kw.update(opts)
    ag = sk.sketchSecAggAggregator(**kw)
    ag.malicious, ag.attack, ag.attack_scale = list(BAD) if name != "honest" else [], "signflip", 5.0
    ag.set_global_model({"w": np.zeros((10, 20)), "b": np.zeros(10)})
    rr = np.random.default_rng(7)
    base_w, base_b = rr.standard_normal((10, 20)), rr.standard_normal(10)
    signal = np.concatenate([base_w.ravel(), base_b])
    t = sf.malicious_threshold(N)
    rows = []
    for rnd in range(n_rounds):
        ms = []
        for i in range(N):
            dw = 0.01 * (base_w + 0.3 * rr.standard_normal((10, 20)))
            db = 0.01 * (base_b + 0.3 * rr.standard_normal(10))
            if train == "poison" and i in BAD:
                dw, db = -5 * dw, -5 * db
            ms.append({"w": ag.reference_model["w"] + dw, "b": ag.reference_model["b"] + db})
        before = np.concatenate([ag.reference_model["w"].ravel(), ag.reference_model["b"]])
        with contextlib.redirect_stdout(io.StringIO()):     # the aggregator's own log lines
            agg = ag.aggregate(ms)
            ag.deliver_global(agg, N)
        after = np.concatenate([agg["w"].ravel(), agg["b"]])
        step = float(np.dot(after - before, signal))
        r = dict(left_out=list(getattr(ag, "last_vss_rejected", [])),
                 seed=SEEDS.get(ag.round - 1),
                 rejected=list(ag.rejected_last_round),
                 zk=list(getattr(ag, "last_zk_rejected", [])),
                 late=list(getattr(ag, "last_zk_late", [])),
                 bad_holders=list(getattr(ag, "last_bad_reveals", [])),
                 sum=ag.last_sum_check,
                 alarms=len(getattr(ag, "last_alarms", []) or []),
                 breach=bool(getattr(ag, "last_privacy_breach", False)),
                 model_alarms=list(getattr(ag, "last_model_alarms", []) or []),
                 step=step)
        rows.append(r)
        if not quiet:
            seed = "-" if r["seed"] is None else hashlib.sha256(str(r["seed"]).encode()).hexdigest()[:12]
            acc = [i for i in range(N) if i not in r["rejected"] and i not in r["left_out"] and i not in r["late"]]
            print(f"  round {rnd}")
            print(f"    Phase 3  VSS deals checked by every holder: {N - len(r['left_out'])}/{N} qualified"
                  f"{', left out ' + str(r['left_out']) if r['left_out'] else ''}")
            print(f"    Phase 1  uploads + commitments fixed on the board, then committee beacon seed {seed}")
            stopped = r["alarms"] > 0 and step == 0
            if stopped:
                print(f"    Phase 2  screening ({screening}): done, but the server's accepted set was split")
            else:
                print(f"    Phase 2  screening ({screening}): rejected {r['rejected'] or 'none'}")
            print(f"    Phase 5  proofs: named before screening {r['zk'] or 'none'}; "
                  f"removed after acceptance {r['late'] or 'none'}")
            print(f"    Phase 3  unmasking with t = {t} shares per secret: wrong shares from holders "
                  f"{r['bad_holders'] or 'none'}")
            print(f"    Phase 1  sum check: {'not reached (holders refused to unmask)' if stopped else 'PASS' if r['sum'] else 'FAIL (round discarded)'}")
            print(f"    Phase 4  server alarms: {r['alarms']}, privacy breach: {'YES' if r['breach'] else 'no'}, "
                  f"clients that caught a wrong model: {r['model_alarms'] or 'none'}")
            print(f"    result   aggregated clients {acc}; model moved the honest way: "
                  f"{'yes' if step > 0 else 'no (round stopped)' if step == 0 else 'NO, poisoned'}")
    if getattr(ag, "mpc", None) is not None:
        ag.mpc.stop()
    return rows


def judge(name, rows):
    ok = {
        "honest": all(r["sum"] and not r["rejected"] and not r["zk"] and not r["late"] and not r["alarms"]
                      and not r["model_alarms"] and r["step"] > 0 for r in rows),
        "poison": all(set(BAD) <= set(r["rejected"]) and r["sum"] and r["step"] > 0 for r in rows),
        "sketchlie": all(r["zk"] == BAD and r["sum"] and r["step"] > 0 for r in rows),
        "commitlie": all(set(r["late"]) | set(r["rejected"]) >= set(BAD) and r["late"] and r["sum"]
                         and r["step"] > 0 for r in rows),
        "badshare": all(r["left_out"] == BAD and r["sum"] and r["step"] > 0 for r in rows),
        "badreveal": all(set(r["bad_holders"]) >= set(BAD) and r["sum"] and r["step"] > 0 for r in rows),
        "split_accepted": all(not r["breach"] and r["alarms"] > 0 for r in rows),
        "wrong_model": all(len(r["model_alarms"]) == 1 and r["sum"] for r in rows),
    }[name]
    return ok


def judge_off(name, rows):
    """What the attack achieves with its fix switched off."""
    if name in ("sketchlie", "commitlie", "badshare", "badreveal"):
        lost = sum(1 for r in rows if not r["sum"])
        return f"{lost}/{len(rows)} rounds lost (sum check fails, nobody named)"
    if name == "split_accepted":
        return f"privacy breach in {sum(r['breach'] for r in rows)}/{len(rows)} rounds"
    if name == "wrong_model":
        return "the victim silently trains on the wrong model (no client notices)"
    return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mpc", action="store_true", help="screening inside the committee MPC (needs BCFL_MPSPDZ)")
    ap.add_argument("--compare", action="store_true", help="also run each attack with its fix switched off")
    ap.add_argument("--rounds", type=int, default=2)
    ap.add_argument("--only", nargs="*", choices=list(SCENARIOS))
    a = ap.parse_args()
    screening = "mpc" if a.mpc else "plain"
    if a.mpc and not os.environ.get("BCFL_MPSPDZ"):
        sys.exit("--mpc needs BCFL_MPSPDZ (export BCFL_MPSPDZ=~/MP-SPDZ)")
    print(f"C1 demo: {N} clients, attackers {BAD}, Shamir threshold t = {sf.malicious_threshold(N)}, "
          f"screening {screening}, {a.rounds} rounds per scenario\n")
    summary = []
    for name in a.only or SCENARIOS:
        desc, _, _, off, expect = SCENARIOS[name]
        print(f"=== {name}: {desc}")
        print(f"    expected: {expect}")
        rows = run(name, screening, {}, a.rounds)
        ok = judge(name, rows)
        print(f"  ==> {'OK' if ok else 'NOT AS EXPECTED'}")
        line = [name, "OK" if ok else "FAIL", ""]
        if a.compare and off:
            whats = []
            for o in (off if isinstance(off, list) else [off]):
                rows_off = run(name, screening, o, a.rounds, quiet=True)
                what = judge_off(name, rows_off)
                label = ", ".join(f"{k}={v}" for k, v in o.items())
                print(f"  without the fix ({label}): {what}")
                whats.append(f"{what} [{label}]" if isinstance(off, list) else what)
            if name == "split_accepted":
                print("  (with the anchors off, t = 7 alone still stops the split; at t = 6 the victim's update is "
                      "unmasked alone - Bonawitz's bound 2t > n + n_C)")
            line[2] = "; ".join(whats)
        print()
        summary.append(line)
    print("Summary")
    for name, res, off in summary:
        print(f"  {name:15s} {res:5s} {('| without fix: ' + off) if off else ''}")
    bad = [s for s in summary if s[1] != "OK"]
    print(f"\n{len(summary) - len(bad)}/{len(summary)} scenarios behaved as expected")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
