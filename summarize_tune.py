"""
Tables for the tune block of c2_eval.py (tauAgg 0.60 vs 0.45, non-IID, seeds 1-3):
results/c2eval/tune/summary.md, and a replay of the recorded check outcomes under more
thresholds (the members' verdict is "passed every check" whatever the tier, so the replay
of the reputation itself is exact; what it cannot replay is that a different set of aggregated
clients changes the model and so later verdicts).

    python summarize_tune.py
"""
import csv
import glob
import os
import re
import sys

import numpy as np

from chainfl.zkstate import ACCEPTED, REJECTED, SCALE, E, rep_step

ROOT = os.environ.get("TUNE_ROOT", "results/c2eval/tune")
MAL = {0, 1, 2}
N = 10
REPLAY_TAUS = [0.60, 0.55, 0.50, 0.45, 0.40, 0.30]


def ids(s):
    return {int(x) for x in s.split()} if s else set()


def failed(r):
    return ids(r["rej_screen"]) | ids(r["rej_class"]) | ids(r["rej_collusion"]) | ids(r.get("rej_zk", ""))


def summary_of(path):
    s = path[:-4] + "_onchain_summary.csv"
    if not os.path.exists(s):
        return {}
    with open(s) as f:
        rows = list(csv.reader(f))
    if len(rows) == 2:                                   # header + one row
        return dict(zip(rows[0], rows[1]))
    return {r[0]: r[1] for r in rows if len(r) >= 2}


def metrics(path):
    rows = list(csv.DictReader(open(path)))
    hon_screen = sum(len(failed(r) - MAL) for r in rows)
    hon_rep = sum(len(ids(r["rej_reputation"]) - MAL) for r in rows)
    mal_in = sum(int(r["malicious_included"] or 0) for r in rows if r["attack_on"] == "1")
    asr = [float(r["backdoor_asr"]) for r in rows if r["backdoor_asr"] not in ("", None)]
    s = summary_of(path)
    return dict(acc=float(rows[-1]["global_acc"]), hon_checks=hon_screen, hon_rep=hon_rep, mal_in=mal_in,
                asr=asr[-1] if asr else None, max_asr=max(asr[3:]) if len(asr) > 3 else None,
                hon_share=float(s["honest_reward_share"]) if s.get("honest_reward_share") not in (None, "") else None,
                rounds=len(rows))


def replay(rows, tau, init=0.75):
    rep = {c: int(init * SCALE) for c in range(N)}
    start = dict(rep)
    hon_excl = mal_in = 0
    for t, r in enumerate(rows):
        if t % E == 0:
            start = dict(rep)
        bad = failed(r)
        for c in range(N):
            ok = c not in bad
            elig = start[c] >= tau * SCALE
            hon_excl += c not in MAL and ok and not elig
            mal_in += c in MAL and r["attack_on"] == "1" and ok and elig
            rep[c] = rep_step(rep[c], ACCEPTED if ok else REJECTED)
    return hon_excl, mal_in


def ms(v, fmt="{:.1f}"):
    v = [x for x in v if x is not None]
    if not v:
        return "–"
    return (fmt + " ± " + fmt).format(np.mean(v), np.std(v))


def main():
    runs = {}
    for p in sorted(glob.glob(os.path.join(ROOT, "*_s[0-9].csv"))):
        m = re.match(r"noniid_(.+)_tau(\d{3})_s(\d)\.csv", os.path.basename(p))
        if m:
            runs.setdefault((m.group(1), int(m.group(2)) / 100), []).append(p)
    if not runs:
        sys.exit(f"no runs in {ROOT} (python c2_eval.py --only tune)")
    out = ["# Reputation threshold tauAgg (non-IID, FashionMNIST, 10 clients, 3 attackers, 30 rounds)", "",
           "honest rejected by checks: honest uploads that failed screening / class / collusion / ZK. "
           "honest left out by reputation: honest uploads that passed every check but were tier 0 "
           "(rep < tauAgg at the start of the epoch). attacker uploads in: attacking uploads that "
           "reached the model.", "",
           "| attack | tauAgg | n | final acc (%) | final ASR (%) | max ASR r≥3 (%) | honest rejected by checks "
           "| honest left out by reputation | attacker uploads in | honest reward share |",
           "|---|---|---|---|---|---|---|---|---|---|"]
    for (atk, tau) in sorted(runs, key=lambda k: (k[0], -k[1])):
        ms_ = [metrics(p) for p in runs[(atk, tau)]]
        out.append(f"| {atk} | {tau:.2f} | {len(ms_)} | {ms([m['acc'] for m in ms_])} | {ms([m['asr'] for m in ms_])} "
                   f"| {ms([m['max_asr'] for m in ms_])} | {ms([m['hon_checks'] for m in ms_], '{:.0f}')} "
                   f"| {ms([m['hon_rep'] for m in ms_], '{:.0f}')} | {ms([m['mal_in'] for m in ms_], '{:.0f}')} "
                   f"| {ms([m['hon_share'] for m in ms_], '{:.2f}')} |")
    out += ["", "## Replay of the recorded check outcomes under other thresholds", "",
            "Each run's own checks, reputation recomputed with the circuits' rule (zkstate.rep_step) for "
            "each tauAgg: honest uploads left out by reputation / attacking uploads that passed the "
            "checks and would be in. Run value = the tauAgg the run used.", "",
            "| run | tauAgg of the run | " + " | ".join(f"{t:.2f}" for t in REPLAY_TAUS) + " |",
            "|---|---|" + "---|" * len(REPLAY_TAUS)]
    for (atk, tau) in sorted(runs, key=lambda k: (k[0], -k[1])):
        rows = [list(csv.DictReader(open(p))) for p in runs[(atk, tau)]]
        cells = []
        for t in REPLAY_TAUS:
            v = np.array([replay(r, t) for r in rows], dtype=float)
            cells.append(f"{v[:, 0].mean():.1f} / {v[:, 1].mean():.1f}")
        out.append(f"| {atk} | {tau:.2f} | " + " | ".join(cells) + " |")
    os.makedirs(ROOT, exist_ok=True)
    with open(os.path.join(ROOT, "summary.md"), "w") as f:
        f.write("\n".join(out) + "\n")
    print("\n".join(out))


if __name__ == "__main__":
    main()
