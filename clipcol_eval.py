"""Quick plaintext check (18 Dec 2026): do the group collusion rule and norm clipping + noise stop
the stealthy non-IID backdoor (poison-frac 0.2), and what do they cost on accuracy?

Plaintext rounds only (secagg sim, screening plain, no chain), FashionMNIST, 10 clients, 3 attackers,
non-IID alpha 0.5, 30 rounds. Runs that already have a full CSV are skipped.

  python clipcol_eval.py               # run seed 1 (the seed where stealth got through), then summarise
  python clipcol_eval.py --seeds 1 3   # more seeds
  python clipcol_eval.py --summary     # summary only
"""
import argparse
import csv
import os
import subprocess
import sys
import time

OUT = "results/clipcol"
PLAIN = ["--aggregator", "repsketch", "--sketch-dim", "64", "--class-check", "--collusion-check",
         "--non-iid", "--alpha", "0.5"]
STEALTH = ["--attack", "backdoor", "--num-malicious", "3", "--poison-frac", "0.2"]
NONE = ["--attack", "none", "--num-malicious", "0"]
GROUP = ["--collusion-rule", "group", "--collusion-threshold", "0.45"]
CLIP = ["--clip"]
NOISE = ["--noise-lambda", "0.001"]

VARIANTS = [                                    # name, args
    ("stealth_base", STEALTH),
    ("stealth_group", STEALTH + GROUP),
    ("stealth_clip", STEALTH + CLIP),
    ("stealth_group_clip", STEALTH + GROUP + CLIP),
    ("stealth_group_clip_noise", STEALTH + GROUP + CLIP + NOISE),
    ("none_base", NONE),
    ("none_group_clip_noise", NONE + GROUP + CLIP + NOISE),
]


def path(name, seed):
    return os.path.join(OUT, f"{name}_s{seed}.csv")


def complete(p, rounds):
    if not os.path.exists(p):
        return False
    with open(p) as f:
        return sum(1 for _ in f) - 1 >= rounds


def run(seeds, rounds):
    os.makedirs(OUT, exist_ok=True)
    todo = [(n, a, s) for s in seeds for n, a in VARIANTS if not complete(path(n, s), rounds)]
    for k, (name, args, seed) in enumerate(todo, 1):
        cmd = [sys.executable, "test.py", "--benchmark", "FashionMNIST", "--rounds", str(rounds),
               "--no-client-test"] + PLAIN + args + ["--seed", str(seed), "--results", path(name, seed)]
        print(f"[{k}/{len(todo)}] {name} seed {seed}", flush=True)
        t0 = time.time()
        with open(path(name, seed)[:-4] + ".log", "w") as log:
            rc = subprocess.call(cmd, stdout=log, stderr=subprocess.STDOUT)
        print(f"    done in {(time.time() - t0) / 60:.1f} min (exit {rc})", flush=True)


def _f(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def summary(seeds):
    print(f"\n{'run':28s} {'seed':>4s} {'acc_last5':>9s} {'asr_last5':>9s} {'asr_max':>7s} "
          f"{'mal_in_avg':>10s} {'honest_rej':>10s}")
    for s in seeds:
        for name, _ in VARIANTS:
            p = path(name, s)
            if not os.path.exists(p):
                continue
            rows = list(csv.DictReader(open(p)))
            if not rows:
                continue
            last = rows[-5:]
            acc = sum(float(r["global_acc"]) for r in last) / len(last)
            asr = [_f(r["backdoor_asr"]) for r in rows]
            asr = [a for a in asr if a is not None]
            asr5 = [_f(r["backdoor_asr"]) for r in last]
            asr5 = [a for a in asr5 if a is not None]
            mal = [_f(r["malicious_included"]) for r in rows]
            mal = [m for m in mal if m is not None]
            hon = sum(int(_f(r["honest_rejected"]) or 0) for r in rows)
            print(f"{name:28s} {s:4d} {acc:9.2f} "
                  f"{(sum(asr5) / len(asr5)) if asr5 else float('nan'):9.2f} "
                  f"{max(asr) if asr else float('nan'):7.2f} "
                  f"{(sum(mal) / len(mal)) if mal else float('nan'):10.2f} {hon:10d}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, nargs="+", default=[1])
    ap.add_argument("--rounds", type=int, default=30)
    ap.add_argument("--summary", action="store_true")
    a = ap.parse_args()
    if not a.summary:
        run(a.seeds, a.rounds)
    summary(a.seeds)
