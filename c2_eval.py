"""
C2 Phase 5: the evaluation of the hardened C2 (anonymous reputation and rewards on AnonLedger,
every client and committee member in its own process, screening and collusion check in the
committee MPC). Every run: FashionMNIST, 10 clients, 30 rounds (6 epochs), --onchain.

  main      none / signflip / labelflip / backdoor x IID / non-IID (Dirichlet 0.5) x seeds 1-3.
            Same settings as Phase 6's main block (phase6.py), so C2 sits next to fedavg /
            median / krum / the non-anonymous full system there.
  c2attack  non-IID, seeds 1-3:
              whitewash     labelflip; an attacker below tau re-registers (new account, stake),
                            probation 3 rounds
              sybil         backdoor + 3 idle Sybil accounts that try to claim rewards
              onoff         labelflip, attacking every other 5 rounds
              sleeper       signflip, honest for 10 rounds, then attacking
              nocol         backdoor without the collusion check (compare: main noniid backdoor)
              stealth_col / stealth_nocol
                            colluding stealthy backdoor (20% of each batch poisoned), with and
                            without the collusion check (tag linking inside the MPC)
  bench     proving time of each circuit, one proof at a time (BCFL_BENCH=5 test_c2_p1.py)
  tune      the reputation threshold tauAgg: non-IID signflip / labelflip / stealth_col x
            tauAgg 0.60 and 0.45 x seeds 1-3 (only with --only tune; summarize_tune.py). Both values
            run on the same code, so the difference is the threshold alone.

Every --onchain run also writes its adversary view (--c2-dump .._view) and its screening inputs
(--dump-screening .._sketch) for the linkage attacks (c2_linkage.py). Results go to
results/c2eval/<block>/<name>.csv (+ _onchain_{summary,gas,rewards}.csv, .log); a run whose CSV
already has all its rounds is skipped, so the script can be stopped and started again. The runs go
one at a time (each starts 13 processes and the 5-party MPC on fixed ports).

    python c2_eval.py --list                    # what is done / still to do
    python c2_eval.py --smoke                   # 9 configurations, 5 rounds, seed 1 (~1.5 h)
    python c2_eval.py --only main --match noniid
    python c2_eval.py --only tune                # tauAgg 0.60 vs 0.45 (18 runs); summarize_tune.py
    python c2_eval.py                           # everything (~35 h on a laptop)
    python summarize_c2.py                      # tables: results/c2eval/summary.md
"""
import argparse
import itertools
import os
import subprocess
import sys
import time

OUT = "results/c2eval"
SEEDS = [1, 2, 3]
FULL = ["--aggregator", "repsketch", "--sketch-dim", "64", "--class-check", "--collusion-check",
        "--secagg", "hardened", "--screening", "mpc", "--onchain"]
NONIID = ["--non-iid", "--alpha", "0.5"]
TAUS = [0.60, 0.45]                             # tune block: tauAgg


def attack_args(atk):
    return ["--attack", atk, "--num-malicious", "0" if atk == "none" else "3"]


def jobs(rounds=30, seeds=SEEDS):
    out = []
    for split, atk, seed in itertools.product(["iid", "noniid"], ["none", "signflip", "labelflip", "backdoor"], seeds):
        out.append(dict(block="main", name=f"{split}_{atk}_c2_s{seed}", rounds=rounds,
                        args=FULL + attack_args(atk) + (NONIID if split == "noniid" else []) + ["--seed", str(seed)]))
    nocol = [a for a in FULL if a != "--collusion-check"]
    c2 = {
        "whitewash": FULL + attack_args("labelflip") + ["--whitewash", "--probation", "3"],
        "sybil": FULL + attack_args("backdoor") + ["--sybil", "3"],
        "onoff": FULL + attack_args("labelflip") + ["--attack-mode", "onoff", "--attack-period", "5"],
        "sleeper": FULL + attack_args("signflip") + ["--attack-mode", "sleeper", "--attack-period", "10"],
        "nocol": nocol + attack_args("backdoor"),
        "stealth_col": FULL + attack_args("backdoor") + ["--poison-frac", "0.2"],
        "stealth_nocol": nocol + attack_args("backdoor") + ["--poison-frac", "0.2"],
    }
    for (name, args), seed in itertools.product(c2.items(), seeds):
        out.append(dict(block="c2attack", name=f"noniid_{name}_s{seed}", rounds=rounds,
                        args=args + NONIID + ["--seed", str(seed)]))
    tune = {"signflip": FULL + attack_args("signflip"), "labelflip": FULL + attack_args("labelflip"),
            "stealth_col": c2["stealth_col"]}
    for (name, args), tau, seed in itertools.product(tune.items(), TAUS, seeds):
        out.append(dict(block="tune", name=f"noniid_{name}_tau{int(round(tau * 100)):03d}_s{seed}", rounds=rounds,
                        args=args + NONIID + ["--rep-tau", f"{tau:.2f}", "--seed", str(seed)]))
    return out


def csv_of(job):
    return os.path.join(OUT, job["block"], job["name"] + ".csv")


def done(job):
    path = csv_of(job)
    if not os.path.exists(path) or not os.path.exists(path[:-4] + "_onchain_summary.csv"):
        return False
    with open(path) as f:
        return sum(1 for _ in f) - 1 >= job["rounds"]


def command(job):
    base = csv_of(job)[:-4]
    return [sys.executable, "test.py", "--benchmark", "FashionMNIST", "--rounds", str(job["rounds"]),
            "--no-client-test"] + job["args"] + ["--results", base + ".csv", "--c2-dump", base + "_view",
                                                 "--dump-screening", base + "_sketch"]


def bench(n=5):
    out = os.path.join(OUT, "bench", "proving.csv")
    if os.path.exists(out):
        print(f"skip bench ({out} exists)")
        return True
    os.makedirs(os.path.dirname(out), exist_ok=True)
    env = dict(os.environ, BCFL_BENCH=str(n), BCFL_BENCH_OUT=out)
    with open(os.path.join(OUT, "bench", "test_c2_p1.log"), "w") as log:
        r = subprocess.run([sys.executable, "test_c2_p1.py"], stdout=log, stderr=subprocess.STDOUT, env=env)
    print(f"bench: {'ok' if r.returncode == 0 and os.path.exists(out) else 'FAILED (see the log)'} -> {out}")
    return r.returncode == 0


def main():
    global OUT
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", choices=["main", "c2attack", "bench", "tune"], action="append")
    ap.add_argument("--match", action="append", help="only runs whose name contains this (repeatable)")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--smoke", action="store_true", help="9 configurations, 5 rounds, seed 1")
    a = ap.parse_args()
    todo = jobs()
    if a.smoke:                                 # every C2-specific path once: 5 rounds = one epoch end
        OUT = "results/c2eval_smoke"
        todo = [j for j in jobs(5, [1]) if j["block"] == "c2attack"
                or j["name"].startswith(("iid_none", "noniid_backdoor"))]
    if a.only:
        todo = [j for j in todo if j["block"] in a.only]
    else:
        todo = [j for j in todo if j["block"] != "tune"]
    if a.match:
        todo = [j for j in todo if any(m in j["name"] for m in a.match)]
    if a.list:
        for j in todo:
            print(("done  " if done(j) else "todo  ") + j["block"] + "/" + j["name"])
        print(f"{sum(not done(j) for j in todo)} of {len(todo)} runs still to do")
        return
    if not os.environ.get("BCFL_MPSPDZ"):
        sys.exit("BCFL_MPSPDZ is not set (every C2 run screens inside the committee MPC)")
    if (not a.only or "bench" in a.only) and not a.smoke and not a.match:
        bench()
    todo = [j for j in todo if not done(j)]
    print(f"{len(todo)} runs to do, one at a time")
    t0, failed = time.time(), []
    for k, job in enumerate(todo):
        os.makedirs(os.path.join(OUT, job["block"]), exist_ok=True)
        port = 20000 + 7 * (k % 500)            # its own chain port (a finished run's anvil can linger)
        env = dict(os.environ, BCFL_CHAIN_PORT=str(port), BCFL_C2_PORT=str(15100 + 20 * (k % 50)))
        print(f"[{k + 1}/{len(todo)}] {job['block']}/{job['name']}  ({(time.time() - t0) / 3600:.1f} h so far)",
              flush=True)
        with open(csv_of(job)[:-4] + ".log", "w") as log:
            r = subprocess.run(command(job), stdout=log, stderr=subprocess.STDOUT, env=env)
        if r.returncode != 0 or not done(job):
            failed.append(job["name"])
            print(f"    FAILED (exit {r.returncode}), see {csv_of(job)[:-4]}.log", flush=True)
        time.sleep(3)
    print(f"finished in {(time.time() - t0) / 3600:.1f} h; {len(failed)} failed" + (f": {failed}" if failed else ""))


if __name__ == "__main__":
    main()
