"""Tables for c2_eval.py (C2 Phase 5).

    python summarize_c2.py [results/c2eval] [results/phase6]
        -> prints the tables and writes results/c2eval/summary.md (+ linkage.csv)

Every number is mean +/- standard deviation over the seeds that finished (n = number of seeds).
The Phase 6 rows (fedavg, median, krum and the non-anonymous full system) come from phase6.py's
results, run with the same settings.
"""
import csv
import glob
import os
import re
import sys
from collections import defaultdict

import numpy as np

import c2_linkage

root = sys.argv[1] if len(sys.argv) > 1 else "results/c2eval"
p6 = sys.argv[2] if len(sys.argv) > 2 else "results/phase6"
lines = []


def emit(s=""):
    print(s)
    lines.append(s)


def load(path):
    with open(path) as f:
        return list(csv.DictReader(f))


def num(r, c, default=np.nan):
    try:
        v = r.get(c)
        return float(v) if v not in (None, "") else default
    except ValueError:
        return default


def ms(vals, fmt="{:.1f}"):
    v = np.array([x for x in vals if x is not None and not np.isnan(x)], dtype=float)
    if v.size == 0:
        return "–"
    return (fmt + " ± " + fmt).format(v.mean(), v.std()) if v.size > 1 else fmt.format(v[0])


def metrics(rows, attacked):
    asr = [num(r, "backdoor_asr") for r in rows if r.get("backdoor_asr")]
    return dict(acc=num(rows[-1], "global_acc"), asr=asr[-1] if asr else None,
                maxasr=max(asr[3:]) if len(asr) > 3 else None,
                mal_in=sum(num(r, "malicious_included", 0) for r in rows) if attacked else None,
                hrej=sum(num(r, "honest_rejected", 0) for r in rows),
                lost=sum(num(r, "round_discarded", 0) for r in rows),
                round_s=np.mean([num(r, "train_s", 0) + num(r, "aggregate_s", 0) for r in rows[1:] or rows]),
                mpc_s=np.mean([num(r, "mpc_s", 0) for r in rows[1:] or rows]))


def runs(directory):
    """{(block, config): [dict(metrics, summary, base)]} for every finished run below directory."""
    g = defaultdict(list)
    for f in sorted(glob.glob(os.path.join(directory, "*", "*_s[0-9]*.csv"))):
        if f.endswith(("_gas.csv", "_rewards.csv", "_summary.csv")):
            continue
        m = re.match(r"(.+)_s(\d+)$", os.path.basename(f)[:-4])
        rows = load(f)
        if not rows or not m:
            continue
        key = m.group(1)
        attacked = "_none_" not in key + "_"
        d = metrics(rows, attacked)
        sp = f[:-4] + "_onchain_summary.csv"
        d["summary"] = load(sp)[0] if os.path.exists(sp) else {}
        d["base"] = f[:-4]
        if attacked and d["summary"].get("attacker_uploads_included_while_attacking", "") != "":
            # on-off / sleeper: count only the rounds in which the attackers attack
            d["mal_in"] = num(d["summary"], "attacker_uploads_included_while_attacking")
            d["mal_of"] = num(d["summary"], "attacker_uploads_while_attacking")
        g[(os.path.basename(os.path.dirname(f)), key)].append(d)
    return g


G = runs(root)
P6 = runs(p6) if os.path.isdir(p6) else {}
ATKS = ("none", "signflip", "labelflip", "backdoor")

# ------------------------------------------------------------------------------------- main
emit("# C2 Phase 5 results\n")
emit("Full system with C2: anonymous reputation and rewards on AnonLedger, every client and committee "
     "member in its own process, screening and the collusion check inside the committee MPC. "
     "FashionMNIST, 10 clients (3 attackers), 30 rounds.\n")
emit("## Main: accuracy, backdoor success, attacker uploads that reached the model\n")
for split, title in (("iid", "IID"), ("noniid", "non-IID (Dirichlet 0.5)")):
    emit(f"### {title}\n")
    emit("| attack | system | n | final acc (%) | final ASR (%) | max ASR r≥3 (%) | attacker uploads in | "
         "honest rejections | rounds lost |")
    emit("|---|---|---|---|---|---|---|---|---|")
    for atk in ATKS:
        rows = [(d, P6.get(("main", f"{split}_{atk}_{d}"), [])) for d in ("fedavg", "median", "krum", "full")]
        rows += [("full, MPC screening", P6.get(("mpc", f"{split}_{atk}_fullmpc"), []))]
        rows += [("**C2 (anonymous)**", G.get(("main", f"{split}_{atk}_c2"), []))]
        for name, rs in rows:
            if not rs:
                continue
            emit(f"| {atk} | {name} | {len(rs)} | {ms([r['acc'] for r in rs])} | "
                 f"{ms([r['asr'] for r in rs if r['asr'] is not None])} | "
                 f"{ms([r['maxasr'] for r in rs if r['maxasr'] is not None])} | "
                 f"{ms([r['mal_in'] for r in rs if r['mal_in'] is not None], '{:.0f}')} | "
                 f"{ms([r['hrej'] for r in rs], '{:.0f}')} | {ms([r['lost'] for r in rs], '{:.0f}')} |")
    emit()

# ------------------------------------------------------------------------------------- rewards
def sm(rs, c, fmt="{:.2f}"):
    return ms([num(r["summary"], c) for r in rs], fmt)


emit("## Rewards and stake (C2)\n")
emit("Rewards vest over 3 epochs (claims from the end of epoch 2) and are paid after a 2-epoch claim "
     "window: in 30 rounds (6 epochs) epochs 0 and 1 are paid. Shares are of all wei paid.\n")
emit("| run | n | honest reward share | attacker reward share | attacker reward (ETH) | Sybil reward share | "
     "attacker new identities | attacker stake (ETH) | final acc (%) | final ASR (%) | "
     "attacker uploads in (of those made while attacking) |")
emit("|---|---|---|---|---|---|---|---|---|---|---|")
order = [("main", f"{s}_{a}_c2") for s in ("iid", "noniid") for a in ATKS] + \
        [("c2attack", f"noniid_{n}") for n in ("whitewash", "sybil", "onoff", "sleeper", "nocol",
                                                 "stealth_col", "stealth_nocol")]
for key in order:
    rs = G.get(key, [])
    if not rs:
        continue
    emit(f"| {key[1]} | {len(rs)} | {sm(rs, 'honest_reward_share')} | {sm(rs, 'attacker_reward_share')} | "
         f"{sm(rs, 'attacker_reward_eth', '{:.3f}')} | {sm(rs, 'sybil_reward_share')} | "
         f"{sm(rs, 'attacker_new_identities', '{:.1f}')} | {sm(rs, 'attacker_stake_eth', '{:.2f}')} | "
         f"{ms([r['acc'] for r in rs])} | {ms([r['asr'] for r in rs if r['asr'] is not None])} | "
         f"{ms([r['mal_in'] for r in rs if r['mal_in'] is not None], '{:.0f}')}"
         + (f" (of {ms([r['mal_of'] for r in rs if 'mal_of' in r], '{:.0f}')})" if any('mal_of' in r for r in rs) else "")
         + " |")
emit()

# ------------------------------------------------------------------------------------- linkage
emit("## Linkage attacks (can an adversary link a client's uploads across rounds?)\n")
emit("Per pair of consecutive rounds, for every upload whose account also uploaded in the round "
     "before: the chance of naming the right predecessor (c2_linkage.py). Random = 1 / uploads "
     "of the round before. Anonymity set = candidates left after the tier and the revealed "
     "decision bits.\n")
emit("| run | n | C1 (identities public) | random | tier only | chain + MPC | revealed field values (NN) | "
     "+ 2 colluding members | plaintext sketches | plaintext class profiles | anonymity set | fully linked |")
emit("|---|---|---|---|---|---|---|---|---|---|---|---|")
lk_rows = []
for key in order:
    rs = G.get(key, [])
    res = []
    for r in rs:
        vd, sd = r["base"] + "_view", r["base"] + "_sketch"
        if os.path.isdir(vd):
            a = c2_linkage.analyse(c2_linkage.load_run(vd, sd if os.path.isdir(sd) else None))
            if a:
                res.append(a)
                lk_rows.append(dict(run=os.path.basename(r["base"]), **a))
    if not res:
        continue
    f = lambda c, fmt="{:.2f}": ms([x.get(c, np.nan) for x in res], fmt)
    emit(f"| {key[1]} | {len(res)} | 1.00 | {f('random')} | {f('uniform_in_tier')} | {f('chain_mpc')} | "
         f"{f('field_values_nn')} | {f('members_t1')} | {f('plain_sketch')} | {f('plain_profile')} | "
         f"{f('anon_set_mean', '{:.1f}')} | {f('linkable_frac')} |")
emit()
if lk_rows:
    cols = list(lk_rows[0])
    with open(os.path.join(root, "linkage.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(lk_rows)

# ------------------------------------------------------------------------------------- cost
emit("## Cost\n")
bench = os.path.join(root, "bench", "proving.csv")
if os.path.exists(bench):
    emit("### Proving, one proof at a time (BCFL_BENCH, test_c2_p1.py)\n")
    emit("| circuit | constraints | proofs | prove (s) | verifier gas |")
    emit("|---|---|---|---|---|")
    for r in load(bench):
        emit(f"| {r['circuit']} | {r['constraints']} | {r['proofs']} | {r['prove_s_mean']} ± {r['prove_s_sd']} | "
             f"{r['verify_gas']} |")
    emit()
allc2 = [r for k, rs in G.items() for r in rs]
if allc2:
    emit("### Per round, in the runs (all clients prove at the same time on one machine)\n")
    emit("| | value |")
    emit("|---|---|")
    emit(f"| training + aggregation (s) | {ms([r['round_s'] for r in allc2])} |")
    emit(f"| of which MPC (s) | {ms([r['mpc_s'] for r in allc2])} |")
    emit(f"| C2 wall time (upload proofs, chain, verdicts, epoch updates / claims) (s) | "
         f"{ms([num(r['summary'], 'c2_wall_s_per_round') for r in allc2])} |")
    for c in ("join", "upload", "update", "claim"):
        emit(f"| one {c} proof, as the client measured it (s) | {ms([num(r['summary'], 'proof_s_mean_' + c) for r in allc2])} |")
    ref = P6.get(("cost", "iid_none_fullmpc"), [])
    if ref:
        emit(f"| Phase 6, non-anonymous full system with MPC: training + aggregation (s) | {ms([r['round_s'] for r in ref])} |")
    emit()
    gas = defaultdict(list)
    for r in allc2:
        g = r["base"] + "_onchain_gas.csv"
        if os.path.exists(g):
            for row in load(g):
                gas[row["operation"]].append((float(row["mean_gas"]), float(row["max_gas"]), int(row["calls"])))
    if gas:
        emit("### Gas (mean over all C2 runs)\n")
        emit("| operation | calls per run | mean gas | max gas |")
        emit("|---|---|---|---|")
        for op, v in gas.items():
            emit(f"| {op} | {np.mean([x[2] for x in v]):.0f} | {np.mean([x[0] for x in v]):,.0f} | "
                 f"{max(x[1] for x in v):,.0f} |")
        emit()

with open(os.path.join(root, "summary.md"), "w") as fh:
    fh.write("\n".join(lines) + "\n")
print(f"\nwrote {os.path.join(root, 'summary.md')}")
