"""Paired t-tests over the five seeds: mean latency of every configuration against D0, and D2's attack success rate in the
two evaluation splits. p_value is uncorrected; p_holm is Holm-adjusted over all latency tests.
Output: results/significance.csv (needs the full 5-repeat run of run_perf.py)
python significance.py"""
import csv
import os

import pandas as pd
from scipy.stats import ttest_rel

import config as C


def holm(ps):
    """Holm step-down adjustment of a list of p-values."""
    order = sorted(range(len(ps)), key=ps.__getitem__)
    out, running = [0.0] * len(ps), 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (len(ps) - rank) * ps[i]))
        out[i] = running
    return out


def main():
    p = pd.read_csv(os.path.join(C.RESULTS_DIR, "perf_raw.csv"))
    s = pd.read_csv(os.path.join(C.RESULTS_DIR, "security_raw.csv"))
    with open(os.path.join(C.RESULTS_DIR, "significance.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["test", "size", "threads", "config", "difference_%", "p_value", "p_holm"])
        rows, ps = [], []
        for (size, th), g in p.groupby(["size", "threads"]):
            q = g.pivot(index="repeat", columns="config", values="mean_ms")
            for c in q.columns.drop("D0"):
                ps.append(float(ttest_rel(q[c], q.D0).pvalue))
                rows.append(["mean latency vs D0", size, th, c, f"{100 * (q[c].mean() / q.D0.mean() - 1):.1f}", f"{ps[-1]:.4f}"])
        w.writerows(r + [f"{h:.4f}"] for r, h in zip(rows, holm(ps)))
        a = s[(s.category != "benign") & (s.config == "D2")]
        r = a.assign(x=a.outcome == "success").groupby(["split", "seed"]).x.mean().unstack(0) * 100
        w.writerow(["D2 ASR family vs random split (points)", 10000, "", "D2", f"{(r.family - r.random).mean():.1f}", f"{ttest_rel(r.family, r.random).pvalue:.4f}", ""])


if __name__ == "__main__":
    main()
