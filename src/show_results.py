"""Prints the result tables of the report (Tables IV-VII), computed from the raw CSV files, and shows the figures.
python show_results.py security       Table IV and Table V
python show_results.py ablation       Table VI and the privilege probe
python show_results.py performance    Table VII, latency percentiles, guard cost, $where lookup, regex search, p-values
python show_results.py figures        opens a window with the result figures
Options: --dir <folder> reads another results folder, --figdir <folder> another figures folder."""
import os
import sys

import pandas as pd

import config as C

CONFIGS = ["D0", "D1", "D2", "L1", "L2", "L3", "LDF"]
R = sys.argv[sys.argv.index("--dir") + 1] if "--dir" in sys.argv else C.RESULTS_DIR
F = sys.argv[sys.argv.index("--figdir") + 1] if "--figdir" in sys.argv else C.FIG_DIR


def read(name):
    df = pd.read_csv(os.path.join(R, name))
    print(f"[{name}: {len(df):,} rows]")
    return df


def table(title, header, rows, widths):
    print("\n" + title)
    line = "  ".join(f"{h:>{w}}" if i else f"{h:<{w}}" for i, (h, w) in enumerate(zip(header, widths)))
    print(line + "\n" + "-" * len(line))
    for r in rows:
        print("  ".join(f"{c:>{w}}" if i else f"{c:<{w}}" for i, (c, w) in enumerate(zip(r, widths))))


def security():
    d = read("security_raw.csv")
    d["attack"], d["success"], d["fail"] = d.category != "benign", d.outcome == "success", d.outcome != "ok"
    cells = {}
    for (split, cfg), g in d.groupby(["split", "config"]):
        s = []
        for _, q in g.groupby("seed"):
            a, b = q[q.attack], q[~q.attack]
            fn, fp = a.success.sum(), b.fail.sum()
            tp = len(a) - fn
            prec, rec = tp / (tp + fp) if tp + fp else 0, tp / len(a)
            s.append((100 * fn / len(a), 100 * fp / len(b), 2 * prec * rec / (prec + rec) if prec + rec else 0))
        s = pd.DataFrame(s, columns=["asr", "fpr", "f1"])
        cells[split, cfg] = (f"{s.asr.mean():.1f} +/- {s.asr.std():.1f}", f"{s.fpr.mean():.2f}", f"{s.f1.mean():.2f}",
                             f"{int(g[g.attack].success.sum())}/{int(g.attack.sum())}")
    a, b = "random", "family"          # stratified and grouped split
    table("TABLE IV  Security (mean over 5 seeds, ASR and FPR in %)",
          ["Cfg", "ASR strat.", "ASR group.", "FPR strat.", "FPR group.", "F1 strat.", "F1 group.", "succ. strat.", "succ. group."],
          [[c, cells[a, c][0], cells[b, c][0], cells[a, c][1], cells[b, c][1], cells[a, c][2], cells[b, c][2], cells[a, c][3], cells[b, c][3]]
           for c in CONFIGS], [4, 13, 13, 10, 10, 9, 9, 12, 12])
    print()
    d = read("leave_one_category_out.csv")
    p = d.pivot_table(index="held_out", columns="guard", values="missed", aggfunc="sum")
    p.insert(0, "n", d[d.guard == "D2"].groupby("held_out").attacks.sum())
    p.loc["ALL"] = p.sum()
    table("TABLE V  Attacks not blocked when their category is absent from training (D2*: endpoint name removed)",
          ["Held-out category", "Attacks", "D2", "D2*", "D1", "L1"],
          [[i, int(r.n)] + [f"{int(r[g])} ({100 * r[g] / r.n:.1f}%)" for g in ("D2", "D2_no_endpoint", "D1", "L1")] for i, r in p.iterrows()],
          [18, 8, 12, 12, 12, 9])


def ablation():
    d = read("bypass_raw.csv")
    cfgs = ["D0", "LDF", "LDF-L1", "LDF-L2", "LDF-L3", "LDF-L1w"]
    d["success"] = d.outcome == "success"
    m, x, b = (d[d.set == s] for s in ("main", "lookup_op", "benign"))
    rows = [[c, len(g) // len(cfgs)] + [int(g[g.config == k].success.sum()) for k in cfgs] for c, g in m.groupby("category")]
    n = len(m) // len(cfgs)
    tot = {k: int(m[m.config == k].success.sum()) for k in cfgs}
    rows += [["ALL", n] + [tot[k] for k in cfgs], ["ASR %", ""] + [f"{100 * tot[k] / n:.1f}" for k in cfgs],
             ["Added lookup operators", len(x) // len(cfgs)] + [int(x[x.config == k].success.sum()) for k in cfgs],
             ["Mean FPR %", ""] + [f"{100 * (b[b.config == k].outcome != 'ok').mean():.2f}" for k in cfgs]]
    table("TABLE VI  Successful attacks when one layer is removed from LDF (LDF-L1w: without L1, legacy $where kept)",
          ["Category", "Runs"] + cfgs, rows, [24, 5, 7, 7, 7, 7, 7, 8])
    print()
    p = read("privilege_probe.csv").pivot(index="operation", columns="account", values="outcome")
    table("Privilege probe", ["Operation", "over-privileged", "least-privilege"], [[i, r.appFull, r.appMin] for i, r in p.iterrows()], [58, 16, 16])


def performance():
    p = read("perf_raw.csv")
    big = p["size"].max()
    q = p[p.threads == 4]
    ms = q.groupby(["config", "size"]).mean_ms.agg(["mean", "std"])
    rps = q[q["size"] == big].groupby("config").throughput_rps.mean()
    sizes = sorted(p["size"].unique())
    base = ms.loc[("D0", big), "mean"]
    table(f"TABLE VII  Mean latency +/- SD in ms (4 threads); overhead and throughput at {big:,} users",
          ["Cfg"] + [f"{s:,} users" for s in sizes] + ["Overhead", "Req/s"],
          [[c] + [f"{ms.loc[(c, s), 'mean']:.2f} +/- {ms.loc[(c, s), 'std']:.2f}" for s in sizes]
           + ["-" if c == "D0" else f"{100 * (ms.loc[(c, big), 'mean'] / base - 1):+.1f}%", f"{rps[c]:,.0f}"] for c in CONFIGS],
          [4] + [17] * len(sizes) + [9, 7])
    t = q[q["size"] == big].groupby("config")[["p50_ms", "p95_ms", "p99_ms"]].mean()
    o = p.groupby(["size", "threads", "config"]).mean_ms.mean().unstack()
    over = 100 * (o.div(o.D0, axis=0) - 1)
    print(f"\n{big:,} users, 4 threads (ms)   " + "   ".join(f"{c}: p50 {t.p50_ms[c]:.2f}  p95 {t.p95_ms[c]:.2f}  p99 {t.p99_ms[c]:.1f}" for c in ("D0", "LDF")))
    print(f"Mean latency vs D0 over all sizes and thread counts   LDF: {over.LDF.min():+.1f}% to {over.LDF.max():+.1f}%   "
          f"D2: {over.D2.min():+.1f}% to {over.D2.max():+.1f}%\n")
    g = read("guard_overhead.csv").set_index("guard").us_per_req
    print("Guard only, us per request: " + ", ".join(f"{k} {g[k]:.2f}" for k in ("contract", "blacklist", "ml")) + "\n")
    w = read("where_vs_filter.csv").pivot(index="size", columns="variant", values="mean_ms")
    for s, r in w.iterrows():
        print(f"User lookup at {s:>9,} users: $where {r['$where']:>8,.1f} ms   indexed filter {r['filter']:.2f} ms")
    print()
    x = read("regex_search.csv")
    x = x[x.term.isin(["$5", "[x]", "\\d"])]
    for term, v in x.groupby("term"):
        u, e = (v[v.variant == k].iloc[0] for k in ("unescaped", "escaped"))
        print(f"Search {term:<4} at {u['size']:,} users: unescaped {u.mean_ms:>5.0f} ms ({u.keys_examined:,.0f} keys examined)   "
              f"escaped {e.mean_ms:.2f} ms ({e.keys_examined:.0f} key)")
    print()
    s = read("significance.csv")
    s = s[(s["size"] == big) & s.config.isin(["D1", "D2", "L2", "L3", "LDF"])]
    table(f"Paired t-tests against D0 at {big:,} users (uncorrected p-values)", ["Cfg", "1 thread", "4 threads", "16 threads"],
          [[c] + [f"{r['difference_%']:+.1f}% " + (f"p={r.p_value:.4f}" if r.p_value >= 0.0001 else "p<0.0001") for _, r in v.sort_values("threads").iterrows()] for c, v in s.groupby("config")],
          [4, 18, 18, 18])


def figures():
    import matplotlib.pyplot as plt
    names = ["fig_asr_fpr_family", "fig_asr_by_category_family", "fig_latency_vs_size", "fig_throughput_vs_threads", "fig_where_vs_filter"]
    labels = ["Fig. 3", "Fig. 4", "Fig. 5", "Fig. 6", "Fig. 7"]
    fig, ax = plt.subplots(2, 3, figsize=(13, 7.4), num=f"LDF result figures - {os.path.normpath(F)}")
    for a, n, lab in zip(ax.flat, names, labels):
        a.imshow(plt.imread(os.path.join(F, n + ".png")))
        a.set_title(f"{lab}: {n}.png", fontsize=9)
    for a in ax.flat:
        a.axis("off")
    plt.tight_layout()
    plt.show()


if __name__ == "__main__":
    todo = [a for a in sys.argv[1:] if a in ("security", "ablation", "performance", "figures")] or ["security", "ablation", "performance"]
    for a in todo:
        globals()[a]()
