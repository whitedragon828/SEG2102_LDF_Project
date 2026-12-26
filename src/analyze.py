"""Turns raw CSVs into report tables (results/*.csv, results/summary.md) and figures (figures/*.png)."""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

import config as C
from configs import CONFIGS

R, F = C.RESULTS_DIR, C.FIG_DIR
LABEL = {c.key: c.label for c in CONFIGS}
ORDER = [c.key for c in CONFIGS]
plt.rcParams.update({"font.size": 9, "font.family": "serif", "figure.dpi": 200})


def security(split="random"):
    df = pd.read_csv(os.path.join(R, "security_raw.csv"))
    df = df[df.split == split]
    att, ben = df[df.category != "benign"], df[df.category == "benign"]
    per_seed = []
    for (seed, cfg), g in att.groupby(["seed", "config"]):
        b = ben[(ben.seed == seed) & (ben.config == cfg)]
        tp = (g.outcome != "success").sum()        # attack neutralised
        fn = (g.outcome == "success").sum()
        fp = (b.outcome != "ok").sum()
        prec = tp / (tp + fp) if tp + fp else 0
        rec = tp / (tp + fn) if tp + fn else 0
        per_seed.append({"seed": seed, "config": cfg,
                         "ASR_%": 100 * fn / len(g), "FPR_%": 100 * fp / len(b),
                         "FPR_tricky_%": 100 * (b[b.tricky].outcome != "ok").mean() if b.tricky.any() else 0,
                         "precision": prec, "recall": rec,
                         "F1": 2 * prec * rec / (prec + rec) if prec + rec else 0})
    ps = pd.DataFrame(per_seed)
    summ = ps.groupby("config").agg(["mean", "std"]).drop(columns="seed").reindex(ORDER)
    summ.to_csv(os.path.join(R, f"table_security_{split}.csv"))

    cat = (att.assign(s=att.outcome == "success").groupby(["config", "category", "seed"]).s.mean() * 100)
    cat = cat.groupby(["config", "category"]).mean().unstack().reindex(ORDER)
    cat.to_csv(os.path.join(R, f"table_asr_by_category_{split}.csv"))

    fig, ax = plt.subplots(figsize=(3.5, 2.7))
    cat.rename(index=LABEL).plot.bar(ax=ax, width=0.8)
    ax.set_ylabel("Attack success rate (%)"); ax.set_xlabel("")
    ax.legend(fontsize=6, ncol=3, loc="lower center", bbox_to_anchor=(0.5, 1.0), frameon=False)
    plt.xticks(rotation=35, ha="right"); plt.tight_layout()
    plt.savefig(os.path.join(F, f"fig_asr_by_category_{split}.png")); plt.close()

    m = summ.xs("mean", axis=1, level=1); s = summ.xs("std", axis=1, level=1)
    fig, ax = plt.subplots(figsize=(3.5, 2.4))
    x = range(len(m))
    ax.bar([i - 0.2 for i in x], m["ASR_%"], 0.4, yerr=s["ASR_%"], label="ASR", capsize=2)
    ax.bar([i + 0.2 for i in x], m["FPR_%"], 0.4, yerr=s["FPR_%"], label="FPR", capsize=2)
    ax.set_xticks(list(x)); ax.set_xticklabels([LABEL[k] for k in m.index], rotation=35, ha="right")
    ax.set_ylabel("%"); ax.legend(fontsize=7); plt.tight_layout()
    plt.savefig(os.path.join(F, f"fig_asr_fpr_{split}.png")); plt.close()
    return summ, cat


def supplementary():
    """Report tables built from the leave-one-category-out test and Experiment 3 (leave-one-layer-out)."""
    d = pd.read_csv(os.path.join(R, "leave_one_category_out.csv"))
    miss = d.pivot_table(index="held_out", columns="guard", values="missed", aggfunc="sum")
    miss.insert(0, "attacks", d[d.guard == "D2"].groupby("held_out").attacks.sum())
    miss.loc["all"] = miss.sum()
    miss.to_csv(os.path.join(R, "table_loco.csv"))

    b = pd.read_csv(os.path.join(R, "bypass_raw.csv"))
    b["success"] = b.outcome == "success"
    att, ben = b[b.set != "benign"], b[b.set == "benign"]
    order = ["D0", "LDF", "LDF-L1", "LDF-L1w", "LDF-L2", "LDF-L3"]
    layer = att.pivot_table(index="category", columns="config", values="success", aggfunc="sum").astype(float)
    main = b[b.set == "main"]
    asr = main.groupby(["config", "category"]).success.mean().unstack(0) * 100
    layer.loc["all_main (count)"] = main.groupby("config").success.sum()
    layer.loc["ASR_%"] = main.groupby("config").success.mean() * 100
    layer.loc["ASR_% (mean of categories)"] = asr.mean()
    layer.loc["FPR_%"] = (ben.outcome != "ok").groupby(ben.config).mean() * 100
    layer = layer[order].round(2)
    layer.to_csv(os.path.join(R, "table_bypass.csv"))
    return miss, layer


def performance():
    p = pd.read_csv(os.path.join(R, "perf_raw.csv"))
    agg = p.groupby(["size", "config", "threads"])[["mean_ms", "p50_ms", "p95_ms", "p99_ms", "throughput_rps"]].agg(["mean", "std"])
    agg.to_csv(os.path.join(R, "table_perf.csv"))
    base = p[p.config == "D0"].groupby(["size", "threads"]).mean_ms.mean()
    ov = p.groupby(["size", "config", "threads"]).mean_ms.mean().reset_index()
    ov["overhead_%"] = ov.apply(lambda r: 100 * (r.mean_ms / base[(r["size"], r.threads)] - 1), axis=1)
    ov.to_csv(os.path.join(R, "table_overhead.csv"), index=False)

    th = 4 if 4 in p.threads.unique() else p.threads.min()
    fig, ax = plt.subplots(figsize=(3.5, 2.4))
    for k in ORDER:
        d = p[(p.config == k) & (p.threads == th)].groupby("size").mean_ms.mean()
        ax.plot(d.index, d.values, marker="o", ms=3, label=LABEL[k])
    ax.set_xscale("log"); ax.set_yscale("log"); ax.set_xlabel("Users in collection"); ax.set_ylabel(f"Mean latency (ms), {th} threads")
    ax.legend(fontsize=5.5, ncol=2); plt.tight_layout()
    plt.savefig(os.path.join(F, "fig_latency_vs_size.png")); plt.close()

    big = p["size"].max()
    fig, ax = plt.subplots(figsize=(3.5, 2.4))
    for k in ORDER:
        d = p[(p.config == k) & (p["size"] == big)].groupby("threads").throughput_rps.mean()
        ax.plot(d.index, d.values, marker="s", ms=3, label=LABEL[k])
    ax.set_xlabel("Concurrent client threads"); ax.set_ylabel("Throughput (req/s)"); ax.set_title(f"{big:,} users", fontsize=8)
    ax.legend(fontsize=5.5, ncol=2); plt.tight_layout()
    plt.savefig(os.path.join(F, "fig_throughput_vs_threads.png")); plt.close()

    wv = pd.read_csv(os.path.join(R, "where_vs_filter.csv"))
    fig, ax = plt.subplots(figsize=(3.5, 2.2))
    for v, d in wv.groupby("variant"):
        ax.plot(d["size"], d.mean_ms, marker="o", ms=3, label=v)
    ax.set_xscale("log"); ax.set_yscale("log"); ax.set_xlabel("Users in collection")
    ax.set_ylabel("find_user latency (ms)"); ax.legend(fontsize=7); plt.tight_layout()
    plt.savefig(os.path.join(F, "fig_where_vs_filter.png")); plt.close()

    g = pd.read_csv(os.path.join(R, "guard_overhead.csv"))
    fig, ax = plt.subplots(figsize=(3.5, 2.0))
    ax.bar(g.guard, g.us_per_req); ax.set_ylabel("µs per request (guard only)")
    plt.tight_layout(); plt.savefig(os.path.join(F, "fig_guard_overhead.png")); plt.close()
    return agg, ov, wv, g


if __name__ == "__main__":
    os.makedirs(F, exist_ok=True)
    lines = ["# Results summary\n"]
    if os.path.exists(os.path.join(R, "security_raw.csv")):
        for split, name in (("random", "stratified split"), ("family", "grouped split")):
            summ, cat = security(split)
            lines += [f"## Security, {name} (mean over seeds)\n", summ.round(2).to_markdown(),
                      f"\n## ASR by category, {name} (%)\n", cat.round(1).to_markdown(), "\n"]
    if all(os.path.exists(os.path.join(R, f)) for f in ("leave_one_category_out.csv", "bypass_raw.csv")):
        miss, layer = supplementary()
        lines += ["## Attacks not blocked when their category is absent from training\n", miss.to_markdown(),
                  "\n## Experiment 3: successful attacks with one layer removed\n", layer.to_markdown(), "\n"]
    if os.path.exists(os.path.join(R, "perf_raw.csv")):
        agg, ov, wv, g = performance()
        lines += ["## Overhead vs D0 (%)\n", ov.round(1).to_markdown(index=False), "\n## $where vs filter\n",
                  wv.to_markdown(index=False), "\n## Guard-only cost\n", g.to_markdown(index=False)]
    open(os.path.join(R, "summary.md"), "w", encoding="utf8").write("\n".join(lines))
    print("\n".join(lines))
