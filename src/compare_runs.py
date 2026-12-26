"""Compares the current results with an earlier run, request by request for the security experiments and side by side for performance.
python compare_runs.py <folder with the earlier results>"""
import os
import sys

import pandas as pd

import config as C

OLD = sys.argv[1]
print(f"{'File':<32}{'rows':>8}{'matched':>10}{'different outcomes':>21}")
for name, key, col in (("security_raw.csv", ["split", "seed", "config", "id"], "outcome"),
                       ("bypass_raw.csv", ["seed", "config", "set", "id"], "outcome"),
                       ("leave_one_category_out.csv", ["seed", "held_out", "guard"], "missed"),
                       ("privilege_probe.csv", ["operation", "account"], "outcome")):
    new, old = (pd.read_csv(os.path.join(d, name)) for d in (C.RESULTS_DIR, OLD))
    m = new.merge(old, on=key, suffixes=("_new", "_old"))
    print(f"{name:<32}{len(new):>8,}{len(m):>10,}{int((m[col + '_new'] != m[col + '_old']).sum()):>21}")

new, old = (pd.read_csv(os.path.join(d, "perf_raw.csv")) for d in (C.RESULTS_DIR, OLD))
a, b = (d.groupby(["size", "threads", "config"]).mean_ms.mean().unstack() for d in (new, old))
print("\nMean latency in ms (earlier run -> this run) and change of LDF and D2 against D0")
print(f"{'Users':>10}{'Thr.':>6}{'D0':>16}{'D2':>16}{'LDF':>16}{'D2 vs D0':>20}{'LDF vs D0':>20}")
for i in b.index:
    if i in a.index:
        cell = [f"{b[c][i]:.2f} -> {a[c][i]:.2f}" for c in ("D0", "D2", "LDF")]
        pct = [f"{100 * (b[c][i] / b.D0[i] - 1):+.0f}% -> {100 * (a[c][i] / a.D0[i] - 1):+.0f}%" for c in ("D2", "LDF")]
        print(f"{i[0]:>10,}{i[1]:>6}" + "".join(f"{x:>16}" for x in cell) + "".join(f"{x:>20}" for x in pct))
