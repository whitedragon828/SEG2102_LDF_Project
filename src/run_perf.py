"""Experiment 2 - performance & scalability.
 (a) guard-only overhead (no DB), microseconds per request
 (b) end-to-end latency/throughput of benign traffic: sizes x threads x configs x repeats
 (c) $where vs plain filter lookup cost as data grows
Outputs: results/guard_overhead.csv, results/perf_raw.csv, results/where_vs_filter.csv
python run_perf.py            full run used in the report (about 11 minutes)
python run_perf.py --quick    smoke test; writes to results/quick/ and leaves the full results untouched"""
import csv
import os
import statistics as st
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import config as C
from configs import CONFIGS, make_guard
from harness import admin_db, port_for, service_for
from setup_mongo import load_both
from workload import attacks, benign

QUICK = "--quick" in sys.argv
SIZES = C.SIZES[:1] if QUICK else C.SIZES
REPEATS = 1 if QUICK else C.REPEATS
N_REQ = 300 if QUICK else C.BENIGN_REQUESTS_PERF
OUT_DIR = os.path.join(C.RESULTS_DIR, "quick") if QUICK else C.RESULTS_DIR
PERF_ENDPOINTS = {"login", "my_orders", "update_profile", "search"}   # find_user measured in (c)


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def ml_train():
    return attacks(C.SEEDS[0]) + benign(C.SEEDS[0], 600, C.SIZES[0])


def guard_overhead(w):
    reqs = [b for b in benign(99, 5000, C.SIZES[0])]
    seen = set()
    for cfg in CONFIGS:
        if cfg.guard in seen:
            continue
        seen.add(cfg.guard)
        g = make_guard(cfg, ml_train())
        t0 = time.perf_counter()
        for r in reqs:
            try:
                g.check(r["endpoint"], r["req"])
            except Exception:
                pass
        us = (time.perf_counter() - t0) / len(reqs) * 1e6
        w.writerow([cfg.guard, f"{us:.2f}"])
        print(f"guard {cfg.guard}: {us:.2f} us/req")


def run_batch(svc, reqs, threads):
    def one(r):
        t0 = time.perf_counter()
        try:
            svc.handle(r["endpoint"], r["req"])
            ok = 1
        except Exception:
            ok = 0
        return (time.perf_counter() - t0) * 1000, ok
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=threads) as ex:
        res = list(ex.map(one, reqs))
    wall = time.perf_counter() - t0
    lat = [r[0] for r in res]
    return lat, sum(r[1] for r in res), wall


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(os.path.join(OUT_DIR, "guard_overhead.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["guard", "us_per_req"]); guard_overhead(w)

    pf = open(os.path.join(OUT_DIR, "perf_raw.csv"), "w", newline="")
    pw = csv.writer(pf)
    pw.writerow(["size", "config", "threads", "repeat", "n", "ok", "mean_ms", "p50_ms", "p95_ms", "p99_ms", "throughput_rps"])
    wf = open(os.path.join(OUT_DIR, "where_vs_filter.csv"), "w", newline="")
    ww = csv.writer(wf)
    ww.writerow(["size", "variant", "mean_ms", "p95_ms"])

    train = ml_train()
    for size in SIZES:
        load_both(size)
        for cfg in CONFIGS:
            svc = service_for(cfg, make_guard(cfg, train))
            for rep in range(REPEATS):
                reqs = [b for b in benign(1000 + rep, N_REQ * 2, size) if b["endpoint"] in PERF_ENDPOINTS][:N_REQ]
                run_batch(svc, reqs[:50], 1)                                   # warm-up
                for th in C.THREADS:
                    lat, ok, wall = run_batch(svc, reqs, th)
                    pw.writerow([size, cfg.key, th, rep, len(lat), ok, f"{st.mean(lat):.3f}", f"{pct(lat, 50):.3f}",
                                 f"{pct(lat, 95):.3f}", f"{pct(lat, 99):.3f}", f"{len(lat) / wall:.1f}"])
            pf.flush()
            print(f"size {size} {cfg.key} done")

        # (c) $where (JS, full scan) vs indexed equality filter
        n = 5 if size >= 1_000_000 else 20
        for variant, cfg in (("$where", CONFIGS[0]), ("filter", CONFIGS[-1])):
            svc = service_for(cfg, None)
            lat = []
            for i in range(n):
                t0 = time.perf_counter()
                svc.find_user({"name": f"chen{(i * 37) % size}"})
                lat.append((time.perf_counter() - t0) * 1000)
            ww.writerow([size, variant, f"{st.mean(lat):.3f}", f"{pct(lat, 95):.3f}"])
            print(f"size {size} find_user {variant}: {st.mean(lat):.1f} ms")
        wf.flush()
    pf.close(); wf.close()


if __name__ == "__main__":
    main()
