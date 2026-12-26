"""Experiment 1 - security & integrity effectiveness (dataset size 10k).
For each seed: generate attacks + benign, 50/50 stratified split, train ML on train half,
evaluate every configuration on the test half. Output: results/security_raw.csv"""
import csv
import os

from sklearn.model_selection import GroupShuffleSplit, train_test_split

import config as C
from configs import CONFIGS, make_guard
from harness import admin_db, port_for, run_item, service_for
from setup_mongo import load_both
from workload import attacks, benign

N_BENIGN = 600


def splits(items, seed):
    """random: 50/50, stratified by attack category. family: 50/50, grouped by variant and not stratified.
    Each variant occurs once per seed, so the tested variants are absent from training in both splits."""
    strat = [i["category"] for i in items]
    yield "random", train_test_split(items, test_size=0.5, random_state=seed, stratify=strat)
    groups = [i["family"] if i["category"] != "benign" else f"b{k % 50}" for k, i in enumerate(items)]
    tr, te = next(GroupShuffleSplit(1, test_size=0.5, random_state=seed).split(items, groups=groups))
    yield "family", ([items[i] for i in tr], [items[i] for i in te])


def main():
    os.makedirs(C.RESULTS_DIR, exist_ok=True)
    load_both(C.SIZES[0])
    out = open(os.path.join(C.RESULTS_DIR, "security_raw.csv"), "w", newline="", encoding="utf8")
    w = csv.writer(out)
    w.writerow(["split", "seed", "config", "id", "family", "category", "endpoint", "tricky", "outcome", "ms"])
    for seed in C.SEEDS:
        items = attacks(seed) + benign(seed, N_BENIGN, C.SIZES[0])
        for split, (train, test) in splits(items, seed):
          for cfg in CONFIGS:
            svc = service_for(cfg, make_guard(cfg, train))
            adb = admin_db(port_for(cfg))
            for it in test:
                outcome, ms = run_item(svc, adb, it)
                w.writerow([split, seed, cfg.key, it["id"], it["family"], it["category"], it["endpoint"],
                            it.get("tricky", False), outcome, f"{ms:.3f}"])
            print(f"{split} seed {seed} {cfg.key} done")
        out.flush()
    out.close()


if __name__ == "__main__":
    main()
