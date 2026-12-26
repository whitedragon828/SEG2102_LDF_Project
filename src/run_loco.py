"""Supplementary test (no database): does the ML classifier (D2) recognise a category of attack it was never trained on?
For each seed and category, D2 is trained on the attacks of the four other categories plus half of the benign requests, then
checked on the held-out category and the other half of the benign requests. "missed" = the request passes the classifier.
"D2_no_endpoint" repeats the test without the endpoint name in the classifier input: three categories each use an endpoint of
their own, so with the name present the classifier has only seen legitimate requests for the endpoint of the held-out category.
The rule-based guards (D1, L1) need no training and are listed for the same requests.
Output: results/leave_one_category_out.csv
python run_loco.py"""
import csv
import os

from sklearn.model_selection import train_test_split

import config as C
from app import Blocked
from defenses import BlacklistGuard, ContractGuard, MLGuard
from workload import attacks, benign


class MLGuardNoEndpoint(MLGuard):
    @staticmethod
    def text(endpoint, req):
        return MLGuard.text("", req).strip()


def passes(guard, item):
    try:
        guard.check(item["endpoint"], item["req"])
        return 1
    except Blocked:
        return 0


def main():
    with open(os.path.join(C.RESULTS_DIR, "leave_one_category_out.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["seed", "held_out", "guard", "attacks", "missed", "benign", "benign_blocked"])
        for seed in C.SEEDS:
            att = attacks(seed)
            b_train, b_test = train_test_split(benign(seed, 600, C.SIZES[0]), test_size=0.5, random_state=seed)
            for cat in sorted({a["category"] for a in att}):
                held = [a for a in att if a["category"] == cat]
                train = [a for a in att if a["category"] != cat] + b_train
                for name, g in (("D2", MLGuard().fit(train)), ("D2_no_endpoint", MLGuardNoEndpoint().fit(train)), ("D1", BlacklistGuard()), ("L1", ContractGuard())):
                    w.writerow([seed, cat, name, len(held), sum(passes(g, a) for a in held),
                                len(b_test), sum(1 - passes(g, b) for b in b_test)])


if __name__ == "__main__":
    main()
