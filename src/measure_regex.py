"""Supplementary measurement: cost of a single `search` request whose legitimate term contains regex
metacharacters, unescaped (as in D0) versus escaped by the L1 contract. Run it after the full
run_perf.py, which leaves 1,000,000 users loaded. With a smaller data set it writes to results/quick/ instead.
Output: results/regex_search.csv
python measure_regex.py"""
import csv
import os
import statistics as st
import time

import config as C
from defenses import ContractGuard
from harness import client
from workload import TRICKY_SEARCH

REPEATS = 10


def explain(db, pattern):
    s = db.command("explain", {"find": "users", "filter": {"username": {"$regex": pattern}},
                               "projection": {"_id": 1}, "limit": 50}, verbosity="executionStats")["executionStats"]
    return s["totalKeysExamined"], s["totalDocsExamined"], s["nReturned"]


def main():
    db = client(C.APP_FULL_USER, C.APP_FULL_PASS, C.PORT_JS_ON)[C.DB_NAME]
    size = db.users.estimated_document_count()
    guard = ContractGuard()
    out_dir = C.RESULTS_DIR if size == max(C.SIZES) else os.path.join(C.RESULTS_DIR, "quick")
    os.makedirs(out_dir, exist_ok=True)
    print(f"{size:,} users loaded, writing to {os.path.normpath(out_dir)}")
    with open(os.path.join(out_dir, "regex_search.csv"), "w", newline="", encoding="utf8") as f:
        w = csv.writer(f)
        w.writerow(["size", "term", "variant", "keys_examined", "docs_examined", "returned", "mean_ms", "min_ms", "max_ms", "error"])
        for term in TRICKY_SEARCH:
            for variant, q in (("unescaped", term), ("escaped", guard.check("search", {"q": term})["q"])):
                pattern = "^" + q
                try:
                    ms = []
                    for _ in range(REPEATS):
                        t0 = time.perf_counter()
                        list(db.users.find({"username": {"$regex": pattern}}, {"_id": 1}).limit(50))
                        ms.append((time.perf_counter() - t0) * 1000)
                    row = [size, term, variant, *explain(db, pattern), f"{st.mean(ms):.3f}", f"{min(ms):.3f}", f"{max(ms):.3f}", ""]
                except Exception as e:
                    row = [size, term, variant, "", "", "", "", "", "", type(e).__name__]
                w.writerow(row)
                print(row)


if __name__ == "__main__":
    main()
