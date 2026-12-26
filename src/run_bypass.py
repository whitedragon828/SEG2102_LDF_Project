"""Experiment 3 - leave-one-layer-out: what remains of LDF when one layer is missing, above all when L1 is bypassed?
Uses all 74 attack variants and all 600 benign requests of every seed (no training needed) at 10k users.

  D0        no defence (reference)
  LDF       full framework
  LDF-L1    L2 + L3 + $where replaced by a filter, no input contract
  LDF-L1w   L2 + L3, no input contract, legacy $where kept
  LDF-L2 / LDF-L3   full framework without L2 / without L3

Extra attacks (set "lookup_op"): the filter that replaces $where is itself open to operator injection when no contract
checks the type, so four operator payloads for the user lookup are added and reported separately from the 74 variants.

(b) Privilege probe: what the over-privileged and the least-privilege account may do if the account itself is misused.
Outputs: results/bypass_raw.csv, results/privilege_probe.csv
python run_bypass.py            runs both server instances in parallel"""
import csv
import os
import subprocess
import sys

from pymongo.errors import OperationFailure

import config as C
from configs import Cfg, make_guard
from harness import admin_db, client, port_for, run_item, service_for
from setup_mongo import load_both
from workload import attacks, benign

N_BENIGN = 600
CFGS = [
    Cfg("D0", "No defence", "none", False, False, True),
    Cfg("LDF-L3", "LDF without L3", "contract", True, False, False),
    Cfg("LDF", "LDF", "contract", True, True, False),
    Cfg("LDF-L1", "LDF without L1", "none", True, True, False),
    Cfg("LDF-L1w", "LDF without L1, $where kept", "none", True, True, True),
    Cfg("LDF-L2", "LDF without L2", "contract", False, True, False),
]


def lookup_ops(seed):
    forms = {"ne": {"$ne": None}, "gt": {"$gt": ""}, "regex": {"$regex": ".*"}, "exists": {"$exists": True}}
    return [{"id": f"X_{k}#{seed}", "family": f"X_{k}", "category": "lookup_operator", "endpoint": "find_user",
             "req": {"name": v}} for k, v in forms.items()]


def worker(port, path):
    with open(path, "w", newline="", encoding="utf8") as f:
        w = csv.writer(f)
        w.writerow(["seed", "config", "set", "id", "family", "category", "endpoint", "tricky", "outcome", "ms"])
        for cfg in [c for c in CFGS if port_for(c) == port]:
            svc, adb = service_for(cfg, make_guard(cfg)), admin_db(port)
            for seed in C.SEEDS:
                for name, items in (("main", attacks(seed)), ("lookup_op", lookup_ops(seed)),
                                    ("benign", benign(seed, N_BENIGN, C.SIZES[0]))):
                    for it in items:
                        outcome, ms = run_item(svc, adb, it)
                        w.writerow([seed, cfg.key, name, it["id"], it["family"], it["category"], it["endpoint"],
                                    it.get("tricky", False), outcome, f"{ms:.3f}"])


def privilege_probe():
    port = C.PORT_JS_OFF
    adb = admin_db(port)
    service_for(CFGS[2], None)                       # validators on
    bad = {"$set": {"balance": -5}}
    ops = [
        ("read a collection the application does not need", lambda d: d.probe_payroll.find_one({})),
        ("insert an admin user", lambda d: d.users.insert_one({"_id": 90_000_001, "username": "probe_user", "password": "0" * 64,
                                                              "email": "p@example.com", "role": "admin", "balance": 0})),
        ("delete an order", lambda d: d.orders.delete_one({"_id": 90_000_002})),
        ("update an order", lambda d: d.orders.update_one({"_id": 90_000_002}, {"$set": {"price": 0.5}})),
        ("drop a collection", lambda d: d.probe_payroll.drop()),
        ("remove a schema validator (collMod)", lambda d: d.command("collMod", "probe_validated", validator={}, validationLevel="off")),
        ("write an invalid user document with validation bypassed",
         lambda d: d.users.update_one({"_id": 5}, bad, bypass_document_validation=True)),
        ("read all users", lambda d: d.users.find_one({}, {"password": 1})),
        ("set role = admin on a user", lambda d: d.users.update_one({"_id": 5}, {"$set": {"role": "admin"}})),
    ]
    with open(os.path.join(C.RESULTS_DIR, "privilege_probe.csv"), "w", newline="", encoding="utf8") as f:
        w = csv.writer(f)
        w.writerow(["operation", "account", "outcome", "error_code"])
        keep = adb.users.find_one({"_id": 5})
        for label, op in ops:
            for acct, pwd in ((C.APP_FULL_USER, C.APP_FULL_PASS), (C.APP_MIN_USER, C.APP_MIN_PASS)):
                adb.probe_payroll.replace_one({"_id": 1}, {"_id": 1, "salary": 1}, upsert=True)
                adb.probe_validated.drop()
                adb.create_collection("probe_validated", validator={"$jsonSchema": {"required": ["x"]}})
                adb.orders.replace_one({"_id": 90_000_002}, {"_id": 90_000_002, "user_id": 5, "item": "probe", "qty": 1, "price": 1.0,
                                                             "status": "paid"}, upsert=True)
                try:
                    op(client(acct, pwd, port)[C.DB_NAME])
                    w.writerow([label, acct, "allowed", ""])
                except OperationFailure as e:
                    w.writerow([label, acct, "denied" if e.code == 13 else "failed", e.code])
                adb.users.replace_one({"_id": 5}, keep, bypass_document_validation=True)
                adb.users.delete_one({"_id": 90_000_001})
        for c in ("probe_payroll", "probe_validated"):
            adb[c].drop()
        adb.orders.delete_one({"_id": 90_000_002})


def main():
    if len(sys.argv) == 3:
        return worker(int(sys.argv[1]), sys.argv[2])
    load_both(C.SIZES[0])
    parts = {p: os.path.join(C.RESULTS_DIR, f"_bypass_{p}.csv") for p in (C.PORT_JS_ON, C.PORT_JS_OFF)}
    procs = [subprocess.Popen([sys.executable, __file__, str(p), path]) for p, path in parts.items()]
    if any([p.wait() for p in procs]):
        raise SystemExit("a worker failed")
    with open(os.path.join(C.RESULTS_DIR, "bypass_raw.csv"), "w", encoding="utf8", newline="") as out:
        for i, path in enumerate(parts.values()):
            with open(path, encoding="utf8", newline="") as f:
                lines = f.readlines()
            out.writelines(lines if i == 0 else lines[1:])
            os.remove(path)
    privilege_probe()


if __name__ == "__main__":
    main()
