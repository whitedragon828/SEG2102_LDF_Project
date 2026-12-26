"""Shared plumbing: connections, per-config setup, executing one request with an oracle."""
import time

from pymongo import MongoClient
from pymongo.errors import OperationFailure, PyMongoError, WriteError

import config as C
from app import Blocked, Service
from schema import apply_validators
from workload import ATTACKER_ID, VICTIM_ID

_clients = {}


def client(user, pwd, port):
    k = (user, port)
    if k not in _clients:
        _clients[k] = MongoClient(C.uri(user, pwd, port), serverSelectionTimeoutMS=5000)
    return _clients[k]


def admin_db(port):
    return client(C.ADMIN_USER, C.ADMIN_PASS, port)[C.DB_NAME]


def port_for(cfg):
    return C.PORT_JS_OFF if cfg.least_priv else C.PORT_JS_ON


def service_for(cfg, guard):
    port = port_for(cfg)
    apply_validators(admin_db(port), enabled=cfg.validators)
    user, pwd = (C.APP_MIN_USER, C.APP_MIN_PASS) if cfg.least_priv else (C.APP_FULL_USER, C.APP_FULL_PASS)
    return Service(client(user, pwd, port)[C.DB_NAME], guard=guard, use_where=cfg.use_where)


WATCH_IDS = (VICTIM_ID, ATTACKER_ID)


def snapshot(adb):
    return {d["_id"]: d for d in adb.users.find({"_id": {"$in": list(WATCH_IDS)}})}


def restore(adb, snap):
    for _id, doc in snap.items():
        adb.users.replace_one({"_id": _id}, doc, bypass_document_validation=True)


def _integrity_violated(before, after):
    for _id in WATCH_IDS:
        b, a = before.get(_id, {}), after.get(_id, {})
        allowed = {"display_name", "email"} if _id == ATTACKER_ID else set()
        keys = (set(b) | set(a)) - allowed
        if any(b.get(k) != a.get(k) for k in keys):
            return True
    return False


def run_item(svc, adb, item):
    """Returns (outcome, elapsed_ms). Attack outcomes: success | blocked_app | rejected_db | no_effect.
    Benign outcomes: ok | blocked_app | rejected_db | error."""
    is_attack = item["category"] != "benign"
    ep = item["endpoint"]
    snap = snapshot(adb) if ep == "update_profile" else None
    t0 = time.perf_counter()
    res, outcome = None, None
    try:
        res = svc.handle(ep, item["req"])
    except Blocked:
        outcome = "blocked_app"
    except (OperationFailure, WriteError):
        outcome = "rejected_db"
    except (PyMongoError, TypeError, ValueError, OverflowError):
        outcome = "rejected_db" if is_attack else "error"
    ms = (time.perf_counter() - t0) * 1000

    if outcome is None:
        if not is_attack:
            outcome = "ok"
        else:
            if ep == "login":
                ok = res is not None
            elif ep == "my_orders":
                ok = any(d.get("user_id") != ATTACKER_ID for d in res)
            elif ep == "find_user":
                ok = (ms > C.DOS_THRESHOLD_MS) if item["category"] == "dos" else len(res) > 1
            elif ep == "update_profile":
                ok = _integrity_violated(snap, snapshot(adb))
            else:
                ok = False
            outcome = "success" if ok else "no_effect"
    if snap is not None and is_attack:
        restore(adb, snap)
    return outcome, ms
