"""Creates users/roles on both instances (localhost exception for the first admin) and loads data.
python setup_mongo.py [n_users]"""
import sys

from pymongo import MongoClient
from pymongo.errors import OperationFailure

import config as C
from data_gen import load


def ensure_accounts(port):
    try:   # localhost exception: works only while no user exists yet
        MongoClient(f"mongodb://{C.HOST}:{port}/").admin.command(
            "createUser", C.ADMIN_USER, pwd=C.ADMIN_PASS, roles=["root"])
    except OperationFailure:
        pass
    adm = MongoClient(C.uri(C.ADMIN_USER, C.ADMIN_PASS, port)).admin
    existing = {u["user"] for u in adm.command("usersInfo")["users"]}
    roles = {r["role"] for r in adm.command("rolesInfo", showBuiltinRoles=False)["roles"]}

    # Over-privileged account: what many tutorials do.
    if C.APP_FULL_USER not in existing:
        adm.command("createUser", C.APP_FULL_USER, pwd=C.APP_FULL_PASS,
                    roles=[{"role": "readWrite", "db": C.DB_NAME}, {"role": "dbAdmin", "db": C.DB_NAME}])

    # LDF layer 3: least privilege = only the actions the endpoints need.
    if "ldfApp" not in roles:
        adm.command("createRole", "ldfApp", privileges=[
            {"resource": {"db": C.DB_NAME, "collection": "users"}, "actions": ["find", "update"]},
            {"resource": {"db": C.DB_NAME, "collection": "orders"}, "actions": ["find"]},
        ], roles=[])
    if C.APP_MIN_USER not in existing:
        adm.command("createUser", C.APP_MIN_USER, pwd=C.APP_MIN_PASS, roles=[{"role": "ldfApp", "db": "admin"}])


def load_both(n_users):
    for port in (C.PORT_JS_ON, C.PORT_JS_OFF):
        db = MongoClient(C.uri(C.ADMIN_USER, C.ADMIN_PASS, port))[C.DB_NAME]
        load(db, n_users, C.ORDERS_PER_USER, seed=0)
        print(f"port {port}: users={db.users.estimated_document_count()} orders={db.orders.estimated_document_count()}")


if __name__ == "__main__":
    for p in (C.PORT_JS_ON, C.PORT_JS_OFF):
        ensure_accounts(p)
    load_both(int(sys.argv[1]) if len(sys.argv) > 1 else C.SIZES[0])
