"""Shuts down the two benchmark instances cleanly. It logs in with the benchmark account, so any other MongoDB server
(for example an installed service on port 27017) is not affected.
python stop_servers.py"""
from pymongo import MongoClient
from pymongo.errors import AutoReconnect, ServerSelectionTimeoutError

import config as C

for port in (C.PORT_JS_ON, C.PORT_JS_OFF):
    try:
        MongoClient(C.uri(C.ADMIN_USER, C.ADMIN_PASS, port), serverSelectionTimeoutMS=2000).admin.command("shutdown")
        print(f"port {port}: stopped")
    except ServerSelectionTimeoutError:
        print(f"port {port}: not running")
    except AutoReconnect:                      # the server closes the connection while shutting down
        print(f"port {port}: stopped")
