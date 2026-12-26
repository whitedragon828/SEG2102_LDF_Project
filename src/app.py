"""A deliberately vulnerable data-access layer, written the way many Node/Express or Flask
back-ends are: the parsed JSON request body is placed directly into MongoDB queries.

Request = dict as produced by a JSON / qs body parser, so an attacker can send
{"password": {"$ne": ""}} instead of a string.

Every endpoint returns its result so that the oracle in harness.py can judge success.
"""
import hashlib


class Blocked(Exception):
    """Raised when a defence rejects a request."""


def _h(p):
    # Typical bug: only hash when it is a string, otherwise pass the value through.
    return hashlib.sha256(p.encode()).hexdigest() if isinstance(p, str) else p


class Service:
    def __init__(self, db, guard=None, use_where=True):
        self.db = db
        self.guard = guard
        self.use_where = use_where   # False in full LDF (independent of the guard): $where replaced by a normal filter

    def handle(self, endpoint, req):
        if self.guard is not None:
            req = self.guard.check(endpoint, req)   # may raise Blocked or return sanitised req
        return getattr(self, endpoint)(req)

    # E1: authentication
    def login(self, req):
        doc = self.db.users.find_one({"username": req.get("username"), "password": _h(req.get("password"))},
                                     {"_id": 1, "role": 1})
        return doc

    # E2: list own orders (user_id comes from client - IDOR + operator injection)
    def my_orders(self, req):
        q = {"user_id": req.get("user_id")}
        if "status" in req:
            q["status"] = req["status"]
        return list(self.db.orders.find(q, {"_id": 1, "user_id": 1}).limit(1000))

    # E3: user lookup by name (legacy $where -> server-side JS injection)
    def find_user(self, req):
        name = req.get("name")
        if self.use_where:
            q = {"$where": f"this.username == '{name}'"}
        else:
            q = {"username": name}
        return list(self.db.users.find(q, {"_id": 1}).limit(1000))

    # E4: profile update (mass assignment)
    def update_profile(self, req):
        r = self.db.users.update_one({"_id": req.get("user_id")}, {"$set": req.get("fields", {})})
        return r.modified_count

    # E5: username prefix search with a regex built from input
    def search(self, req):
        return list(self.db.users.find({"username": {"$regex": "^" + str(req.get("q", ""))}},
                                       {"_id": 1}).limit(50))
