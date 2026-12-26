"""Application-side guards.

D1 BlacklistGuard  - signature/regex filter on the serialised request (common practice).
D2 MLGuard         - char n-gram TF-IDF + logistic regression, in the spirit of [A1],[A2].
L1 ContractGuard   - LDF layer 1: per-endpoint typed input contract + rejection of undeclared and operator keys
                     + regex escaping. Rejects anything that is not the declared shape.
Layers 2 (schema validation) and 3 (least-privilege role, JS disabled) live in the DBMS,
see schema.py and setup_mongo.py.
"""
import json
import re

from app import Blocked


def _ser(req):
    return json.dumps(req, sort_keys=True, ensure_ascii=False, default=str)


class NoGuard:
    name = "none"

    def check(self, endpoint, req):
        return req


class BlacklistGuard:
    name = "blacklist"
    PATTERNS = [
        r"\$(ne|gt|lt|gte|lte|regex|where|exists|in|nin|or|and|not)\b",
        r"'\s*\|\|", r"\|\|", r"==", r"\bsleep\s*\(", r"\bwhile\s*\(", r"\bfunction\s*\(",
        r";\s*return\b",
    ]

    def __init__(self):
        self.rx = re.compile("|".join(self.PATTERNS), re.I)

    def check(self, endpoint, req):
        if self.rx.search(_ser(req)):
            raise Blocked("blacklist")
        return req


class MLGuard:
    name = "ml"

    def __init__(self, threshold=0.5):
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.pipeline import make_pipeline
        self.model = make_pipeline(
            TfidfVectorizer(analyzer="char", ngram_range=(1, 5), min_df=1, sublinear_tf=True),
            LogisticRegression(max_iter=2000, class_weight="balanced"))
        self.threshold = threshold

    @staticmethod
    def text(endpoint, req):
        return endpoint + " " + _ser(req)

    def fit(self, items):
        X = [self.text(i["endpoint"], i["req"]) for i in items]
        y = [0 if i["category"] == "benign" else 1 for i in items]
        self.model.fit(X, y)
        return self

    def check(self, endpoint, req):
        if self.model.predict_proba([self.text(endpoint, req)])[0, 1] >= self.threshold:
            raise Blocked("ml")
        return req


# ------------------------------- LDF Layer 1 -------------------------------
USERNAME_RX = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
NAME_RX = re.compile(r"^[\w .'\-$&]{1,64}$", re.U)          # allows O'Brien, José, 李明, "$ally"
EMAIL_RX = re.compile(r"^[^@\s$]{1,64}@[^@\s$]{1,190}$")
STATUS = {"paid", "shipped", "refunded"}


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2 ** 31      # range of the int ids


def _str(v, maxlen, rx=None):
    if not isinstance(v, str) or len(v) > maxlen or "\x00" in v:
        raise Blocked("contract:type")
    if rx is not None and not rx.fullmatch(v):       # fullmatch: "$" alone would accept a trailing newline
        raise Blocked("contract:pattern")
    if not v.isascii():
        try:
            v.encode("utf-8")
        except UnicodeEncodeError:                   # lone surrogates cannot be stored or hashed
            raise Blocked("contract:encoding") from None
    return v


class ContractGuard:
    """Allow-list contract. Unknown keys, wrong types, nested objects and operator keys are rejected."""
    name = "contract"
    UPDATABLE = {"display_name": lambda v: _str(v, 64, NAME_RX),
                 "email": lambda v: _str(v, 254, EMAIL_RX)}

    def check(self, endpoint, req):
        if not isinstance(req, dict):
            raise Blocked("contract:shape")
        fn = getattr(self, "_" + endpoint, None)
        if fn is None:
            raise Blocked("contract:endpoint")
        return fn(req)

    @staticmethod
    def _keys(req, allowed, required=()):
        extra = set(req) - set(allowed)
        if extra or any(k not in req for k in required):
            raise Blocked("contract:keys")

    def _login(self, r):
        self._keys(r, {"username", "password"}, {"username", "password"})
        return {"username": _str(r["username"], 64, USERNAME_RX), "password": _str(r["password"], 128)}

    def _my_orders(self, r):
        self._keys(r, {"user_id", "status"}, {"user_id"})
        if not _is_int(r["user_id"]):
            raise Blocked("contract:type")
        out = {"user_id": r["user_id"]}
        if "status" in r:
            if not isinstance(r["status"], str) or r["status"] not in STATUS:
                raise Blocked("contract:enum")
            out["status"] = r["status"]
        return out

    def _find_user(self, r):
        self._keys(r, {"name"}, {"name"})
        return {"name": _str(r["name"], 64, NAME_RX)}

    def _update_profile(self, r):
        self._keys(r, {"user_id", "fields"}, {"user_id", "fields"})
        if not _is_int(r["user_id"]) or not isinstance(r["fields"], dict) or not r["fields"]:
            raise Blocked("contract:type")
        out = {}
        for k, v in r["fields"].items():
            if k not in self.UPDATABLE:            # also rejects "$..." and dotted keys
                raise Blocked("contract:field")
            out[k] = self.UPDATABLE[k](v)
        return {"user_id": r["user_id"], "fields": out}

    def _search(self, r):
        self._keys(r, {"q"}, {"q"})
        return {"q": re.escape(_str(r["q"], 64))}   # sanitise instead of reject
