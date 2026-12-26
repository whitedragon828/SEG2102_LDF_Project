"""Synthetic e-commerce dataset: users + orders."""
import hashlib
import random
import string

FIRST = ["alice", "bob", "chen", "devi", "eko", "farah", "gopal", "hana", "ivan", "jia",
         "kumar", "lina", "mei", "nur", "omar", "priya", "qi", "raj", "siti", "tan"]
ITEMS = ["laptop", "mouse", "keyboard", "monitor", "headset", "webcam", "ssd", "router"]


def pw_hash(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()


def username(i: int) -> str:
    return f"{FIRST[i % len(FIRST)]}{i}"


def password(i: int) -> str:
    return f"Pw{i}!{(i * 7919) % 10007}"


def make_users(n: int, seed: int = 0):
    rnd = random.Random(seed)
    for i in range(n):
        yield {
            "_id": i,
            "username": username(i),
            "password": pw_hash(password(i)),
            "email": f"{username(i)}@example.com",
            "display_name": username(i).capitalize(),
            "role": "admin" if i % 5000 == 0 else "customer",
            "balance": round(rnd.uniform(0, 500), 2),
        }


def make_orders(n_users: int, per_user: int, seed: int = 0):
    rnd = random.Random(seed + 1)
    oid = 0
    for u in range(n_users):
        for _ in range(per_user):
            yield {
                "_id": oid,
                "user_id": u,
                "item": rnd.choice(ITEMS),
                "qty": rnd.randint(1, 5),
                "price": round(rnd.uniform(5, 3000), 2),
                "status": rnd.choice(["paid", "shipped", "refunded"]),
                "note": "".join(rnd.choices(string.ascii_lowercase + " ", k=20)),
            }
            oid += 1


def load(db, n_users: int, per_user: int, seed: int = 0, batch: int = 10_000):
    for name in ("users", "orders"):
        db[name].drop()
        db.create_collection(name)      # validators are toggled later per configuration
    for coll, gen in (("users", make_users(n_users, seed)), ("orders", make_orders(n_users, per_user, seed))):
        buf = []
        for doc in gen:
            buf.append(doc)
            if len(buf) == batch:
                db[coll].insert_many(buf, ordered=False)
                buf = []
        if buf:
            db[coll].insert_many(buf, ordered=False)
    db.users.create_index("username", unique=True)
    db.orders.create_index("user_id")
