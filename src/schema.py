"""LDF Layer 2 - DBMS-side integrity: MongoDB $jsonSchema validators.
Applied only when the layer is enabled (see apply_validators(enabled=...))."""

USERS_SCHEMA = {
    "$jsonSchema": {
        "bsonType": "object",
        "required": ["_id", "username", "password", "email", "role", "balance"],
        "additionalProperties": False,
        "properties": {
            "_id": {"bsonType": "int"},
            "username": {"bsonType": "string", "pattern": "^[A-Za-z0-9_.-]{3,64}$"},
            "password": {"bsonType": "string", "pattern": "^[0-9a-f]{64}$"},
            "email": {"bsonType": "string", "pattern": "^[^@\\s$]+@[^@\\s$]+$", "maxLength": 254},
            "display_name": {"bsonType": "string", "maxLength": 64},
            "role": {"enum": ["customer", "admin"]},
            "balance": {"bsonType": ["double", "int"], "minimum": 0, "maximum": 1_000_000},
        },
    }
}

ORDERS_SCHEMA = {
    "$jsonSchema": {
        "bsonType": "object",
        "required": ["_id", "user_id", "item", "qty", "price", "status"],
        "properties": {
            "user_id": {"bsonType": "int"},
            "qty": {"bsonType": "int", "minimum": 1, "maximum": 100},
            "price": {"bsonType": ["double", "int"], "minimum": 0},
            "status": {"enum": ["paid", "shipped", "refunded"]},
        },
    }
}


def apply_validators(db, enabled: bool = True):
    names = db.list_collection_names()
    for coll, schema in (("users", USERS_SCHEMA), ("orders", ORDERS_SCHEMA)):
        if coll not in names:
            db.create_collection(coll)
        db.command("collMod", coll,
                   validator=schema if enabled else {},
                   validationLevel="strict" if enabled else "off",
                   validationAction="error")
