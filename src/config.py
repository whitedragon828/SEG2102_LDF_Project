"""Central configuration. Two mongod instances are used:
  * JS_ON  (port 27027): server-side JavaScript enabled  -> used by D0-D2 and LDF ablations without layer 3
  * JS_OFF (port 27028): --noscripting -> used when LDF layer 3 is active
Both run with --auth. Credentials are local test values created by setup_mongo.py.
"""
import os

DB_NAME = "ldf_bench"

ADMIN_USER = os.getenv("LDF_ADMIN_USER", "benchAdmin")
ADMIN_PASS = os.getenv("LDF_ADMIN_PASS", "benchAdminPass")      # local test credential only
APP_FULL_USER = "appFull"       # over-privileged app account (typical misconfiguration)
APP_FULL_PASS = "appFullPass"
APP_MIN_USER = "appMin"         # least-privilege app account (LDF layer 3)
APP_MIN_PASS = "appMinPass"

PORT_JS_ON = int(os.getenv("LDF_PORT_JS_ON", 27027))
PORT_JS_OFF = int(os.getenv("LDF_PORT_JS_OFF", 27028))
HOST = os.getenv("LDF_HOST", "127.0.0.1")


def uri(user, pwd, port):
    return f"mongodb://{user}:{pwd}@{HOST}:{port}/?authSource=admin"


SIZES = [10_000, 100_000, 1_000_000]   # number of user documents
ORDERS_PER_USER = 3
REPEATS = 5
SEEDS = [11, 22, 33, 44, 55]
THREADS = [1, 4, 16]
BENIGN_REQUESTS_PERF = 2_000           # requests per latency run
DOS_THRESHOLD_MS = 500                 # a request slower than this counts as a successful DoS

RESULTS_DIR = os.path.join(os.path.dirname(__file__), "..", "results")
FIG_DIR = os.path.join(os.path.dirname(__file__), "..", "figures")
DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
