# LDF: A Layered, DBMS-Integrated Defence against NoSQL Injection in MongoDB

Reproducibility package for the SEG2102 final assessment report.

## Jupyter Notebook

[Open the Group 81 analysis notebook](Group81_Analysis.ipynb) to view the saved tables and charts.

The notebook compares 44,202 records from the [original results](results/) and the
[26 December repeat run](evidence/run_2026-12-26/results/), excluding request timings
from the equality check. It recalculates attack success and false-positive rates,
examines missed attacks in categories withheld from training, and compares latency
and throughput across the two runs.

### Run the analysis locally

Clone or download and extract the **whole repository** so both results folders
are available. Open PowerShell in the folder containing this README. With
Python 3.13 installed, run the following commands. Skip the first command if
you already have a `.venv` environment for this project.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install pandas numpy matplotlib jupyterlab ipykernel
.\.venv\Scripts\python.exe -m jupyterlab Group81_Analysis.ipynb
```

In JupyterLab, select **Kernel → Restart Kernel and Run All Cells**.
The first check should print `44,202 matching records across the four files.`
The remaining cells display the metric tables and two figures.

The notebook reads the saved CSV files without starting MongoDB. To collect
fresh measurements, follow [Run it](#run-it) below. Run the notebook first
to check the original results before regenerating any CSV files.

## What is evaluated
Seven configurations of the same deliberately vulnerable data-access layer (`src/app.py`, 5 endpoints):

| Key | Configuration | App guard | L2 `$jsonSchema` | L3 least-privilege + `--noscripting` |
|---|---|---|---|---|
| D0 | No defence | – | – | – |
| D1 | Regex blacklist (signature-based) | blacklist | – | – |
| D2 | ML classifier (char n-gram TF-IDF + LR) | ML | – | – |
| L1 | LDF layer 1 only (typed input contract) | contract | – | – |
| L2 | LDF layer 2 only | – | ✓ | – |
| L3 | LDF layer 3 only | – | – | ✓ |
| LDF | Full framework (+ `$where` refactored) | contract | ✓ | ✓ |

Attack categories (74 instances per seed): authentication bypass (operator injection), data exfiltration,
server-side JS injection via `$where`, JS-based DoS, mass assignment / integrity violation.
Benign traffic includes "tricky" legitimate inputs (`O'Brien`, `Price $5 deal`, `a||b`, `李明`).

**Metrics:** attack success rate (ASR), false-positive rate (FPR), precision / recall / F1,
mean / p95 / p99 latency, throughput, overhead vs. D0, and guard-only CPU cost.
Two evaluation splits are used: `random` (stratified by attack category) and `family` (grouped by variant, not stratified). Each variant occurs
once per seed, so tested variants are absent from training in both. `run_loco.py` tests the classifier on whole categories missing from training.

## Run it
Windows, Python 3.13, about 2 GB of free disk space for the 1M-user run.
```powershell
winget install --id MongoDB.Server --version 8.0.23   # pinned: server-side JS ($where) is deprecated in 8.0 but still runs
python -m venv .venv; .venv\Scripts\pip install -r requirements.txt
powershell -ExecutionPolicy Bypass -File scripts\start_mongod.ps1   # ports 27027 (JS on) / 27028 (JS off)
cd src
..\.venv\Scripts\python setup_mongo.py            # accounts, roles, 10k users
..\.venv\Scripts\python run_security.py           # Experiment 1 (about 5 min)
..\.venv\Scripts\python run_loco.py               # classifier on attack categories missing from training (no database needed)
..\.venv\Scripts\python run_bypass.py             # Experiment 3: LDF with one layer removed, privilege probe (about 1 min)
..\.venv\Scripts\python probe_where_contract.py   # limitation check, see below
..\.venv\Scripts\python run_perf.py               # Experiment 2: 10k, 100k and 1M users (about 11 min)
..\.venv\Scripts\python measure_regex.py          # cost of unescaped search terms; needs the 1M users left by run_perf.py
..\.venv\Scripts\python significance.py           # paired t-tests
..\.venv\Scripts\python analyze.py                # tables -> results/, figures -> figures/
..\.venv\Scripts\python diagrams.py               # methodology and architecture figures
..\.venv\Scripts\python show_results.py           # prints Tables IV-VII of the report; add 'figures' to open the figures
..\.venv\Scripts\python stop_servers.py           # stops the two instances
```
- The scripts overwrite the files in `results/` and `figures/`. The security outcomes are deterministic; timings differ per machine.
- `run_perf.py --quick` is a smoke test. It writes to `results/quick/` and does not touch the full results.
- `security_log.txt` and `perf_log.txt` are the saved console output of the reported runs.
- One of the two DoS payloads is a fixed amount of work judged against 500 ms, so a much faster CPU can lower the D0 success rate.
- On Linux or macOS start the servers by hand and leave out the PowerShell script:
  `mongod --auth --bind_ip 127.0.0.1 --port 27027 --dbpath data/db_js_on` and
  `mongod --auth --bind_ip 127.0.0.1 --port 27028 --dbpath data/db_js_off --noscripting` (not tested).

`src/app.py` is vulnerable on purpose. Do not deploy it. The credentials in `src/config.py` are local benchmark values for throw-away
instances bound to 127.0.0.1.

## Execution evidence
Screenshots of a complete run on 26 December 2026, its raw output and a comparison with the numbers in the report are in [`evidence/`](evidence/README.md).
All 44,202 security outcomes were reproduced exactly; timings differ slightly.

| Security results (Tables IV and V) | Performance run up to 1,000,000 users |
|---|---|
| ![Security results](evidence/screenshots/03_results_security.png) | ![Performance run](evidence/screenshots/06_run_performance_b_end.png) |

## Where the report's tables and figures come from
| Report | Script | File |
|---|---|---|
| Fig. 1, 2 | `diagrams.py` | `fig_methodology.png`, `fig_architecture.png` |
| Table IV, Fig. 3, 4 | `run_security.py`, `analyze.py` | `table_security_*.csv`, `fig_asr_fpr_family.png`, `fig_asr_by_category_family.png` |
| Table V | `run_loco.py`, `analyze.py` | `table_loco.csv` |
| Table VI | `run_bypass.py`, `analyze.py` | `table_bypass.csv`, `privilege_probe.csv` |
| Table VII, Fig. 5-7 | `run_perf.py`, `analyze.py` | `table_perf.csv`, `table_overhead.csv`, `where_vs_filter.csv`, `fig_latency_vs_size.png`, `fig_throughput_vs_threads.png`, `fig_where_vs_filter.png` |
| Section IV-D, guard cost | `run_perf.py` | `guard_overhead.csv` |
| Section IV-D, search terms | `measure_regex.py` | `regex_search.csv` |
| p-values | `significance.py` | `significance.csv` |

## Known limitation of L1 alone
The name pattern allows quotes and `&` for names such as `O'Brien`. While the legacy `$where` lookup is kept (configuration L1), a crafted
name can therefore leak single fields of another user as yes/no answers (`probe_where_contract.py`). Full LDF is not affected, because it replaces
`$where` by an equality filter. This payload is not among the 74 variants.

## Layout
```
src/       app.py (vulnerable service), defenses.py (D1, D2, L1), schema.py (L2), setup_mongo.py (L3 roles),
           workload.py (attacks + benign), harness.py (oracle), run_security.py,
           run_loco.py, run_bypass.py, probe_where_contract.py, run_perf.py, measure_regex.py, significance.py,
           analyze.py, diagrams.py, show_results.py, compare_runs.py, stop_servers.py
scripts/   start_mongod.ps1
docs/      findings.md, literature_matrix.md
results/   raw + summarised CSV      figures/  PNG figures for the report
evidence/  screenshots and output of a complete run
```
