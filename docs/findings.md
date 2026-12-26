# Key findings (main runs 2026-11-29; supplementary tests and corrections 2026-12-23; MongoDB 8.0.23, 5 seeds)

## Security (results/table_security_*.csv)
File names keep the original split labels: `random` = category-**stratified** split, `family` = **grouped**, unstratified split.
Every variant occurs once per seed, so the tested variants are absent from training in *both* splits. The two splits do **not**
compare "known" with "unseen" attacks.
- D0 ASR 99.5 % / 97.8 %. LDF **and L1 alone**: 0 % in both (0/185 and 0/183). Mean FPR: LDF 1.27 % / 0.99 %, L1 1.40 % / 1.05 %.
- ML classifier: ASR 1.1 % ± 1.5 / 5.0 % ± 4.6. The difference is not significant (paired t, p = 0.21).
- Leave-one-category-out (results/leave_one_category_out.csv, guard only, no database): when a whole category is missing from
  training, the classifier misses 183 of 370 attacks (49.5 %), including all JS injection and all mass assignment. L1 misses none.
  Part of this comes from the endpoint name in the classifier input (three categories use an endpoint of their own): without it, 123 of 370 (33.2 %) are missed.
- Blacklist: ASR 12-15 %, mostly mass assignment (about 61-64 % of it succeeds).
- In full LDF every attack was rejected by L1. **L2 and L3 were never reached** there; see Experiment 3 for what they do without L1.
  Alone, L2 stops invalid or undeclared fields and L3 stops `$where` abuse; they leave 94.6 % / 93.4 % (L2) and
  85.9 % / 85.1 % (L3) of attacks successful, and 81 % together (Experiment 3).
- LDF false positives come from the names `a||b` and `Tom == Jerry`. D2's come from `O'Brien` breaking the `$where` string, not from the model.

## Experiment 3: leave-one-layer-out (results/bypass_raw.csv, run_bypass.py, 370 attacks and 3,000 benign requests per configuration)
- LDF without L1: **300 of 370 attacks (81.1 %) succeed** (D0: 365, 98.6 %). The same 60 of 74 variants
  succeed in every seed; the unweighted mean over the categories is 52 % (D0: 98 %). No authentication bypass and no exfiltration is stopped. L2 rejects
  schema-breaking mass assignment. JS injection and DoS have no effect because the filter that replaces `$where` treats them as plain names; with
  `$where` kept, `--noscripting` rejects them and the total is again 300. LDF without L2 or without L3: 0 succeed, because L1 rejects everything first.
- The equality filter that replaces `$where` is itself open to operator injection without L1: 20 of 20 added payloads succeed. With L1: none.
- FPR: LDF 1.17 %, without L1 0 %, without L1 but with `$where` kept 15.8 % (all legitimate lookups fail under `--noscripting`).
- Privilege probe (results/privilege_probe.csv): the least-privilege account is denied 7 of 9 operations, the over-privileged one none. Both can
  read all users and set `role`. The over-privileged account can switch the validators off, so L2 depends on L3.

- L1 with the legacy `$where` kept is not airtight: a crafted name with quotes and `&` passes the contract and leaks another user's balance bit by
  bit (results/where_contract_probe.csv). Full LDF is not affected. This payload is not among the 74 variants.

## Performance (results/perf_raw.csv, table_overhead.csv)
- Guard only (one pass): contract 1.0 µs, blacklist 2.9 µs, ML 365 µs.
- LDF mean latency overhead is at most +1.6 % in all nine size x thread cells. ML adds 9 % (1M, 16 threads) to 354 % (10k, 4 threads).
- ML throughput: about 1.5k req/s at 10k-100k users with 4+ threads, 202-838 req/s at 1M users.
- At 1M users LDF's **mean** latency is 84-94 % lower than D0's. Cause: about 18 of 2,000 requests per run search for `$5`, `[x]` or `\d`;
  unescaped they examine all 1M index keys (406-543 ms each, results/regex_search.csv), escaped one key (< 0.4 ms).
- The **typical** request is not faster: with 4-16 threads at 100k-1M users LDF's median and p95 are higher than D0's (1M, 4 threads: median 0.56 vs 0.25 ms).
- At 1M users and 4 threads D1, D2, L2 and L3 do not differ significantly from D0. With 1 or 16 threads some are slower (6-23 %,
  uncorrected p < 0.05, results/significance.csv). After Holm correction over all latency tests only L3 with 16 threads (+15 %) remains. Run order was
  fixed, so the cause is not certain.
- `$where` lookup: 106 → 1,032 → 10,047 ms (linear); indexed filter 0.2-0.3 ms.

## Code changes after the main runs
On 2026-12-25 the L1 contract was tightened (exact pattern match, integer range, unencodable text, type check on `status`). The decisions on 28,370
generated requests did not change, and repeating the L1 and LDF security runs and Experiment 3 gave the same outcome for every request. The full pipeline was repeated on 2026-12-26 with
the final code: identical security outcomes, guard cost of L1 still 1.0 µs, LDF mean latency at most 6.3 % above D0 (see evidence/README.md).

## Limitations
Synthetic data; attacks and contract written by the same authors; no attack on `search`; plain IDOR (another user's numeric id) is not
covered by LDF or tested; fixed run order and replayed requests in the performance runs; two server instances; single machine, single
Python client process, standalone mongod; simple ML baseline.
