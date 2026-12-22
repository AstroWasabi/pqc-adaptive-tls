# Interleaved Ablation Benchmark

Branch: `feat/interleaved-ablation-bench` (additive; no existing file is modified).

| New file | Purpose |
|---|---|
| `c_dispatch/bench_interleaved.c` | Interleaved, randomised-order multi-arm benchmark client |
| `c_dispatch/Makefile.interleaved` | Builds it without touching the main `Makefile` |
| `experiments/start_dual_servers.sh` | Runs an inline-keygen and a pooled `./server` side by side (per-handshake server-pool toggle with **no server code change**) |
| `experiments/run_interleaved_lan.sh` | Multi-batch runner + environment capture + analysis |
| `analysis/analyze_interleaved.py` | Batch-level CIs, permutation tests, Holm correction, noise floor, attribution contrasts (stdlib only; `--self-test`) |

## Why this exists (reviewer concerns addressed)

| Concern | Mechanism |
|---|---|
| Baseline and optimised runs were in separate time blocks, so network drift is confounded with the treatment | Every arm runs once **per round**, in a **re-shuffled order each round** |
| No empirical noise floor | `null` arm is identical to `base`; analysis reports `null - base` and requires effects to exceed it |
| Server-pool gain could not be isolated | Independent factors: `srvpool`, `seqpool`, `par`, `parpool`, `full_par`; attribution contrasts + interaction check |
| Missing ablations (pool vs parallelism) | `par`, `seqpool`, `parpool`, `adapool` arms |
| p < 1e-16 from serially correlated samples (pseudo-replication) | Inference uses **batches** as replicates: t-CI, bootstrap CI over batches, sign-flip permutation test, Holm correction |
| No hardware details | `environment_client.txt` (lscpu, SMT sibling map, governor, turbo, kernel, route) |

## Arms

```
base      sequential, inline client keygen, inline server       (standard baseline)
null      identical to base                                     (noise-floor control)
par       parallel Phase B, no pools
seqpool   sequential + client pool
parpool   parallel + client pool, inline server
adapool   adaptive + client pool, inline server
srvpool   sequential, inline client keygen, SERVER pool only
full_par  parallel + client pool + server pool                  (proposed, strict parallel)
full_ada  adaptive + client pool + server pool                  (proposed, adaptive)
```
Default: `base,null,par,seqpool,parpool,srvpool,full_par,full_ada` (8 arms; `adapool` is optional). `bench_interleaved --list-arms` prints this table.

## Run it

Server machine (build the repo first with `make all`):
```bash
experiments/start_dual_servers.sh            # inline :4444, pooled :4445 (capacity 1024)
```
Client machine (use the server's direct LAN IP, not a Tailscale address; the runner refuses overlays unless `--allow-overlay`):
```bash
cd c_dispatch && make -f Makefile.interleaved && cd ..
experiments/run_interleaved_lan.sh --host <SERVER_LAN_IP> --tag lan_wired_interleaved \
    --batches 10 --rounds 200 \
    --arms base,null,par,seqpool,parpool,srvpool,full_par,full_ada
```
Outputs in `results/<tag>/`: `batch_XX_interleaved_raw.csv` (+ `.meta.json`), `environment_client.txt`, `interleaved_report.txt`, `interleaved_summary.json`, `interleaved_vs_base.csv`.

Re-analyse any time: `python3 analysis/analyze_interleaved.py results/<tag> --metrics total,crypto,wire`.

## Validation runs worth including in the paper

1. **Two-port control:** `experiments/start_dual_servers.sh --control-no-pool`, then run the same experiment. The server-pool arms must then show no wire/total effect; this proves the two-port design adds no bias.
2. **Noise floor:** report the `null - base` interval for every suite and metric; claim only effects beyond it.
3. **Wired vs Wi-Fi:** repeat with a wired server and with the Wi-Fi laptop to show how the noise floor changes.

## Statistical notes

* Replicate = batch. Use **>= 8 batches** (10 recommended): with `n` batches the smallest attainable two-sided sign-flip p-value is `2 / 2^n` (n=8: 0.0078), and Holm multiplies it by the number of arms tested.
* `Delta` = median(arm) - median(base) within each batch; negative = faster (same convention as the manuscript).
* Verdict `SIGNIFICANT` requires: Holm-adjusted p < 0.05, t-CI excluding 0, and |mean Delta| larger than the `null` noise floor.
* Pooled Cliff's delta is shown as a descriptive effect size only; no p-value is derived from pooled handshakes.

## Known limitations

* Both server processes run on the same machine and share its CPU; a pooled server's idle-window refill only triggers after 500 ms of idleness, which does not happen during a continuous interleaved run, so refill never competes with measurement. Between batches the cooldown lets it refill.
* The client pool is sized so every pooled arm hits (`arms x (rounds+warmup) + 32`); the hit rate is printed and flagged if < 100 %. This benchmark does not stress pool exhaustion.
