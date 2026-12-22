#!/usr/bin/env python3
"""
analysis/analyze_interleaved.py
═══════════════════════════════════════════════════════════════════════════
Batch-level inference for the interleaved ablation benchmark
(c_dispatch/bench_interleaved).  Pure standard library (no numpy/scipy).

Why batch-level?
  Handshakes within one run are serially correlated (network and host
  state drift), so pooling thousands of handshakes and quoting p < 1e-16
  is pseudo-replication.  The independent replicate here is the BATCH
  (one invocation of bench_interleaved, <= ~10 per experiment).  For each
  batch we compute the difference of per-arm medians, and infer over the
  batch-level differences:

    * mean difference and Student-t 95% CI (df = batches - 1)
    * percentile bootstrap 95% CI over batches
    * exact (<= 16 batches) or Monte-Carlo sign-flip permutation p-value
    * Holm step-down correction within each (suite, metric) family
    * empirical noise floor from the `null` arm (identical to `base`)
    * pooled Cliff's delta (descriptive only; no p-value is claimed)

Contrasts of arms (e.g. server-pool effect given client pool) are linear
combinations of per-batch medians and use the same machinery, which lets
the paper separate client-pool, parallelism and server-pool contributions
and check additivity.

Usage:
  python3 analysis/analyze_interleaved.py results/<tag>             # all batch CSVs in dir
  python3 analysis/analyze_interleaved.py a.csv b.csv --metrics total,crypto,wire
  python3 analysis/analyze_interleaved.py --self-test
═══════════════════════════════════════════════════════════════════════════
"""

import argparse
import csv
import glob
import itertools
import json
import math
import os
import random
import sys
import tempfile
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from calc_pvalues import mann_whitney_u  # noqa: E402  (descriptive Cliff's delta)

METRICS = {
    "ch":     "Phase A (key-share prep)",
    "post":   "Phase B (secret derivation)",
    "crypto": "Client crypto (A+B)",
    "wire":   "Server+network residual",
    "total":  "End-to-end total",
}

T_CRIT_95 = [None, 12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306,
             2.262, 2.228, 2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110,
             2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064, 2.060, 2.056,
             2.052, 2.048, 2.045, 2.042]


def t_crit(df):
    if df < 1:
        return float("nan")
    if df < len(T_CRIT_95):
        return T_CRIT_95[df]
    return 2.0 if df <= 120 else 1.96


def median(xs):
    s = sorted(xs)
    n = len(s)
    if n == 0:
        return float("nan")
    return s[n // 2] if n % 2 else 0.5 * (s[n // 2 - 1] + s[n // 2])


def pct(sorted_xs, q):
    return sorted_xs[int((len(sorted_xs) - 1) * q)]


def mean_sd(xs):
    n = len(xs)
    m = sum(xs) / n
    sd = math.sqrt(sum((x - m) ** 2 for x in xs) / (n - 1)) if n > 1 else 0.0
    return m, sd


# ─── Data loading ──────────────────────────────────────────────────────────

def load_rows(paths):
    """data[combo][arm][batch][metric] -> list of values (ok rows only)."""
    data = defaultdict(lambda: defaultdict(lambda: defaultdict(lambda: defaultdict(list))))
    order = defaultdict(lambda: defaultdict(list))  # combo -> (arm,batch) -> [(round,total)]
    n_fail = defaultdict(int)
    n_rows = 0
    for p in paths:
        with open(p, newline="") as f:
            for row in csv.DictReader(f):
                n_rows += 1
                combo, arm = row["combo"], row["arm"]
                batch = int(row["batch"])
                if int(row["ok"]) != 1:
                    n_fail[(combo, arm)] += 1
                    continue
                ch, post = float(row["ch_prep_ms"]), float(row["post_sh_ms"])
                d = data[combo][arm][batch]
                d["ch"].append(ch)
                d["post"].append(post)
                d["crypto"].append(ch + post)
                d["wire"].append(float(row["wire_ms"]))
                d["total"].append(float(row["total_ms"]))
                order[combo][(arm, batch)].append((int(row["round"]), float(row["total_ms"])))
    return data, order, n_fail, n_rows


def find_csvs(inputs):
    paths = []
    for item in inputs:
        if os.path.isdir(item):
            paths += sorted(glob.glob(os.path.join(item, "batch_*_interleaved_raw.csv")))
            if not paths:
                paths += sorted(glob.glob(os.path.join(item, "*interleaved*raw*.csv")))
        elif os.path.isfile(item):
            paths.append(item)
        else:
            paths += sorted(glob.glob(item))
    return paths


# ─── Inference over batch-level contrasts ──────────────────────────────────

def sign_flip_p(deltas, rng, mc=20000):
    """Two-sided sign-flip permutation test of H0: mean(delta) = 0."""
    n = len(deltas)
    obs = abs(sum(deltas))
    if n == 0:
        return 1.0
    if n <= 16:
        cnt = 0
        total = 1 << n
        for mask in range(total):
            s = 0.0
            for i in range(n):
                s += deltas[i] if (mask >> i) & 1 else -deltas[i]
            if abs(s) >= obs - 1e-12:
                cnt += 1
        return cnt / total
    cnt = 0
    for _ in range(mc):
        s = sum(d if rng.random() < 0.5 else -d for d in deltas)
        if abs(s) >= obs - 1e-12:
            cnt += 1
    return (cnt + 1) / (mc + 1)


def boot_ci(deltas, rng, B=10000):
    n = len(deltas)
    if n < 2:
        return float("nan"), float("nan")
    means = []
    for _ in range(B):
        means.append(sum(deltas[rng.randrange(n)] for _ in range(n)) / n)
    means.sort()
    return means[int(0.025 * (B - 1))], means[int(0.975 * (B - 1))]


def holm(pvals):
    """Holm step-down adjusted p-values; returns list aligned with input."""
    m = len(pvals)
    idx = sorted(range(m), key=lambda i: pvals[i])
    adj = [0.0] * m
    running = 0.0
    for rank, i in enumerate(idx):
        val = min(1.0, (m - rank) * pvals[i])
        running = max(running, val)
        adj[i] = running
    return adj


def contrast_stats(batch_values, rng):
    """batch_values: list of per-batch contrast values (ms)."""
    n = len(batch_values)
    m, sd = mean_sd(batch_values)
    if n > 1:
        half = t_crit(n - 1) * sd / math.sqrt(n)
    else:
        half = float("nan")
    lo, hi = boot_ci(batch_values, rng)
    return {
        "n_batches": n,
        "mean": m,
        "sd": sd,
        "t_lo": m - half, "t_hi": m + half, "t_half": half,
        "boot_lo": lo, "boot_hi": hi,
        "p_perm": sign_flip_p(batch_values, rng),
    }


def batch_medians(data_combo, arm, metric):
    return {b: median(v[metric]) for b, v in data_combo.get(arm, {}).items() if v[metric]}


def contrast_series(data_combo, coefs, metric):
    """Per-batch value of sum(coef*median(arm)) over batches where all arms exist."""
    meds = {arm: batch_medians(data_combo, arm, metric) for arm in coefs}
    common = None
    for arm in coefs:
        keys = set(meds[arm].keys())
        common = keys if common is None else common & keys
    if not common:
        return [], []
    batches = sorted(common)
    return batches, [sum(c * meds[a][b] for a, c in coefs.items()) for b in batches]


NAMED_CONTRASTS = [
    ("client pool alone (seq)",              {"seqpool": 1, "base": -1}),
    ("parallelism alone (no pools)",         {"par": 1, "base": -1}),
    ("server pool alone (seq)",              {"srvpool": 1, "base": -1}),
    ("server pool | client pool + par",      {"full_par": 1, "parpool": -1}),
    ("server pool | client pool + adaptive", {"full_ada": 1, "adapool": -1}),
    ("INTERACTION: srv|cli+par minus srv alone",
     {"full_par": 1, "parpool": -1, "srvpool": -1, "base": 1}),
    ("adaptive vs strict parallel (full)",   {"full_ada": 1, "full_par": -1}),
]


def analyse(data, metrics, seed, resamples):
    rng = random.Random(seed)
    out = {}
    for combo in sorted(data.keys()):
        dc = data[combo]
        arms = sorted(dc.keys())
        out[combo] = {"arms": arms, "descriptive": {}, "vs_base": {}, "contrasts": {},
                      "noise_floor": {}, "drift": {}}
        for metric in metrics:
            # Descriptive (pooled over batches)
            desc = {}
            for arm in arms:
                pooled = [x for b in dc[arm].values() for x in b[metric]]
                if not pooled:
                    continue
                s = sorted(pooled)
                m, sd = mean_sd(pooled)
                desc[arm] = {"n": len(s), "p50": pct(s, 0.50), "mean": m, "sd": sd,
                             "iqr": pct(s, 0.75) - pct(s, 0.25),
                             "p95": pct(s, 0.95), "p99": pct(s, 0.99)}
            out[combo]["descriptive"][metric] = desc

            # Noise floor from null arm
            nf = None
            if "null" in dc and "base" in dc:
                _, ser = contrast_series(dc, {"null": 1, "base": -1}, metric)
                if len(ser) >= 2:
                    st = contrast_stats(ser, rng)
                    nf = abs(st["mean"]) + st["t_half"]
                    out[combo]["noise_floor"][metric] = {
                        "null_minus_base_mean": st["mean"], "t_half": st["t_half"],
                        "floor_abs_ms": nf, "n_batches": st["n_batches"]}

            # Each arm vs base
            rows = []
            for arm in arms:
                if arm in ("base",) or "base" not in dc:
                    continue
                batches, ser = contrast_series(dc, {arm: 1, "base": -1}, metric)
                if len(ser) < 2:
                    continue
                st = contrast_stats(ser, rng)
                base_med = [median(dc["base"][b][metric]) for b in batches]
                base_mean_of_med = sum(base_med) / len(base_med)
                st["rel_pct"] = 100.0 * st["mean"] / base_mean_of_med if base_mean_of_med else float("nan")
                st["arm"] = arm
                # Descriptive pooled Cliff's delta (base slower => positive)
                xb = [x for b in dc["base"].values() for x in b[metric]]
                xa = [x for b in dc[arm].values() for x in b[metric]]
                mw = mann_whitney_u(xb, xa)
                st["cliffs_delta"] = mw["cliffs_delta"]
                st["cliffs_effect"] = mw["effect"]
                rows.append(st)
            test_rows = [r for r in rows if r["arm"] != "null"]
            adj = holm([r["p_perm"] for r in test_rows]) if test_rows else []
            for r, a in zip(test_rows, adj):
                r["p_holm"] = a
            for r in rows:
                if r["arm"] == "null":
                    r["p_holm"] = r["p_perm"]
                    r["verdict"] = "(control)"
                    continue
                excl0 = (r["t_lo"] > 0) or (r["t_hi"] < 0)
                beyond = (nf is None) or (abs(r["mean"]) > nf)
                if r["p_holm"] < 0.05 and excl0 and beyond:
                    r["verdict"] = "SIGNIFICANT"
                elif r["p_holm"] < 0.05 and excl0:
                    r["verdict"] = "below noise floor"
                else:
                    r["verdict"] = "within noise"
            out[combo]["vs_base"][metric] = rows

            # Named contrasts (attribution)
            crows = []
            for name, coefs in NAMED_CONTRASTS:
                if not all(a in dc for a in coefs):
                    continue
                _, ser = contrast_series(dc, coefs, metric)
                if len(ser) < 2:
                    continue
                st = contrast_stats(ser, rng)
                st["name"] = name
                crows.append(st)
            out[combo]["contrasts"][metric] = crows

        # Drift diagnostic: base first-half vs second-half of rounds
        d = []
        for (arm, batch), lst in sorted(_ORDER[combo].items()):
            if arm != "base" or len(lst) < 8:
                continue
            lst = sorted(lst)
            h = len(lst) // 2
            first = median([v for _, v in lst[:h]])
            second = median([v for _, v in lst[h:]])
            d.append(second - first)
        if d:
            out[combo]["drift"] = {"base_total_second_minus_first_half_ms": d,
                                   "mean_abs_ms": sum(abs(x) for x in d) / len(d)}
    return out


_ORDER = {}


# ─── Reporting ─────────────────────────────────────────────────────────────

def fmt_ci(lo, hi):
    return f"[{lo:+.3f}, {hi:+.3f}]"


def fmt_p(p):
    return "<0.001" if p < 0.001 else f"{p:.3f}"


def print_report(res, metrics, n_fail):
    for combo, r in res.items():
        print("\n" + "═" * 118)
        print(f"  {combo}")
        print("═" * 118)
        for metric in metrics:
            desc = r["descriptive"][metric]
            if not desc:
                continue
            print(f"\n  [{metric}] {METRICS[metric]} (ms)   Delta = arm - base (negative = faster)")
            nf = r["noise_floor"].get(metric)
            if nf:
                print(f"  Noise floor (null - base, {nf['n_batches']} batches): "
                      f"mean {nf['null_minus_base_mean']:+.4f} ms, t-half-width ±{nf['t_half']:.4f} ms "
                      f"=> effects must exceed {nf['floor_abs_ms']:.4f} ms")
            print(f"  {'arm':<9} {'n':>6} {'p50':>9} {'IQR':>8} {'p99':>9} | "
                  f"{'Delta mean':>10} {'95% t-CI':>20} {'95% boot-CI':>20} {'rel%':>7} "
                  f"{'p(perm)':>8} {'p(Holm)':>8} {'dCliff':>7}  verdict")
            by_arm = {row["arm"]: row for row in r["vs_base"][metric]}
            for arm in r["arms"]:
                if arm not in desc:
                    continue
                d = desc[arm]
                line = f"  {arm:<9} {d['n']:>6} {d['p50']:>9.4f} {d['iqr']:>8.4f} {d['p99']:>9.4f} | "
                if arm in by_arm:
                    s = by_arm[arm]
                    line += (f"{s['mean']:>+10.4f} {fmt_ci(s['t_lo'], s['t_hi']):>20} "
                             f"{fmt_ci(s['boot_lo'], s['boot_hi']):>20} {s['rel_pct']:>+6.1f}% "
                             f"{fmt_p(s['p_perm']):>8} {fmt_p(s['p_holm']):>8} "
                             f"{s['cliffs_delta']:>+7.2f}  {s['verdict']}")
                else:
                    line += f"{'(reference)':>10}" if arm == "base" else ""
                print(line)
            if r["contrasts"][metric]:
                print(f"\n  Attribution contrasts [{metric}] (batch-level, ms):")
                print(f"  {'contrast':<44} {'mean':>9} {'95% t-CI':>20} {'p(perm)':>8}")
                for c in r["contrasts"][metric]:
                    print(f"  {c['name']:<44} {c['mean']:>+9.4f} {fmt_ci(c['t_lo'], c['t_hi']):>20} {fmt_p(c['p_perm']):>8}")
        if r["drift"]:
            print(f"\n  Drift check: |base total 2nd-half minus 1st-half| averages "
                  f"{r['drift']['mean_abs_ms']:.4f} ms across batches.")
    bad = {k: v for k, v in n_fail.items() if v}
    if bad:
        print("\n  [!] Failed handshakes (excluded):")
        for (combo, arm), v in sorted(bad.items()):
            print(f"      {combo} / {arm}: {v}")
    print()


def export(res, out_dir, metrics):
    os.makedirs(out_dir, exist_ok=True)
    jpath = os.path.join(out_dir, "interleaved_summary.json")
    with open(jpath, "w") as f:
        json.dump(res, f, indent=2, default=lambda o: None)
    cpath = os.path.join(out_dir, "interleaved_vs_base.csv")
    with open(cpath, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["combo", "metric", "arm", "n_batches", "delta_mean_ms", "t_lo", "t_hi",
                    "boot_lo", "boot_hi", "rel_pct", "p_perm", "p_holm", "cliffs_delta", "verdict"])
        for combo, r in res.items():
            for metric in metrics:
                for s in r["vs_base"][metric]:
                    w.writerow([combo, metric, s["arm"], s["n_batches"], f"{s['mean']:.6f}",
                                f"{s['t_lo']:.6f}", f"{s['t_hi']:.6f}", f"{s['boot_lo']:.6f}",
                                f"{s['boot_hi']:.6f}", f"{s['rel_pct']:.3f}", f"{s['p_perm']:.5f}",
                                f"{s['p_holm']:.5f}", f"{s['cliffs_delta']:.4f}", s["verdict"]])
    print(f"[✔] Wrote {jpath}")
    print(f"[✔] Wrote {cpath}")


# ─── Self-test on synthetic data ───────────────────────────────────────────

def synth_dataset(path_dir, batches=8, rounds=120, seed=7):
    """base total ~ 10 ms; srvpool true effect 0; seqpool -1.0 (client); null 0.
    Slow drift (up to +2 ms) shared by ALL arms -> must cancel in interleaving."""
    rng = random.Random(seed)
    arms = {
        "base":     dict(ch=1.50, post=4.90, wire=7.0),
        "null":     dict(ch=1.50, post=4.90, wire=7.0),
        "seqpool":  dict(ch=0.02, post=4.90, wire=7.0),
        "srvpool":  dict(ch=1.50, post=4.90, wire=7.0),
    }
    combo = "Synthetic: SecP384r1 + TestKEM"
    for b in range(1, batches + 1):
        path = os.path.join(path_dir, f"batch_{b:02d}_interleaved_raw.csv")
        with open(path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["batch", "combo", "arm", "round", "pos", "route", "port", "t_start_ms",
                        "ch_prep_ms", "post_sh_ms", "wire_ms", "total_ms", "pool_hit", "ok"])
            for r in range(1, rounds + 1):
                drift = 2.0 * math.sin(r / 15.0 + b) + rng.gauss(0, 0.8)  # shared in round
                names = list(arms)
                rng.shuffle(names)
                for pos, a in enumerate(names, 1):
                    p = arms[a]
                    ch = p["ch"] * (1 + rng.gauss(0, 0.04))
                    post = p["post"] * (1 + rng.gauss(0, 0.04))
                    wire = max(0.1, p["wire"] + drift + rng.gauss(0, 0.5))
                    w.writerow([b, combo, a, r, pos, "Sequential", 4444, 0, ch, post, wire,
                                ch + post + wire, 1 if a == "seqpool" else 0, 1])


def self_test():
    with tempfile.TemporaryDirectory() as td:
        synth_dataset(td)
        paths = find_csvs([td])
        data, order, n_fail, n_rows = load_rows(paths)
        _ORDER.update(order)
        res = analyse(data, ["crypto", "wire", "total"], seed=1, resamples=2000)
        combo = "Synthetic: SecP384r1 + TestKEM"
        v = {s["arm"]: s for s in res[combo]["vs_base"]["total"]}
        crypto = {s["arm"]: s for s in res[combo]["vs_base"]["crypto"]}
        ok = True

        def check(cond, msg):
            nonlocal ok
            print(("  PASS  " if cond else "  FAIL  ") + msg)
            ok = ok and cond

        check(crypto["seqpool"]["verdict"] == "SIGNIFICANT" and abs(crypto["seqpool"]["mean"] + 1.48) < 0.1,
              f"client pool effect recovered on crypto ({crypto['seqpool']['mean']:+.3f} ms, true -1.48)")
        check(v["seqpool"]["verdict"] == "SIGNIFICANT",
              f"client pool detected on total despite shared drift ({v['seqpool']['mean']:+.3f} ms)")
        check(v["null"]["verdict"] == "(control)" and abs(v["null"]["mean"]) < 0.4,
              f"null arm within noise ({v['null']['mean']:+.3f} ms)")
        check(v["srvpool"]["verdict"] != "SIGNIFICANT",
              f"no false positive for srvpool (true effect 0): {v['srvpool']['verdict']}")
        check(n_rows == 8 * 120 * 4, f"loaded {n_rows} rows")
        print_report(res, ["total"], n_fail)
        return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="Batch-level analysis of interleaved ablation CSVs.")
    ap.add_argument("inputs", nargs="*", help="results dir (batch_*_interleaved_raw.csv) or CSV files")
    ap.add_argument("--metrics", default="total,crypto,wire",
                    help="comma list from: " + ",".join(METRICS))
    ap.add_argument("--seed", type=int, default=12345)
    ap.add_argument("--out", default=None, help="output dir for JSON/CSV (default: first input dir)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        sys.exit(self_test())
    if not args.inputs:
        ap.error("provide a results directory or CSV files (or --self-test)")

    metrics = [m.strip() for m in args.metrics.split(",") if m.strip()]
    for m in metrics:
        if m not in METRICS:
            ap.error(f"unknown metric '{m}'")

    paths = find_csvs(args.inputs)
    if not paths:
        print("[!] No interleaved raw CSVs found.")
        sys.exit(1)
    data, order, n_fail, n_rows = load_rows(paths)
    _ORDER.update(order)
    n_batches = len({b for c in data.values() for a in c.values() for b in a})
    print(f"[*] Loaded {n_rows} handshake rows from {len(paths)} file(s); {n_batches} batch(es).")
    if n_batches < 5:
        print("[!] WARNING: fewer than 5 batches; batch-level CIs are very wide and tests have little power.")

    res = analyse(data, metrics, args.seed, resamples=10000)
    print_report(res, metrics, n_fail)
    out_dir = args.out or (args.inputs[0] if os.path.isdir(args.inputs[0]) else os.path.dirname(paths[0]) or ".")
    export(res, out_dir, metrics)


if __name__ == "__main__":
    main()
