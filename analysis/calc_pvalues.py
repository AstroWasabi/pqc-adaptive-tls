#!/usr/bin/env python3
"""
analysis/calc_pvalues.py
═══════════════════════════════════════════════════════════════════════════
Zero-Dependency Statistical Significance & Dispersion Analyzer

Reads raw per-handshake CSVs (batch_*_baseline_raw.csv and
batch_*_precomputed_raw.csv) in a results directory and computes:
  - Two-sided Mann-Whitney U test (tie + continuity corrected, non-parametric)
  - Two-sided Welch's t-test (unequal variance, parametric cross-check)
  - Cliff's Delta (non-parametric effect size + Romano magnitude)
  - Full dispersion metrics (p50, Mean ± SD, IQR, p95, p99, CV%, p99/p50)

Usage:
  python3 analysis/calc_pvalues.py <RESULTS_DIR> [--proposed parallel|adaptive|both]
═══════════════════════════════════════════════════════════════════════════
"""

import argparse
import csv
import glob
import json
import math
import os
import sys
from collections import defaultdict


def percentile_sorted(sorted_xs, q):
    """Linear-interpolated percentile or nearest-rank? Match aggregate_thesis_results index rule."""
    n = len(sorted_xs)
    if n == 0:
        return 0.0
    return sorted_xs[int((n - 1) * q)]


def describe(xs):
    """Compute distribution & dispersion summary statistics for a non-empty list."""
    n = len(xs)
    if n == 0:
        return {
            "n": 0, "mean": 0.0, "sd": 0.0, "cv_pct": 0.0,
            "p25": 0.0, "p50": 0.0, "p75": 0.0, "iqr": 0.0,
            "p95": 0.0, "p99": 0.0, "p99_p50_ratio": 1.0,
            "min": 0.0, "max": 0.0,
        }
    s = sorted(xs)
    mean = sum(s) / n
    var = sum((x - mean) ** 2 for x in s) / (n - 1) if n > 1 else 0.0
    sd = math.sqrt(var)
    p25 = percentile_sorted(s, 0.25)
    p50 = percentile_sorted(s, 0.50)
    p75 = percentile_sorted(s, 0.75)
    p95 = percentile_sorted(s, 0.95)
    p99 = percentile_sorted(s, 0.99)
    return {
        "n": n,
        "mean": round(mean, 6),
        "sd": round(sd, 6),
        "cv_pct": round((sd / mean * 100.0) if mean > 0 else 0.0, 2),
        "p25": round(p25, 6),
        "p50": round(p50, 6),
        "p75": round(p75, 6),
        "iqr": round(p75 - p25, 6),
        "p95": round(p95, 6),
        "p99": round(p99, 6),
        "p99_p50_ratio": round((p99 / p50) if p50 > 0 else 1.0, 3),
        "min": round(s[0], 6),
        "max": round(s[-1], 6),
    }


def cliff_magnitude(abs_d):
    if abs_d < 0.147:
        return "negligible"
    if abs_d < 0.33:
        return "small"
    if abs_d < 0.474:
        return "medium"
    return "large"


def mann_whitney_u(x_base, x_prop):
    """
    Two-sided Mann-Whitney U test (normal approx with tie + continuity correction)
    plus Cliff's Delta effect size (positive => Baseline slower than Proposed).
    """
    n1 = len(x_base)
    n2 = len(x_prop)
    if n1 == 0 or n2 == 0:
        return {"u1": 0.0, "z": 0.0, "p_value": 1.0, "cliffs_delta": 0.0, "effect": "negligible"}

    pooled = [(v, 0) for v in x_base] + [(v, 1) for v in x_prop]
    pooled.sort(key=lambda item: item[0])

    n_tot = n1 + n2
    rank_sum_1 = 0.0
    tie_corr_sum = 0.0

    i = 0
    while i < n_tot:
        j = i + 1
        while j < n_tot and pooled[j][0] == pooled[i][0]:
            j += 1
        t = j - i
        # 1-based average rank over [i+1 .. j]
        avg_rank = 0.5 * ((i + 1) + j)
        c1 = sum(1 for k in range(i, j) if pooled[k][1] == 0)
        rank_sum_1 += c1 * avg_rank
        if t > 1:
            tie_corr_sum += (t ** 3 - t)
        i = j

    u1 = rank_sum_1 - (n1 * (n1 + 1)) / 2.0
    mu_u = (n1 * n2) / 2.0

    if n_tot <= 1:
        return {"u1": u1, "z": 0.0, "p_value": 1.0, "cliffs_delta": 0.0, "effect": "negligible"}

    var_term = (n_tot + 1.0) - (tie_corr_sum / (n_tot * (n_tot - 1.0)))
    sigma_u_sq = (n1 * n2 / 12.0) * max(0.0, var_term)
    sigma_u = math.sqrt(sigma_u_sq)

    cliffs_d = (2.0 * u1 / (n1 * n2)) - 1.0

    if sigma_u <= 0.0:
        return {
            "u1": round(u1, 3),
            "z": 0.0,
            "p_value": 1.0,
            "cliffs_delta": round(cliffs_d, 4),
            "effect": cliff_magnitude(abs(cliffs_d)),
        }

    diff = abs(u1 - mu_u)
    z = max(0.0, diff - 0.5) / sigma_u
    p_val = math.erfc(z / math.sqrt(2.0))

    return {
        "u1": round(u1, 3),
        "z": round(z, 4),
        "p_value": p_val,
        "cliffs_delta": round(cliffs_d, 4),
        "effect": cliff_magnitude(abs(cliffs_d)),
    }


def _betacf(a, b, x):
    """Continued fraction evaluation for regularized incomplete beta (Lentz's method)."""
    maxit = 200
    eps = 3.0e-12
    fpmin = 1.0e-300
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, maxit + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def _betainc(a, b, x):
    """Regularized incomplete beta function I_x(a, b)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(
        math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
        + a * math.log(x) + b * math.log(1.0 - x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def welch_ttest(x_base, x_prop):
    """Two-sided Welch's unequal-variance t-test using pure-stdlib incomplete beta."""
    n1 = len(x_base)
    n2 = len(x_prop)
    if n1 < 2 or n2 < 2:
        return {"t": 0.0, "df": 0.0, "p_value": 1.0}

    m1 = sum(x_base) / n1
    m2 = sum(x_prop) / n2
    v1 = sum((x - m1) ** 2 for x in x_base) / (n1 - 1)
    v2 = sum((x - m2) ** 2 for x in x_prop) / (n2 - 1)

    se_sq = (v1 / n1) + (v2 / n2)
    if se_sq <= 0.0:
        return {"t": 0.0, "df": float(n1 + n2 - 2), "p_value": 1.0}

    t_stat = (m1 - m2) / math.sqrt(se_sq)
    num = se_sq ** 2
    den = ((v1 / n1) ** 2) / (n1 - 1) + ((v2 / n2) ** 2) / (n2 - 1)
    df = (num / den) if den > 0.0 else float(n1 + n2 - 2)

    if t_stat == 0.0:
        p_val = 1.0
    else:
        x = df / (df + t_stat * t_stat)
        p_val = _betainc(0.5 * df, 0.5, x)
        p_val = max(0.0, min(1.0, p_val))

    return {"t": round(t_stat, 4), "df": round(df, 2), "p_value": p_val}


def fmt_p(p):
    if p < 1e-16:
        return "< 1e-16"
    if p < 0.001:
        return f"{p:.2e}"
    return f"{p:.4f}"


def sig_stars(p):
    if p < 0.001:
        return "***"
    if p < 0.01:
        return "**"
    if p < 0.05:
        return "*"
    return "ns"


def load_raw_samples(res_dir, kind):
    """Load batch_*_<kind>_raw.csv into {(suite, mode): dict_of_lists} + ordered suites."""
    pattern = os.path.join(res_dir, f"batch_*_{kind}_raw.csv")
    csv_files = sorted(glob.glob(pattern))
    if not csv_files:
        return None, []

    samples = defaultdict(lambda: {"ch": [], "post": [], "crypto": [], "wire": [], "total": []})
    suites = []
    for fpath in csv_files:
        with open(fpath, "r", newline="") as fp:
            reader = csv.DictReader(fp)
            for row in reader:
                suite = row["cipher_suite"]
                mode = row["mode"]
                if suite not in suites:
                    suites.append(suite)
                ch = float(row["ch_prep_ms"])
                post = float(row["post_sh_ms"])
                wire = float(row["wire_ms"])
                tot = float(row["total_ms"])

                d = samples[(suite, mode)]
                d["ch"].append(ch)
                d["post"].append(post)
                d["crypto"].append(ch + post)
                d["wire"].append(wire)
                d["total"].append(tot)
    return samples, suites


def print_sig_table(title, records):
    print("\n" + "═" * 136)
    print(f"  {title}")
    print("═" * 136)
    print(
        f"{'Key-Exchange Group':<31} | {'n':>5} | {'Base p50 (IQR)':<18} | {'Prop p50 (IQR)':<18} | "
        f"{'Delta (%)':<16} | {'MWU p-value':<11} | {'Welch p-val':<11} | {'Cliff d':<14} | {'Sig'}"
    )
    print("-" * 136)
    for rec in records:
        sb = rec["base_stats"]
        sp = rec["prop_stats"]
        mwu = rec["mann_whitney_u"]
        wt = rec["welch_ttest"]
        b_str = f"{sb['p50']:.3f} ({sb['iqr']:.3f})"
        p_str = f"{sp['p50']:.3f} ({sp['iqr']:.3f})"
        delta_ms = sb["p50"] - sp["p50"]
        pct = (delta_ms / sb["p50"] * 100.0) if sb["p50"] > 0 else 0.0
        d_str = f"{delta_ms:+.3f} ({pct:+.1f}%)"
        cliff_str = f"{mwu['cliffs_delta']:+.2f} ({mwu['effect'][:3]})"
        print(
            f"{rec['cipher_suite']:<31} | {sb['n']:>5} | {b_str:<18} | {p_str:<18} | "
            f"{d_str:<16} | {fmt_p(mwu['p_value']):<11} | {fmt_p(wt['p_value']):<11} | "
            f"{cliff_str:<14} | {sig_stars(mwu['p_value'])}"
        )
    print("═" * 136)


def print_dispersion_table(title, records):
    print("\n" + "═" * 126)
    print(f"  {title}")
    print("═" * 126)
    print(
        f"{'Key-Exchange Group':<31} | {'Metric':<11} | {'p50':>8} | {'Mean ± SD':<17} | "
        f"{'IQR':>8} | {'p95':>8} | {'p99':>8} | {'CV%':>6} | {'p99/p50'}"
    )
    print("-" * 126)
    for rec in records:
        for label, s in (("ClientCryp", rec["prop_crypto"]), ("E2E Total", rec["prop_total"])):
            msd = f"{s['mean']:.3f} ± {s['sd']:.3f}"
            print(
                f"{rec['cipher_suite'] if label == 'ClientCryp' else '':<31} | {label:<11} | "
                f"{s['p50']:>8.3f} | {msd:<17} | {s['iqr']:>8.3f} | {s['p95']:>8.3f} | "
                f"{s['p99']:>8.3f} | {s['cv_pct']:>5.1f}% | {s['p99_p50_ratio']:>6.2f}x"
            )
        print("-" * 126)
    print("═" * 126)


def main():
    parser = argparse.ArgumentParser(
        description="Calculate Mann-Whitney U p-values, Welch t-test p-values, and Cliff's Delta from raw CSV batches."
    )
    parser.add_argument("dir", help="Results directory containing batch_*_baseline_raw.csv and batch_*_precomputed_raw.csv")
    parser.add_argument(
        "--proposed",
        choices=["parallel", "adaptive", "both"],
        default="both",
        help="Proposed mode from precomputed CSVs to test against Baseline Strict_Sequential (default: both)",
    )
    args = parser.parse_args()

    res_dir = args.dir
    base_samples, suites = load_raw_samples(res_dir, "baseline")
    prec_samples, prec_suites = load_raw_samples(res_dir, "precomputed")

    if not base_samples or not prec_samples:
        print(f"[!] Could not find both batch_*_baseline_raw.csv and batch_*_precomputed_raw.csv in '{res_dir}'.")
        sys.exit(1)

    for s in prec_suites:
        if s not in suites:
            suites.append(s)

    target_modes = (
        ["Strict_Parallel", "Adaptive_Switch"]
        if args.proposed == "both"
        else (["Strict_Parallel"] if args.proposed == "parallel" else ["Adaptive_Switch"])
    )

    summary_out = {"results_dir": res_dir, "comparisons": {}}

    for prop_mode in target_modes:
        crypto_rows = []
        total_rows = []
        disp_rows = []
        full_suite_data = {}

        for s in suites:
            b = base_samples.get((s, "Strict_Sequential"))
            p = prec_samples.get((s, prop_mode))
            if not (b and p):
                continue

            suite_entry = {}
            for dim in ("ch", "post", "crypto", "wire", "total"):
                sb = describe(b[dim])
                sp = describe(p[dim])
                mwu = mann_whitney_u(b[dim], p[dim])
                wt = welch_ttest(b[dim], p[dim])
                suite_entry[dim] = {
                    "baseline": sb,
                    "proposed": sp,
                    "mann_whitney_u": {k: (round(v, 18) if k == "p_value" else v) for k, v in mwu.items()},
                    "welch_ttest": {k: (round(v, 18) if k == "p_value" else v) for k, v in wt.items()},
                }

            full_suite_data[s] = suite_entry
            crypto_rows.append({
                "cipher_suite": s,
                "base_stats": suite_entry["crypto"]["baseline"],
                "prop_stats": suite_entry["crypto"]["proposed"],
                "mann_whitney_u": suite_entry["crypto"]["mann_whitney_u"],
                "welch_ttest": suite_entry["crypto"]["welch_ttest"],
            })
            total_rows.append({
                "cipher_suite": s,
                "base_stats": suite_entry["total"]["baseline"],
                "prop_stats": suite_entry["total"]["proposed"],
                "mann_whitney_u": suite_entry["total"]["mann_whitney_u"],
                "welch_ttest": suite_entry["total"]["welch_ttest"],
            })
            disp_rows.append({
                "cipher_suite": s,
                "prop_crypto": suite_entry["crypto"]["proposed"],
                "prop_total": suite_entry["total"]["proposed"],
            })

        if not crypto_rows:
            continue

        label_tag = f"Baseline Seq (No Precompute) vs. Precomputed {prop_mode}"
        print_sig_table(f"CLIENT CRYPTO CRITICAL PATH (Phase A + Phase B, ms): {label_tag}", crypto_rows)
        print_sig_table(f"END-TO-END TOTAL LATENCY (With Wire, ms): {label_tag}", total_rows)
        print_dispersion_table(f"PROPOSED DISPERSION & STABILITY METRICS ({prop_mode} + Precompute, ms)", disp_rows)
        summary_out["comparisons"][prop_mode] = full_suite_data

    out_json = os.path.join(res_dir, "pvalues_summary.json")
    with open(out_json, "w") as fp:
        json.dump(summary_out, fp, indent=2)
    print(f"\n[✔] Significance markers: *** p<0.001, ** p<0.01, * p<0.05, ns >=0.05 (positive Cliff d => Baseline slower)")
    print(f"[✔] Exported full p-value & dispersion JSON -> {out_json}\n")


if __name__ == "__main__":
    main()
