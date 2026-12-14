#!/usr/bin/env python3
"""
analysis/compare_3way.py
═══════════════════════════════════════════════════════════════════════════
3-Way Performance Comparison for Hybrid PQC TLS 1.3 Key Exchange:
  1. Sequential (No Precompute)  -> baseline / Strict_Sequential
  2. Parallel (No Precompute)    -> baseline / Strict_Parallel
  3. Parallel + Precompute       -> precomputed / Strict_Parallel

Works on either:
  - A batch results directory (e.g., results/ec2_to_fedora/)
  - c_dispatch/ (or current directory) containing e2e_results_baseline.json
    and e2e_results_precomputed.json

Usage:
  python3 analysis/compare_3way.py [DIR] [--plot]
═══════════════════════════════════════════════════════════════════════════
"""

import argparse
import json
import os
import sys


def load_json_map(path):
    """Load JSON list into a {(cipher_suite, mode): entry} dict and ordered suite list."""
    with open(path, "r") as fp:
        entries = json.load(fp)
    mapping = {}
    suites = []
    for e in entries:
        suite = e["cipher_suite"]
        mode = e["mode"]
        if suite not in suites:
            suites.append(suite)
        mapping[(suite, mode)] = e
    return mapping, suites


def resolve_target_dir(arg_dir):
    """Resolve directory containing e2e_results_baseline.json and e2e_results_precomputed.json."""
    if arg_dir:
        return arg_dir
    for candidate in [".", "c_dispatch"]:
        b_path = os.path.join(candidate, "e2e_results_baseline.json")
        p_path = os.path.join(candidate, "e2e_results_precomputed.json")
        if os.path.exists(b_path) and os.path.exists(p_path):
            return candidate
    return "."


def pct_cut(base_val, new_val):
    if base_val <= 0:
        return 0.0
    return ((base_val - new_val) / base_val) * 100.0


def generate_plot(rows, out_dir):
    """Lazily import matplotlib and render a 2-panel 3-way comparison chart."""
    try:
        import numpy as np
        import matplotlib.pyplot as plt
    except ImportError as exc:
        print(f"[!] Cannot generate plot (--plot requested, but matplotlib/numpy unavailable): {exc}")
        return

    plt.rcParams["font.sans-serif"] = ["DejaVu Sans", "Arial", "Helvetica"]
    plt.rcParams["axes.edgecolor"] = "#333333"
    plt.rcParams["axes.linewidth"] = 0.8
    plt.rcParams["grid.color"] = "#e0e0e0"
    plt.rcParams["grid.linestyle"] = "--"
    plt.rcParams["grid.alpha"] = 0.7

    labels = [
        r["cipher_suite"].replace("Hybrid: ", "").replace(" + ", " +\n")
        for r in rows
    ]
    x = np.arange(len(labels)) * 1.15
    width = 0.25

    fig, axes = plt.subplots(1, 2, figsize=(15.0, 5.8), dpi=300)

    panels = [
        (
            axes[0],
            "Client Crypto Latency (Phase A + Phase B, p50)",
            [r["seq"]["crypto_p50_ms"] for r in rows],
            [r["par_nocomp"]["crypto_p50_ms"] for r in rows],
            [r["par_precomp"]["crypto_p50_ms"] for r in rows],
        ),
        (
            axes[1],
            "End-to-End Total Latency (With Wire, p50)",
            [r["seq"]["total_p50_ms"] for r in rows],
            [r["par_nocomp"]["total_p50_ms"] for r in rows],
            [r["par_precomp"]["total_p50_ms"] for r in rows],
        ),
    ]

    for ax, title, v_seq, v_par, v_pre in panels:
        b1 = ax.bar(x - width, v_seq, width, label="1. Sequential (No Precompute)",
                    color="#d9534f", edgecolor="#2c3e50", linewidth=0.8)
        b2 = ax.bar(x, v_par, width, label="2. Parallel (No Precompute)",
                    color="#e67e22", edgecolor="#2c3e50", linewidth=0.8)
        b3 = ax.bar(x + width, v_pre, width, label="3. Parallel + Precompute",
                    color="#2b8a3e", edgecolor="#2c3e50", linewidth=0.8)

        max_val = max(v_seq + v_par + v_pre) if rows else 1.0
        ax.set_ylim(0, max_val * 1.26)

        for bars in (b1, b2, b3):
            for bar in bars:
                h = bar.get_height()
                ax.annotate(
                    f"{h:.2f}",
                    xy=(bar.get_x() + bar.get_width() / 2, h),
                    xytext=(0, 4),
                    textcoords="offset points",
                    ha="center",
                    va="bottom",
                    rotation=90,
                    fontsize=8.0,
                    fontweight="bold",
                )

        ax.set_title(title, fontsize=11.5, fontweight="bold", pad=10)
        ax.set_ylabel("Latency (ms)", fontsize=10, fontweight="bold")
        ax.set_xticks(x)
        ax.set_xticklabels(labels, fontsize=8.5)
        ax.grid(axis="y")
        ax.legend(loc="upper left", fontsize=8.5, frameon=True)

    plt.suptitle(
        "3-Way Comparison: Sequential vs. Parallel vs. Parallel + Precompute",
        fontsize=13,
        fontweight="bold",
        y=1.01,
    )
    plt.tight_layout(w_pad=2.5)
    out_png = os.path.join(out_dir, "fig_3way_seq_par_precomp.png")
    plt.savefig(out_png, dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"[✔] Saved 3-way comparison plot -> {out_png}")


def main():
    parser = argparse.ArgumentParser(
        description="Compare Sequential vs Parallel (No Precompute) vs Parallel + Precompute."
    )
    parser.add_argument(
        "dir",
        nargs="?",
        default=None,
        help="Directory containing e2e_results_baseline.json and e2e_results_precomputed.json",
    )
    parser.add_argument(
        "--plot",
        action="store_true",
        help="Generate fig_3way_seq_par_precomp.png (requires matplotlib & numpy)",
    )
    args = parser.parse_args()

    target_dir = resolve_target_dir(args.dir)
    base_path = os.path.join(target_dir, "e2e_results_baseline.json")
    prec_path = os.path.join(target_dir, "e2e_results_precomputed.json")

    if not os.path.exists(base_path) or not os.path.exists(prec_path):
        print(f"[!] Missing baseline/precomputed JSONs in '{target_dir}'.")
        print(f"    Expected: {base_path}")
        print(f"              {prec_path}")
        sys.exit(1)

    base_map, suites = load_json_map(base_path)
    prec_map, _ = load_json_map(prec_path)

    rows = []
    for s in suites:
        seq = base_map.get((s, "Strict_Sequential"))
        par_nc = base_map.get((s, "Strict_Parallel"))
        par_pc = prec_map.get((s, "Strict_Parallel"))
        if not (seq and par_nc and par_pc):
            continue

        seq_crypto = seq["ch_prep_p50_ms"] + seq["post_sh_p50_ms"]
        par_nc_crypto = par_nc["ch_prep_p50_ms"] + par_nc["post_sh_p50_ms"]
        par_pc_crypto = par_pc["ch_prep_p50_ms"] + par_pc["post_sh_p50_ms"]

        rows.append({
            "cipher_suite": s,
            "seq": {
                "ch_prep_p50_ms": seq["ch_prep_p50_ms"],
                "post_sh_p50_ms": seq["post_sh_p50_ms"],
                "crypto_p50_ms": round(seq_crypto, 6),
                "total_p50_ms": seq["total_p50_ms"],
                "total_p99_ms": seq.get("total_p99_ms", 0.0),
            },
            "par_nocomp": {
                "ch_prep_p50_ms": par_nc["ch_prep_p50_ms"],
                "post_sh_p50_ms": par_nc["post_sh_p50_ms"],
                "crypto_p50_ms": round(par_nc_crypto, 6),
                "total_p50_ms": par_nc["total_p50_ms"],
                "total_p99_ms": par_nc.get("total_p99_ms", 0.0),
            },
            "par_precomp": {
                "ch_prep_p50_ms": par_pc["ch_prep_p50_ms"],
                "post_sh_p50_ms": par_pc["post_sh_p50_ms"],
                "crypto_p50_ms": round(par_pc_crypto, 6),
                "total_p50_ms": par_pc["total_p50_ms"],
                "total_p99_ms": par_pc.get("total_p99_ms", 0.0),
                "pool_hit_rate": par_pc.get("pool_hit_rate", 0.0),
            },
            "deltas_vs_seq": {
                "crypto_par_nocomp_pct": round(pct_cut(seq_crypto, par_nc_crypto), 2),
                "crypto_par_precomp_pct": round(pct_cut(seq_crypto, par_pc_crypto), 2),
                "total_par_nocomp_pct": round(pct_cut(seq["total_p50_ms"], par_nc["total_p50_ms"]), 2),
                "total_par_precomp_pct": round(pct_cut(seq["total_p50_ms"], par_pc["total_p50_ms"]), 2),
            },
        })

    if not rows:
        print(f"[!] No matching Strict_Sequential / Strict_Parallel entries found in '{target_dir}'.")
        sys.exit(1)

    print("\n" + "═" * 108)
    print(f"  TABLE 1: CLIENT CRYPTO CRITICAL PATH (Phase A + Phase B p50) [{target_dir}]")
    print("═" * 108)
    print(f"{'Key-Exchange Group':<34} | {'1. Sequential':<14} | {'2. Par (NoPre)':<15} | {'3. Par+Precomp':<15} | {'Par+Pre vs Seq'}")
    print("-" * 108)
    for r in rows:
        c1 = r["seq"]["crypto_p50_ms"]
        c2 = r["par_nocomp"]["crypto_p50_ms"]
        c3 = r["par_precomp"]["crypto_p50_ms"]
        pct = r["deltas_vs_seq"]["crypto_par_precomp_pct"]
        diff = c1 - c3
        print(
            f"{r['cipher_suite']:<34} | {c1:>9.4f} ms  | {c2:>10.4f} ms  | {c3:>10.4f} ms  | "
            f"{diff:+.4f} ms ({pct:+.1f}%)"
        )
        print(
            f"{'  (Phase A -> Phase B)':<34} | "
            f"{r['seq']['ch_prep_p50_ms']:.3f}->{r['seq']['post_sh_p50_ms']:.3f}  | "
            f"{r['par_nocomp']['ch_prep_p50_ms']:.3f}->{r['par_nocomp']['post_sh_p50_ms']:.3f}   | "
            f"{r['par_precomp']['ch_prep_p50_ms']:.3f}->{r['par_precomp']['post_sh_p50_ms']:.3f}   | "
            f"Hit: {r['par_precomp']['pool_hit_rate']:.1f}%"
        )
    print("═" * 108)

    print("\n" + "═" * 116)
    print(f"  TABLE 2: END-TO-END TOTAL LATENCY (With Wire, p50 / p99) [{target_dir}]")
    print("═" * 116)
    print(f"{'Key-Exchange Group':<34} | {'1. Seq p50 (p99)':<19} | {'2. Par-NoPre p50 (p99)':<22} | {'3. Par+Pre p50 (p99)':<22} | {'p50 Cut vs Seq'}")
    print("-" * 116)
    for r in rows:
        t1, p1 = r["seq"]["total_p50_ms"], r["seq"]["total_p99_ms"]
        t2, p2 = r["par_nocomp"]["total_p50_ms"], r["par_nocomp"]["total_p99_ms"]
        t3, p3 = r["par_precomp"]["total_p50_ms"], r["par_precomp"]["total_p99_ms"]
        pct = r["deltas_vs_seq"]["total_par_precomp_pct"]
        diff = t1 - t3
        s1 = f"{t1:.2f} ({p1:.2f}) ms"
        s2 = f"{t2:.2f} ({p2:.2f}) ms"
        s3 = f"{t3:.2f} ({p3:.2f}) ms"
        print(f"{r['cipher_suite']:<34} | {s1:<19} | {s2:<22} | {s3:<22} | {diff:+.2f} ms ({pct:+.1f}%)")
    print("═" * 116)

    out_json = os.path.join(target_dir, "comparison_3way.json")
    with open(out_json, "w") as fp:
        json.dump(rows, fp, indent=2)
    print(f"\n[✔] Exported 3-way comparison JSON -> {out_json}")

    if args.plot:
        generate_plot(rows, target_dir)


if __name__ == "__main__":
    main()
