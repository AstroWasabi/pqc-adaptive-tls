#!/usr/bin/env python3
"""
analysis/plot_experiment_design.py
===========================================================================
Generates Figure 1: Interleaved Ablation Testbed & Data-Flow Diagram
matching the visual style of analysis/plot_protocol_structure.py.

Outputs:
  - docs/figures/fig_exp_fig1_testbed.{png,pdf}
  - docs/figures/fig_exp_fig2_blocked_vs_interleaved.{png,pdf}
  - docs/figures/fig_exp_fig3_analysis_pipeline.{png,pdf}

Usage:
  python3 analysis/plot_experiment_design.py --fig all
  python3 analysis/plot_experiment_design.py --fig 1
  python3 analysis/plot_experiment_design.py --fig 2 --out-dir docs/figures
  python3 analysis/plot_experiment_design.py --fig 3 --results-dir results/lan_wireless_interleaved
===========================================================================
"""

import argparse
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Patch, Rectangle

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)
import analyze_interleaved as ai


def add_box(ax, x, y, w, h, fc, ec="#111111", lw=1.1, r=0.14, z=2, ls="-"):
    p = FancyBboxPatch(
        (x, y), w, h,
        boxstyle=f"round,pad=0.0,rounding_size={r}",
        facecolor=fc, edgecolor=ec, linewidth=lw, linestyle=ls, zorder=z,
    )
    ax.add_patch(p)
    return p


def add_text_box(ax, cx, cy, text, fc, ec="#111111", lw=1.05, w=3.1, h=0.62,
                 fs=8.5, fw="normal", color="#111111", r=0.10, z=4, subtext=None,
                 sub_fs=7.0, sub_color="#374151"):
    add_box(ax, cx - w / 2, cy - h / 2, w, h, fc=fc, ec=ec, lw=lw, r=r, z=z)
    if subtext:
        ax.text(cx, cy + h * 0.14, text, ha="center", va="center",
                fontsize=fs, fontweight=fw, color=color, zorder=z + 1)
        ax.text(cx, cy - h * 0.21, subtext, ha="center", va="center",
                fontsize=sub_fs, color=sub_color, zorder=z + 1)
    else:
        ax.text(cx, cy, text, ha="center", va="center",
                fontsize=fs, fontweight=fw, color=color, zorder=z + 1)


def add_arrow(ax, x0, y0, x1, y1, color="#111111", lw=1.4, ls="-", head="->"):
    style = f"-|>,head_length=5.5,head_width=3.2" if head == "->" else "<|-|>,head_length=4.5,head_width=2.8"
    a = FancyArrowPatch(
        (x0, y0), (x1, y1),
        arrowstyle=style, color=color, linewidth=lw, linestyle=ls, zorder=5,
    )
    ax.add_patch(a)
    return a


def add_badge(ax, x, y, label, fc, ec="#111111", w=1.0, h=0.34, fs=7.4, color="#111111"):
    rect = Rectangle((x, y), w, h, facecolor=fc, edgecolor=ec, lw=0.95, zorder=6)
    ax.add_patch(rect)
    ax.text(x + w / 2, y + h / 2, label, ha="center", va="center",
            fontsize=fs, fontweight="bold", color=color, zorder=7)


def render_fig1_testbed(png_path, pdf_path):
    plt.rcParams.update({
        "font.family": "serif",
        "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
        "figure.facecolor": "#ffffff",
        "axes.facecolor": "#ffffff",
    })

    # Palette matched to plot_protocol_structure.py
    c_pool      = "#d8f3dc"
    c_pool_edge = "#1e8449"
    c_kex       = "#e5e7eb"
    c_sched     = "#f3e5f5"
    c_par       = "#e3f2fd"
    c_par_edge  = "#00629b"
    c_host      = "#f8fafc"
    c_lan       = "#eef2f6"
    c_warn      = "#fff3e0"
    c_warn_edge = "#c05621"

    fig, ax = plt.subplots(figsize=(12.2, 6.9))
    ax.set_xlim(0, 16.0)
    ax.set_ylim(0, 9.2)
    ax.axis("off")

    # ── Title ─────────────────────────────────────────────────────────────
    ax.text(8.0, 8.82,
            "Figure 1: Interleaved Ablation Testbed & Data-Flow Architecture",
            ha="center", va="center", fontsize=13.5, fontweight="bold", color="#111111")
    ax.text(8.0, 8.46,
            "Per-handshake server-pool toggling via two unmodified server processes (:4444 inline, :4445 pooled)",
            ha="center", va="center", fontsize=9.2, style="italic", color="#4b5563")

    # ── LEFT: Client Host Container ───────────────────────────────────────
    add_box(ax, 0.35, 1.55, 5.25, 6.50, fc=c_host, ec="#1f2937", lw=1.45, r=0.18, z=1)
    add_box(ax, 0.35, 7.38, 5.25, 0.67, fc="#1f2937", ec="#1f2937", lw=1.0, r=0.14, z=2)
    # Square off bottom edge of header bar
    ax.add_patch(Rectangle((0.35, 7.38), 5.25, 0.25, facecolor="#1f2937", edgecolor="none", zorder=2))
    ax.text(2.975, 7.79, "Client Host  (Fedora Workstation)",
            ha="center", va="center", fontsize=10.3, fontweight="bold", color="#ffffff", zorder=3)
    ax.text(2.975, 7.54, "Wired Gigabit Ethernet  •  bench_interleaved",
            ha="center", va="center", fontsize=7.6, color="#d1d5db", zorder=3)

    # Phase A group inside Client
    add_box(ax, 0.60, 5.10, 4.75, 2.02, fc="#ffffff", ec="#94a3b8", lw=0.95, ls="--", r=0.10, z=2)
    add_badge(ax, 0.72, 6.89, "PHASE A", fc="#b7e4c7", ec="#111111", w=1.05, h=0.29, fs=7.1)
    ax.text(1.90, 7.03, "Key-Share Prep & ClientHello Send (T_A)",
            ha="left", va="center", fontsize=7.5, fontweight="bold", color="#1f2937", zorder=3)

    add_text_box(ax, 2.975, 6.38, "Dual Ephemeral Key Pool  [client_pool = 1]",
                 fc=c_pool, ec=c_pool_edge, lw=1.2, w=4.35, h=0.62,
                 fs=8.1, fw="bold", color=c_pool_edge,
                 subtext="Pre-computed EC + PQC KEM share  •  O(1) ring pop")
    add_text_box(ax, 2.975, 5.56, "Inline Keygen  [client_pool = 0]",
                 fc=c_kex, ec="#111111", lw=1.0, w=4.35, h=0.62,
                 fs=8.1, fw="bold", color="#111111",
                 subtext="On-demand EC keygen + PQC KEM keygen")

    # Port selector strip
    add_text_box(ax, 2.975, 4.50, "Per-Handshake Port Router (randomized each round)",
                 fc=c_warn, ec=c_warn_edge, lw=1.1, w=4.75, h=0.62,
                 fs=7.9, fw="bold", color="#7c2d12",
                 subtext="server_pool = 0  →  :4444     |     server_pool = 1  →  :4445",
                 sub_fs=7.1, sub_color="#7c2d12")

    # Phase B group inside Client
    add_box(ax, 0.60, 1.78, 4.75, 2.25, fc="#ffffff", ec="#94a3b8", lw=0.95, ls="--", r=0.10, z=2)
    add_badge(ax, 0.72, 3.80, "PHASE B", fc=c_par, ec=c_par_edge, w=1.05, h=0.29, fs=7.1, color=c_par_edge)
    ax.text(1.90, 3.94, "Interactive Secret Derivation (T_B)",
            ha="left", va="center", fontsize=7.5, fontweight="bold", color="#1f2937", zorder=3)

    add_text_box(ax, 1.78, 3.16, "Sequential",
                 fc=c_kex, ec="#111111", lw=1.0, w=2.05, h=0.66,
                 fs=8.0, fw="bold", subtext="ECDH → KEM Decaps", sub_fs=6.8)
    add_text_box(ax, 4.17, 3.16, "Parallel / Adaptive",
                 fc=c_par, ec=c_par_edge, lw=1.15, w=2.12, h=0.66,
                 fs=7.9, fw="bold", color=c_par_edge,
                 subtext="Core 0 || Core 1 (pinned)", sub_fs=6.7, sub_color=c_par_edge)

    add_text_box(ax, 2.975, 2.26, "HKDF-SHA256 Combiner  +  HMAC Verify",
                 fc=c_sched, ec="#6a1b9a", lw=1.05, w=4.35, h=0.56,
                 fs=7.9, fw="bold", color="#4a148c",
                 subtext="Zeroizes ephemeral secrets immediately after use",
                 sub_fs=6.8, sub_color="#4b5563")

    # Small vertical connector inside client
    add_arrow(ax, 2.975, 5.10, 2.975, 4.82, color="#475569", lw=1.2)
    add_arrow(ax, 2.975, 2.83, 2.975, 2.55, color="#475569", lw=1.1)

    # ── MIDDLE: Laboratory LAN & Message Flights ──────────────────────────
    add_box(ax, 6.20, 2.15, 3.60, 5.40, fc=c_lan, ec="#64748b", lw=1.2, ls="--", r=0.18, z=1)
    ax.text(8.00, 7.26, "Laboratory LAN", ha="center", va="center",
            fontsize=10.2, fontweight="bold", color="#1e293b", zorder=3)
    ax.text(8.00, 6.95, "Direct IPv4  •  TCP_NODELAY  •  No Overlay",
            ha="center", va="center", fontsize=7.2, color="#475569", zorder=3)

    # Flight arrows spanning Client <-> Server
    # 1. ClientHello (inline or pooled)
    ax.text(8.00, 6.50, "1. ClientHello", ha="center", va="center",
            fontsize=8.6, fontweight="bold", color="#111111", zorder=6)
    ax.text(8.00, 6.27, "EC pk + PQC KEM pk", ha="center", va="center",
            fontsize=7.2, color="#374151", zorder=6)
    add_arrow(ax, 5.62, 6.02, 10.38, 6.02, color="#111111", lw=1.55)
    ax.text(8.00, 5.82, "→ port :4444 (server_pool = 0)", ha="center", va="center",
            fontsize=6.9, color="#374151", zorder=6)

    # Clean orthogonal elbow for pooled ClientHello (no crossing over ServerHello)
    ax.plot([5.62, 10.05, 10.05], [5.30, 5.30, 3.62], color=c_pool_edge, lw=1.55, zorder=5)
    add_arrow(ax, 10.05, 3.62, 10.38, 3.62, color=c_pool_edge, lw=1.55)
    ax.text(7.88, 5.44, "→ port :4445 (server_pool = 1)", ha="center", va="center",
            fontsize=6.9, fontweight="bold", color=c_pool_edge, zorder=6,
            bbox=dict(boxstyle="round,pad=0.14", fc=c_lan, ec="none"))

    # 2. ServerHello
    add_arrow(ax, 10.38, 4.22, 5.62, 4.22, color="#111111", lw=1.55)
    ax.text(8.00, 4.44, "2. ServerHello", ha="center", va="center",
            fontsize=8.5, fontweight="bold", color="#111111", zorder=6,
            bbox=dict(boxstyle="round,pad=0.10", fc=c_lan, ec="none"))
    ax.text(8.00, 4.00, "Server EC pk + PQC KEM ct", ha="center", va="center",
            fontsize=7.1, color="#374151", zorder=6)

    # 3. ServerFinished
    add_arrow(ax, 10.38, 3.16, 5.62, 3.16, color="#111111", lw=1.45)
    ax.text(8.00, 3.36, "3. ServerFinished", ha="center", va="center",
            fontsize=8.5, fontweight="bold", color="#111111", zorder=6)
    ax.text(8.00, 2.95, "32-B HMAC-SHA256 tag", ha="center", va="center",
            fontsize=7.1, color="#374151", zorder=6)

    # Timing residual note inside LAN box
    add_box(ax, 6.45, 2.31, 3.10, 0.44, fc="#ffffff", ec="#94a3b8", lw=0.85, r=0.08, z=3)
    ax.text(8.00, 2.53, "T_srv+net = T_total − T_A − T_B",
            ha="center", va="center", fontsize=7.6, fontweight="bold", color="#1e293b", zorder=4)

    # ── RIGHT: Server Host Container ──────────────────────────────────────
    add_box(ax, 10.40, 1.55, 5.25, 6.50, fc=c_host, ec="#1f2937", lw=1.45, r=0.18, z=1)
    add_box(ax, 10.40, 7.38, 5.25, 0.67, fc="#1f2937", ec="#1f2937", lw=1.0, r=0.14, z=2)
    ax.add_patch(Rectangle((10.40, 7.38), 5.25, 0.25, facecolor="#1f2937", edgecolor="none", zorder=2))
    ax.text(13.025, 7.79, "Server Host  (Arch Laptop)",
            ha="center", va="center", fontsize=10.3, fontweight="bold", color="#ffffff", zorder=3)
    ax.text(13.025, 7.54, "Wi-Fi / LAN  •  start_dual_servers.sh (2 processes)",
            ha="center", va="center", fontsize=7.5, color="#d1d5db", zorder=3)

    # Server Process 1 (:4444 inline)
    add_box(ax, 10.65, 4.78, 4.75, 2.34, fc="#ffffff", ec="#475569", lw=1.15, r=0.12, z=2)
    add_badge(ax, 10.78, 6.88, "PORT :4444", fc=c_kex, ec="#111111", w=1.22, h=0.29, fs=7.1)
    ax.text(12.12, 7.02, "./server  (inline keygen)",
            ha="left", va="center", fontsize=7.8, fontweight="bold", color="#111111", zorder=3)

    add_text_box(ax, 13.025, 6.32, "Inline Classical EC Keygen",
                 fc=c_kex, ec="#111111", lw=1.0, w=4.32, h=0.60,
                 fs=8.0, fw="bold", subtext="Fresh EC keypair generated per handshake")
    add_text_box(ax, 13.025, 5.42, "PQC KEM Encaps  +  HKDF / HMAC",
                 fc=c_sched, ec="#6a1b9a", lw=1.0, w=4.32, h=0.62,
                 fs=7.9, fw="bold", color="#4a148c",
                 subtext="Shared server crypto path (no code change)")

    # Server Process 2 (:4445 pooled)
    add_box(ax, 10.65, 1.85, 4.75, 2.55, fc="#ffffff", ec=c_pool_edge, lw=1.25, r=0.12, z=2)
    add_badge(ax, 10.78, 4.16, "PORT :4445", fc="#b7e4c7", ec=c_pool_edge, w=1.22, h=0.29, fs=7.1, color="#145a32")
    ax.text(12.12, 4.30, "./server --precompute",
            ha="left", va="center", fontsize=7.8, fontweight="bold", color="#145a32", zorder=3)

    add_text_box(ax, 13.025, 3.55, "Idle-Window Classical EC Pool",
                 fc=c_pool, ec=c_pool_edge, lw=1.2, w=4.32, h=0.76,
                 fs=8.0, fw="bold", color=c_pool_edge,
                 subtext="Pre-computed EC shares  •  500 ms idle refill\n(default capacity 1,024/suite)")
    add_text_box(ax, 13.025, 2.48, "PQC KEM Encaps  +  HKDF / HMAC",
                 fc=c_sched, ec="#6a1b9a", lw=1.0, w=4.32, h=0.62,
                 fs=7.9, fw="bold", color="#4a148c",
                 subtext="Identical code path to :4444 (only EC keygen differs)")

    # Note between server processes
    ax.text(13.025, 4.59, "Shared CPU  •  --control-no-pool validates zero two-port bias",
            ha="center", va="center", fontsize=6.6, style="italic", color="#475569", zorder=4)

    # ── BOTTOM: Compact Arm-Matrix Legend Bar ─────────────────────────────
    add_box(ax, 0.35, 0.25, 15.30, 1.02, fc="#f8fafc", ec="#cbd5e1", lw=1.0, r=0.10, z=1)
    ax.text(8.00, 1.02, "Default Interleaved Arms  (8 arms shuffled per round  •  batch_XX_interleaved_raw.csv)",
            ha="center", va="center", fontsize=8.0, fontweight="bold", color="#1e293b", zorder=3)

    legend_items = [
        ("base / null",     c_kex,   "#111111", "SEQ, cli=0, srv=:4444"),
        ("par",             c_par,   c_par_edge,"PAR, cli=0, srv=:4444"),
        ("seqpool",         c_pool,  c_pool_edge,"SEQ, cli=1, srv=:4444"),
        ("parpool",         c_pool,  c_pool_edge,"PAR, cli=1, srv=:4444"),
        ("srvpool",         c_warn,  c_warn_edge,"SEQ, cli=0, srv=:4445"),
        ("full_par / ada",  "#d1fae5", "#047857","PAR/ADA, cli=1, srv=:4445"),
    ]
    xs = [1.65, 3.95, 6.20, 8.60, 11.00, 13.70]
    for (name, fc, ec, desc), cx in zip(legend_items, xs):
        w_item = 2.08 if name != "full_par / ada" else 2.55
        add_box(ax, cx - w_item / 2, 0.40, w_item, 0.44, fc=fc, ec=ec, lw=0.95, r=0.07, z=3)
        ax.text(cx, 0.69, name, ha="center", va="center", fontsize=7.2, fontweight="bold", color="#111111", zorder=4)
        ax.text(cx, 0.50, desc, ha="center", va="center", fontsize=6.2, color="#374151", zorder=4)

    plt.tight_layout(pad=0.3)
    if png_path:
        fig.savefig(png_path, dpi=300, bbox_inches="tight")
        print(f"[✔] Saved PNG -> {png_path}")
    if pdf_path:
        fig.savefig(pdf_path, bbox_inches="tight")
        print(f"[✔] Saved PDF -> {pdf_path}")
    plt.close(fig)


def render_fig2_design_comparison(png_path, pdf_path):
    plt.rcParams.update({
        "font.family": "serif",
        "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
        "figure.facecolor": "#ffffff",
        "axes.facecolor": "#ffffff",
    })

    # Palette matched to Figure 1 & plot_protocol_structure.py
    c_base_fc, c_base_ec = "#e5e7eb", "#374151"
    c_null_fc, c_null_ec = "#cbd5e1", "#1e293b"
    c_par_fc,  c_par_ec  = "#e3f2fd", "#00629b"
    c_pool_fc, c_pool_ec = "#d8f3dc", "#1e8449"
    c_srv_fc,  c_srv_ec  = "#fff3e0", "#c05621"
    c_full_fc, c_full_ec = "#a7f3d0", "#047857"

    # Simulated drifting latency curve (ILLUSTRATION ONLY — not measured data)
    t = np.linspace(0, 100, 600)
    drift = (
        0.72 * np.cos(np.pi * t / 100.0)
        + 0.24 * np.sin(2 * np.pi * t / 29.0 + 0.3)
        + 0.12 * np.sin(2 * np.pi * t / 12.0 - 0.7)
    )

    fig, (ax1, ax2) = plt.subplots(
        2, 1, figsize=(11.4, 6.7), sharex=True,
        gridspec_kw={"height_ratios": [1.0, 1.15], "hspace": 0.34},
    )

    fig.suptitle(
        "Figure 2: Old Blocked Design vs. New Interleaved Design",
        fontsize=13.5, fontweight="bold", color="#111111", y=0.985,
    )
    fig.text(
        0.5, 0.937,
        "Illustrative schematic with simulated ambient latency drift (not measured data)",
        ha="center", va="center", fontsize=9.0, style="italic", color="#4b5563",
    )

    # ── Panel (a): Old Blocked Design ─────────────────────────────────────
    ax1.axvspan(0, 50, color="#fee2e2", alpha=0.45, zorder=0)
    ax1.axvspan(50, 100, color="#dcfce7", alpha=0.45, zorder=0)
    ax1.plot(t, drift, color="#475569", lw=1.8, zorder=2, label="Simulated network/host drift")
    ax1.axhline(0.0, color="#94a3b8", lw=0.9, ls="--", zorder=1)

    m_base = float(np.mean(drift[t < 50]))
    m_pool = float(np.mean(drift[t >= 50]))
    ax1.hlines(m_base, 2, 48, colors="#b91c1c", lw=2.3, ls="-", zorder=3)
    ax1.hlines(m_pool, 52, 98, colors="#15803d", lw=2.3, ls="-", zorder=3)

    # Block timeline bar at bottom of ax1
    bar_y, bar_h = -1.78, 0.42
    ax1.add_patch(Rectangle((0, bar_y), 49.4, bar_h, facecolor="#fecaca", edgecolor="#991b1b", lw=1.0, zorder=3))
    ax1.text(24.7, bar_y + bar_h / 2, "Block 1:  All Baseline handshakes",
             ha="center", va="center", fontsize=8.3, fontweight="bold", color="#7f1d1d", zorder=4)
    ax1.add_patch(Rectangle((50.6, bar_y), 49.4, bar_h, facecolor="#bbf7d0", edgecolor="#166534", lw=1.0, zorder=3))
    ax1.text(75.3, bar_y + bar_h / 2, "Block 2:  All Pooled handshakes",
             ha="center", va="center", fontsize=8.3, fontweight="bold", color="#14532d", zorder=4)

    # Confound vertical double-arrow between block means
    ax1.annotate(
        "", xy=(50, m_pool), xytext=(50, m_base),
        arrowprops=dict(arrowstyle="<|-|>,head_width=0.28,head_length=0.4", color="#b91c1c", lw=1.6),
        zorder=5,
    )
    ax1.text(
        52.0, (m_base + m_pool) / 2 + 0.08,
        f"Drift bias = {m_pool - m_base:+.2f} ms\n(confounded with treatment!)",
        ha="left", va="center", fontsize=7.8, fontweight="bold", color="#991b1b",
        bbox=dict(boxstyle="round,pad=0.26", fc="#fef2f2", ec="#b91c1c", lw=0.85),
        zorder=6,
    )

    ax1.text(25, m_base + 0.36, f"Block 1 mean drift: {m_base:+.2f} ms",
             ha="center", va="bottom", fontsize=7.6, fontweight="bold", color="#991b1b")
    ax1.text(83, m_pool + 0.16, f"Block 2 mean drift: {m_pool:+.2f} ms",
             ha="center", va="bottom", fontsize=7.6, fontweight="bold", color="#166534",
             bbox=dict(boxstyle="round,pad=0.14", fc="#ecfdf5", ec="none"))

    ax1.set_title("(a) Old Design — Separate Contiguous Blocks (Drift Confounded)",
                  loc="left", fontsize=10.3, fontweight="bold", color="#111111", pad=7)
    ax1.set_ylabel("Ambient Drift\n(ms, illustrative)", fontsize=8.8, fontweight="bold")
    ax1.set_ylim(-1.95, 1.48)
    ax1.set_yticks([-1.0, -0.5, 0.0, 0.5, 1.0])
    ax1.grid(axis="y", color="#e2e8f0", ls=":", lw=0.7)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    # ── Panel (b): New Interleaved Design ─────────────────────────────────
    ax2.plot(t, drift, color="#475569", lw=1.8, zorder=2, label="Same drifting network/host curve")
    ax2.axhline(0.0, color="#94a3b8", lw=0.9, ls="--", zorder=1)

    arms = [
        ("base",     c_base_fc, c_base_ec, "B"),
        ("null",     c_null_fc, c_null_ec, "N"),
        ("par",      c_par_fc,  c_par_ec,  "P"),
        ("seqpool",  c_pool_fc, c_pool_ec, "S"),
        ("parpool",  c_pool_fc, c_pool_ec, "PP"),
        ("srvpool",  c_srv_fc,  c_srv_ec,  "SV"),
        ("full_par", c_full_fc, c_full_ec, "FP"),
        ("full_ada", c_full_fc, c_full_ec, "FA"),
    ]

    rng = np.random.default_rng(7)
    n_rounds = 8
    round_w = 100.0 / n_rounds
    slot_w = (round_w - 0.8) / len(arms)
    strip_y, strip_h = -1.82, 0.44

    base_samples, full_samples, null_samples = [], [], []
    for r in range(n_rounds):
        x0 = r * round_w + 0.4
        if r > 0:
            ax2.axvline(r * round_w, color="#cbd5e1", lw=0.85, ls="-", zorder=0)
        ax2.text(r * round_w + round_w / 2, strip_y + strip_h + 0.08, f"R{r + 1}",
                 ha="center", va="bottom", fontsize=7.6, fontweight="bold", color="#334155")
        perm = rng.permutation(len(arms))
        for pos, idx in enumerate(perm):
            name, fc, ec, short = arms[idx]
            sx = x0 + pos * slot_w
            cx = sx + slot_w / 2
            ax2.add_patch(Rectangle((sx, strip_y), slot_w - 0.08, strip_h,
                                    facecolor=fc, edgecolor=ec, lw=0.65, zorder=3))
            ax2.text(cx - 0.04, strip_y + strip_h / 2, short,
                     ha="center", va="center", fontsize=5.1, fontweight="bold",
                     color="#111111", zorder=4)
            y_val = float(np.interp(cx, t, drift))
            if name == "base":
                base_samples.append((cx, y_val))
            elif name == "full_par":
                full_samples.append((cx, y_val))
            elif name == "null":
                null_samples.append((cx, y_val))

    # Plot dots on the drift curve for base & full_par to show equal time coverage
    bx, by = zip(*base_samples)
    fx, fy = zip(*full_samples)
    ax2.scatter(bx, by, s=34, color="#475569", edgecolor="#111111", lw=0.7, zorder=5, label="base samples (spread across time)")
    ax2.scatter(fx, fy, s=34, color="#10b981", edgecolor="#064e3b", lw=0.7, zorder=5, label="full_par samples (same window)")

    mb = float(np.mean(by))
    mf = float(np.mean(fy))
    ax2.text(
        98.5, 1.72,
        f"Mean drift sampled (8 rounds shown):\n  base: {mb:+.2f} ms  |  full_par: {mf:+.2f} ms\n  Net bias = {mf - mb:+.2f} ms (cancels!)",
        ha="right", va="top", fontsize=7.6, fontweight="bold", color="#14532d",
        bbox=dict(boxstyle="round,pad=0.28", fc="#ecfdf5", ec="#059669", lw=0.9),
        zorder=6,
    )

    # Inset callout for null noise-floor control
    ax2.text(
        1.5, 1.72,
        "Noise-Floor Control (null ≡ base)\nIdentical code runs in every round;\nΔ(null − base) sets minimum detectable effect.",
        ha="left", va="top", fontsize=7.3, color="#1e293b",
        bbox=dict(boxstyle="round,pad=0.28", fc="#f1f5f9", ec="#475569", lw=0.85),
        zorder=6,
    )

    ax2.set_title("(b) New Design — Per-Round Shuffled Interleaving (Drift Cancels Across Arms)",
                  loc="left", fontsize=10.3, fontweight="bold", color="#111111", pad=7)
    ax2.set_ylabel("Ambient Drift\n(ms, illustrative)", fontsize=8.8, fontweight="bold")
    ax2.set_xlabel("Elapsed Experiment Time  (one batch = 200 shuffled rounds; 8 rounds shown)",
                   fontsize=9.1, fontweight="bold", labelpad=8)
    ax2.set_xlim(0, 100)
    ax2.set_ylim(-1.98, 1.88)
    ax2.set_yticks([-1.0, -0.5, 0.0, 0.5, 1.0])
    ax2.grid(axis="y", color="#e2e8f0", ls=":", lw=0.7)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    # Compact legend below panel (b)
    leg_handles = [
        Patch(facecolor=c_base_fc, edgecolor=c_base_ec, lw=0.8, label="B: base"),
        Patch(facecolor=c_null_fc, edgecolor=c_null_ec, lw=0.8, label="N: null (≡ base)"),
        Patch(facecolor=c_par_fc,  edgecolor=c_par_ec,  lw=0.8, label="P: par"),
        Patch(facecolor=c_pool_fc, edgecolor=c_pool_ec, lw=0.8, label="S: seqpool / PP: parpool"),
        Patch(facecolor=c_srv_fc,  edgecolor=c_srv_ec,  lw=0.8, label="SV: srvpool"),
        Patch(facecolor=c_full_fc, edgecolor=c_full_ec, lw=0.8, label="FP: full_par / FA: full_ada"),
    ]
    fig.legend(
        handles=leg_handles, loc="lower center", ncol=6,
        frameon=True, facecolor="#f8fafc", edgecolor="#cbd5e1",
        fontsize=7.3, handlelength=1.4, columnspacing=1.0,
        bbox_to_anchor=(0.5, 0.008),
    )

    fig.subplots_adjust(left=0.09, right=0.98, top=0.885, bottom=0.145)
    if png_path:
        fig.savefig(png_path, dpi=300, bbox_inches="tight")
        print(f"[✔] Saved PNG -> {png_path}")
    if pdf_path:
        fig.savefig(pdf_path, bbox_inches="tight")
        print(f"[✔] Saved PDF -> {pdf_path}")
    plt.close(fig)


def render_fig3_analysis_pipeline(results_dir, png_path, pdf_path):
    plt.rcParams.update({
        "font.family": "serif",
        "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
        "figure.facecolor": "#ffffff",
        "axes.facecolor": "#ffffff",
    })

    paths = ai.find_csvs([results_dir])
    if not paths:
        raise FileNotFoundError(f"No interleaved raw CSVs found in {results_dir}")
    data, order, _, n_rows = ai.load_rows(paths)
    ai._ORDER.update(order)
    res = ai.analyse(data, ["total"], seed=12345, resamples=10000)

    n_batches = len({b for c in data.values() for a in c.values() for b in a})
    n_arms = len({a for c in data.values() for a in c})
    rounds_per_batch = int(round(n_rows / (n_batches * n_arms * len(data)))) if n_batches and n_arms and data else 0

    fig = plt.figure(figsize=(12.4, 7.6))
    gs = fig.add_gridspec(2, 2, height_ratios=[0.78, 1.55], hspace=0.34, wspace=0.30,
                          left=0.145, right=0.975, top=0.895, bottom=0.115)

    fig.suptitle(
        "Figure 3: Batch-Level Statistical Pipeline & Empirical Noise-Floor Verification",
        fontsize=13.5, fontweight="bold", color="#111111", y=0.972,
    )
    fig.text(
        0.5, 0.928,
        f"Data: {os.path.basename(os.path.normpath(results_dir))}  •  {n_batches} batches × {rounds_per_batch} rounds × {n_arms} arms = {n_rows:,} measured handshakes",
        ha="center", va="center", fontsize=8.9, style="italic", color="#4b5563",
    )

    # ── Top Panel: 5-Stage Statistical Pipeline Flowchart ─────────────────
    ax_flow = fig.add_subplot(gs[0, :])
    ax_flow.set_xlim(0, 15.6)
    ax_flow.set_ylim(0, 2.55)
    ax_flow.axis("off")

    steps = [
        ("1. Raw Shuffled Rounds", f"{n_batches} batches × {rounds_per_batch} rounds\n× {n_arms} arms (per-hs CSV)", "#e5e7eb", "#374151"),
        ("2. Per-Batch Medians", "Med_{b,a} for b = 1..10\n(batch = indep. replicate)", "#e3f2fd", "#00629b"),
        ("3. Paired Contrasts", "Δ_b = Med_{b,arm} − Med_{b,base}\n(cancels drift per batch)", "#fff3e0", "#c05621"),
        ("4. Batch Inference", "95% t-CI & bootstrap CI;\n$2^{10}$ sign-flip $p$ + Holm", "#f3e5f5", "#6a1b9a"),
        ("5. Noise-Floor Gate", "$|\\bar{\\Delta}| > |\\overline{\\mathrm{null}}| + t_{\\mathrm{half}}$,\n$p_{\\mathrm{Holm}} < 0.05$, $0 \\notin \\mathrm{CI}$", "#d8f3dc", "#1e8449"),
    ]
    bw, bh, gap = 2.72, 1.56, 0.42
    x_start = 0.16
    y0 = 0.48
    for i, (title, body, fc, ec) in enumerate(steps):
        x = x_start + i * (bw + gap)
        add_box(ax_flow, x, y0, bw, bh, fc=fc, ec=ec, lw=1.2, r=0.14, z=2)
        ax_flow.text(x + bw / 2, y0 + bh * 0.72, title, ha="center", va="center",
                     fontsize=8.2, fontweight="bold", color="#111111", zorder=3)
        ax_flow.plot([x + 0.18, x + bw - 0.18], [y0 + bh * 0.52, y0 + bh * 0.52],
                     color=ec, lw=0.7, alpha=0.55, zorder=3)
        ax_flow.text(x + bw / 2, y0 + bh * 0.27, body, ha="center", va="center",
                     fontsize=6.9, color="#1f2937", zorder=3)
        if i < len(steps) - 1:
            add_arrow(ax_flow, x + bw + 0.04, y0 + bh / 2, x + bw + gap - 0.04, y0 + bh / 2,
                      color="#334155", lw=1.5)

    ax_flow.text(0.16, 2.26, "Batch-Level Inference Workflow (eliminates pseudo-replication of serially correlated handshakes)",
                 ha="left", va="center", fontsize=8.8, fontweight="bold", color="#1e293b")

    # ── Bottom Subplots: 10-Batch Paired Differences vs Noise Floor ───────
    panels = [
        (
            gs[1, 0],
            "(a) Standardized ML-KEM Hybrids  (End-to-End Δ_b, ms)",
            [
                ("Hybrid: X25519 + ML-KEM-768", "X25519 +\nML-KEM-768"),
                ("Hybrid: SecP256r1 + ML-KEM-768", "SecP256r1 +\nML-KEM-768"),
                ("Hybrid: SecP384r1 + ML-KEM-1024", "SecP384r1 +\nML-KEM-1024"),
            ],
            (-2.05, 0.55),
        ),
        (
            gs[1, 1],
            "(b) Conservative Level-5 Fallbacks  (End-to-End Δ_b, ms)",
            [
                ("Hybrid: SecP384r1 + FrodoKEM-1344", "SecP384r1 +\nFrodoKEM-1344"),
                ("Hybrid: SecP384r1 + BIKE-L5", "SecP384r1 +\nBIKE-L5"),
            ],
            (-3.75, 0.72),
        ),
    ]

    rng = np.random.default_rng(2026)

    for slot, title, combos, xlim in panels:
        ax = fig.add_subplot(slot)
        y_positions = np.arange(len(combos))[::-1].astype(float)

        ax.axvline(0.0, color="#64748b", lw=1.0, ls="--", zorder=1)

        for yi, (key, label) in zip(y_positions, combos):
            dc = data[key]
            r_tot = res[key]["vs_base"]["total"]
            nf = res[key]["noise_floor"]["total"]
            floor = nf["floor_abs_ms"]

            # Shaded empirical noise-floor band centered at 0 for this suite row
            ax.add_patch(Rectangle(
                (-floor, yi - 0.36), 2 * floor, 0.72,
                facecolor="#cbd5e1", edgecolor="#94a3b8", lw=0.75, alpha=0.55, zorder=1,
            ))

            # Per-batch paired median differences
            _, null_ser = ai.contrast_series(dc, {"null": 1, "base": -1}, "total")
            _, full_ser = ai.contrast_series(dc, {"full_ada": 1, "base": -1}, "total")

            # Individual batch dots
            j_null = rng.uniform(-0.14, 0.14, size=len(null_ser))
            j_full = rng.uniform(-0.14, 0.14, size=len(full_ser))
            ax.scatter(null_ser, yi + j_null, s=26, color="#64748b", alpha=0.75,
                       edgecolor="#1e293b", lw=0.45, zorder=3,
                       label="null − base (10 batches)" if (yi == y_positions[0] and slot == gs[1, 0]) else None)
            ax.scatter(full_ser, yi + j_full, s=30, color="#27ae60", alpha=0.80,
                       edgecolor="#145a32", lw=0.45, zorder=4,
                       label="full_ada − base (10 batches)" if (yi == y_positions[0] and slot == gs[1, 0]) else None)

            # Batch mean diamond + 95% t-CI
            st_full = next(row for row in r_tot if row["arm"] == "full_ada")
            st_null = next(row for row in r_tot if row["arm"] == "null")

            ax.errorbar(
                st_null["mean"], yi,
                xerr=[[st_null["mean"] - st_null["t_lo"]], [st_null["t_hi"] - st_null["mean"]]],
                fmt="D", ms=5.5, color="#334155", ecolor="#334155", elinewidth=1.4, capsize=3.5, zorder=5,
                label="Mean ± 95% t-CI (null)" if (yi == y_positions[0] and slot == gs[1, 0]) else None,
            )
            ax.errorbar(
                st_full["mean"], yi,
                xerr=[[st_full["mean"] - st_full["t_lo"]], [st_full["t_hi"] - st_full["mean"]]],
                fmt="D", ms=6.2, color="#145a32", ecolor="#145a32", elinewidth=1.8, capsize=4.0, zorder=6,
                label="Mean ± 95% t-CI (full_ada)" if (yi == y_positions[0] and slot == gs[1, 0]) else None,
            )

            # Annotate exact mean & rel% clearly above the cluster
            ax.text(
                st_full["mean"], yi + 0.28,
                f"{st_full['mean']:+.2f} ms ({st_full['rel_pct']:+.1f}%)\np_Holm = {st_full['p_holm']:.3f}",
                ha="center", va="bottom", fontsize=7.0, fontweight="bold", color="#145a32",
                bbox=dict(boxstyle="round,pad=0.16", fc="#ecfdf5", ec="#1e8449", lw=0.65),
                zorder=7,
            )
            ax.text(
                0.0, yi - 0.38,
                f"±{floor:.2f} ms floor",
                ha="center", va="top", fontsize=6.4, color="#475569", zorder=5,
            )

        ax.set_yticks(y_positions)
        ax.set_yticklabels([lbl for _, lbl in combos], fontsize=8.3, fontweight="bold")
        ax.set_ylim(-0.62, len(combos) - 0.30)
        ax.set_xlim(*xlim)
        ax.set_xlabel("Paired Batch Median Difference, Δ_b = arm − base (ms; negative = faster)",
                      fontsize=8.2, fontweight="bold", labelpad=6)
        ax.set_title(title, loc="left", fontsize=9.8, fontweight="bold", color="#111111", pad=8)
        ax.grid(axis="x", color="#e2e8f0", ls=":", lw=0.75)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    # Global legend
    handles, labels = [], []
    for ax in fig.axes[1:]:
        h, l = ax.get_legend_handles_labels()
        handles.extend(h)
        labels.extend(l)
    handles.append(Patch(facecolor="#cbd5e1", edgecolor="#94a3b8", lw=0.75, alpha=0.6,
                         label="Empirical noise-floor band ($\\pm[|\\overline{\\mathrm{null}}| + t_{\\mathrm{half}}]$)"))
    labels.append("Empirical noise-floor band ($\\pm[|\\overline{\\mathrm{null}}| + t_{\\mathrm{half}}]$)")

    fig.legend(
        handles, labels, loc="lower center", ncol=5,
        frameon=True, facecolor="#f8fafc", edgecolor="#cbd5e1",
        fontsize=7.3, handlelength=1.4, columnspacing=1.1,
        bbox_to_anchor=(0.5, 0.012),
    )

    if png_path:
        fig.savefig(png_path, dpi=300, bbox_inches="tight")
        print(f"[✔] Saved PNG -> {png_path}")
    if pdf_path:
        fig.savefig(pdf_path, bbox_inches="tight")
        print(f"[✔] Saved PDF -> {pdf_path}")
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description="Generate experiment-design diagrams.")
    parser.add_argument("--fig", choices=["1", "2", "3", "all"], default="all",
                        help="Which figure(s) to generate (default: all)")
    parser.add_argument("--results-dir", default="results/lan_wireless_interleaved",
                        help="Interleaved results directory for Figure 3")
    parser.add_argument("--out-dir", default="docs/figures", help="Output directory")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    if args.fig in ("1", "all"):
        render_fig1_testbed(
            png_path=os.path.join(args.out_dir, "fig_exp_fig1_testbed.png"),
            pdf_path=os.path.join(args.out_dir, "fig_exp_fig1_testbed.pdf"),
        )
    if args.fig in ("2", "all"):
        render_fig2_design_comparison(
            png_path=os.path.join(args.out_dir, "fig_exp_fig2_blocked_vs_interleaved.png"),
            pdf_path=os.path.join(args.out_dir, "fig_exp_fig2_blocked_vs_interleaved.pdf"),
        )
    if args.fig in ("3", "all"):
        render_fig3_analysis_pipeline(
            results_dir=args.results_dir,
            png_path=os.path.join(args.out_dir, "fig_exp_fig3_analysis_pipeline.png"),
            pdf_path=os.path.join(args.out_dir, "fig_exp_fig3_analysis_pipeline.pdf"),
        )


if __name__ == "__main__":
    main()
