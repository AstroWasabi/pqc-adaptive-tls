#!/usr/bin/env python3
"""
analysis/plot_protocol_structure.py
═══════════════════════════════════════════════════════════════════════════
Generates the Protocol Operation Structure Diagram (S1–S4) for the
Two-Phase Hybrid Post-Quantum TLS 1.3 Key-Exchange Architecture, modeled
after Eum et al. and tailored to c_dispatch/client.c & c_dispatch/server.c.

Outputs:
  - 300-DPI PNG (default: fig_protocol_structure.png)
  - Vector PDF  (default: fig_protocol_structure.pdf)

Usage:
  python3 analysis/plot_protocol_structure.py
  python3 analysis/plot_protocol_structure.py --png out.png --pdf out.pdf --no-caption
═══════════════════════════════════════════════════════════════════════════
"""

import argparse
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Patch, Rectangle


def add_stage_badge(ax, cx, cy, label, w=0.84, h=0.44):
    """Draw a sharp green stage badge (S1–S4)."""
    rect = Rectangle(
        (cx - w / 2.0, cy - h / 2.0),
        w,
        h,
        facecolor="#b7e4c7",
        edgecolor="#111111",
        linewidth=1.2,
        zorder=3,
    )
    ax.add_patch(rect)
    ax.text(
        cx,
        cy,
        label,
        ha="center",
        va="center",
        fontsize=10.5,
        fontweight="bold",
        color="#111111",
        zorder=4,
    )


def add_op_box(ax, cx, cy, text, facecolor, edgecolor="#111111", lw=1.15,
               w=3.05, h=0.44, fontsize=9.5, fontweight="normal", text_color="#111111"):
    """Draw a rounded operation box with pad=0.0 so adjacent boxes never collide."""
    box = FancyBboxPatch(
        (cx - w / 2.0, cy - h / 2.0),
        w,
        h,
        boxstyle="round,pad=0.0,rounding_size=0.11",
        facecolor=facecolor,
        edgecolor=edgecolor,
        linewidth=lw,
        zorder=3,
    )
    ax.add_patch(box)
    ax.text(
        cx,
        cy,
        text,
        ha="center",
        va="center",
        fontsize=fontsize,
        fontweight=fontweight,
        color=text_color,
        zorder=4,
    )


def add_flight_arrow(ax, x_start, x_end, y, top_label, bottom_label=None,
                     muted=False, top_lines=None):
    """Draw a horizontal protocol message arrow between Client and Server lifelines."""
    color = "#9e9e9e" if muted else "#111111"
    lw = 1.2 if muted else 1.5
    arrow = FancyArrowPatch(
        (x_start, y),
        (x_end, y),
        arrowstyle="-|>,head_length=6,head_width=3.5",
        color=color,
        linewidth=lw,
        zorder=2,
    )
    ax.add_patch(arrow)

    xm = (x_start + x_end) / 2.0
    if top_lines:
        for ty, ttxt in top_lines:
            ax.text(
                xm,
                ty,
                ttxt,
                ha="center",
                va="center",
                fontsize=9.2,
                color="#8e8e8e" if muted else color,
                zorder=4,
            )
    elif top_label:
        ax.text(
            xm,
            y + 0.18,
            top_label,
            ha="center",
            va="center",
            fontsize=10.2 if muted else 11.0,
            color="#8e8e8e" if muted else color,
            zorder=4,
        )

    if bottom_label:
        ax.text(
            xm,
            y - 0.23,
            bottom_label,
            ha="center",
            va="center",
            fontsize=8.6,
            color="#333333",
            zorder=4,
        )


def render_diagram(png_path, pdf_path, title=None, show_caption=True):
    plt.rcParams["font.family"] = "serif"
    plt.rcParams["font.serif"] = ["Times New Roman", "Times", "DejaVu Serif"]

    fig, ax = plt.subplots(figsize=(10.5, 8.0), dpi=300)
    fig.subplots_adjust(left=0.02, right=0.98, top=0.97 if not title else 0.92, bottom=0.03)

    ax.set_xlim(-6.3, 6.3)
    ax.set_ylim(0.25, 9.85)
    ax.set_aspect("equal")
    ax.axis("off")

    if title:
        fig.suptitle(title, fontsize=13.0, fontweight="bold", y=0.975)

    # Palette
    c_pool = "#d8f3dc"
    c_pool_edge = "#1b4332"
    c_kex = "#d0d4d9"
    c_sched = "#f2d5ea"

    # Client & Server Vertical Lifelines
    x_client = -2.05
    x_server = 2.05
    ax.plot([x_client, x_client], [1.25, 8.95], color="#111111", linewidth=1.8, zorder=2)
    ax.plot([x_server, x_server], [1.25, 8.95], color="#111111", linewidth=1.8, zorder=2)

    ax.text(x_client, 9.20, "Client", ha="center", va="center", fontsize=12.5, fontweight="bold", color="#111111")
    ax.text(x_server, 9.20, "Server", ha="center", va="center", fontsize=12.5, fontweight="bold", color="#111111")

    # Horizontal Protocol Arrows
    add_flight_arrow(
        ax, -2.02, 2.02, 7.85,
        top_label="ClientHello",
        bottom_label="key_share (Classical EC pk, PQC KEM pk)",
    )
    add_flight_arrow(
        ax, 2.02, -2.02, 6.30,
        top_label="ServerHello",
        bottom_label="key_share (Server EC pk, PQC KEM ct)",
    )
    add_flight_arrow(
        ax, 2.02, -2.02, 5.25,
        top_label=None,
        muted=True,
        top_lines=[(5.62, "{EncryptedExtensions}"), (5.39, "{Certificate, CertificateVerify}")],
    )
    add_flight_arrow(
        ax, 2.02, -2.02, 3.90,
        top_label="{ServerFinished}",
        bottom_label="{32-B HMAC Confirmation Tag}",
    )
    add_flight_arrow(
        ax, -2.02, 2.02, 1.80,
        top_label="{Finished}",
        muted=True,
    )

    # Stage Columns
    x_left = -4.25
    x_right = 4.25

    # S1 (Top-Left: Phase A Pre-ClientHello)
    add_stage_badge(ax, x_left, 9.25, "S1")
    ax.text(x_left, 8.83, "Phase A: Key Share Prep", ha="center", va="center",
            fontsize=9.6, fontweight="bold", color="#111111")
    add_op_box(ax, x_left, 8.38, "Dual Key Pool O(1) Pop",
               facecolor=c_pool, edgecolor=c_pool_edge, lw=1.25,
               fontsize=9.5, fontweight="bold", text_color=c_pool_edge)
    ax.text(x_left, 7.99, "— or Inline Baseline —", ha="center", va="center",
            fontsize=8.0, style="italic", color="#555555")
    add_op_box(ax, x_left, 7.60, "Classical EC Keygen", facecolor=c_kex, fontsize=9.5)
    add_op_box(ax, x_left, 7.06, "PQC KEM Keygen", facecolor=c_kex, fontsize=9.5)
    ax.text(x_left, 6.60, "Client Keygen (Classical+PQC)", ha="center", va="center",
            fontsize=9.2, color="#111111")

    # S2 (Upper-Right: Server Hybrid Encapsulation)
    add_stage_badge(ax, x_right, 8.15, "S2")
    add_op_box(ax, x_right, 7.52, "Classical ECDH (Pool / Inline)", facecolor=c_kex, fontsize=9.3)
    add_op_box(ax, x_right, 6.96, "PQC KEM Encaps", facecolor=c_kex, fontsize=9.5)
    ax.text(x_right, 6.48, "Hybrid Encaps (Classical+PQC)", ha="center", va="center",
            fontsize=9.2, color="#111111")

    # S3 (Lower-Right: Server Key Schedule & Confirmation)
    add_stage_badge(ax, x_right, 5.42, "S3")
    add_op_box(ax, x_right, 4.78, "HKDF-SHA256 Combiner", facecolor=c_sched, fontsize=9.5)
    add_op_box(ax, x_right, 4.22, "HMAC-SHA256 Confirm Tag", facecolor=c_sched, fontsize=9.4)
    ax.text(x_right, 3.74, "Key Schedule & Confirmation", ha="center", va="center",
            fontsize=9.2, color="#111111")

    # S4 (Bottom-Left: Phase B Post-ServerHello Adaptive Finish)
    add_stage_badge(ax, x_left, 5.45, "S4")
    ax.text(x_left, 5.01, "Phase B: Adaptive Switch", ha="center", va="center",
            fontsize=9.6, fontweight="bold", color="#111111")
    ax.text(x_left, 4.74, "(Sequential vs. Core 0 || Core 1)", ha="center", va="center",
            fontsize=8.2, style="italic", color="#1e3799")
    add_op_box(ax, x_left, 4.30, "Classical ECDH Derive", facecolor=c_kex, fontsize=9.5)
    add_op_box(ax, x_left, 3.76, "PQC KEM Decaps", facecolor=c_kex, fontsize=9.5)
    add_op_box(ax, x_left, 3.22, "HKDF-SHA256 Combiner", facecolor=c_sched, fontsize=9.5)
    add_op_box(ax, x_left, 2.68, "HMAC Tag Verification", facecolor=c_sched, fontsize=9.5)
    ax.text(x_left, 2.20, "Client Derive & Key Confirm", ha="center", va="center",
            fontsize=9.2, color="#111111")

    # Bottom Legend Bar
    legend_handles = [
        Patch(facecolor=c_pool, edgecolor=c_pool_edge, linewidth=1.1, label="Precomputed Dual Key Pool"),
        Patch(facecolor=c_kex, edgecolor="#111111", linewidth=1.0, label="Hybrid Key Exchange (ECDH + KEM)"),
        Patch(facecolor=c_sched, edgecolor="#111111", linewidth=1.0, label="Key Schedule & Confirmation"),
    ]
    ax.legend(
        handles=legend_handles,
        loc="lower center",
        bbox_to_anchor=(0.5, 0.045),
        ncol=3,
        frameon=True,
        facecolor="#ffffff",
        edgecolor="#cccccc",
        fontsize=8.8,
        handlelength=1.6,
        columnspacing=1.5,
    )

    if show_caption:
        ax.text(
            0.0,
            0.36,
            "Solid arrows: Evaluated Wire V2 Key-Exchange Flights   |   Grey arrows: Standard TLS 1.3 PKI Context (Omitted)",
            ha="center",
            va="center",
            fontsize=8.3,
            color="#555555",
        )

    if png_path:
        fig.savefig(png_path, dpi=300)
        print(f"[✔] Saved PNG -> {png_path}")
    if pdf_path:
        fig.savefig(pdf_path)
        print(f"[✔] Saved PDF -> {pdf_path}")
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description="Generate Hybrid TLS 1.3 Protocol Operation Structure Diagram (S1-S4).")
    parser.add_argument("--png", default="fig_protocol_structure.png", help="Output PNG path")
    parser.add_argument("--pdf", default="fig_protocol_structure.pdf", help="Output PDF path")
    parser.add_argument("--title", default=None, help="Optional figure title above diagram")
    parser.add_argument("--no-caption", action="store_true", help="Omit bottom flight legend note")
    args = parser.parse_args()

    for p in (args.png, args.pdf):
        if p:
            d = os.path.dirname(p)
            if d:
                os.makedirs(d, exist_ok=True)

    render_diagram(
        png_path=args.png,
        pdf_path=args.pdf,
        title=args.title,
        show_caption=not args.no_caption,
    )


if __name__ == "__main__":
    main()
