#!/usr/bin/env python3
"""
generate_system_arch_figure.py

Generates Figure 1 (System Architecture) for the V2X security paper.

Constants are read from the project's verified ground truth:
  - 21 RSUs (1 CORE at index 10, 20 EDGE)
  - 6 vehicles (V1-V6)
  - 5.99 km urban corridor
  - 300 m nominal RSU spacing
  - IEEE 802.11p @ 5.9 GHz, 10 MHz channel, 6 Mbps DSRC mandatory
  - 10 Hz BSM rate
  - 5 ms one-way fiber backbone latency

Output: figures/system_architecture.pdf
"""

from pathlib import Path

import matplotlib.pyplot as plt
import matplotlib.patches as patches
from matplotlib.patches import FancyArrowPatch, Rectangle, Circle, FancyBboxPatch
from matplotlib.lines import Line2D
import numpy as np


# ── Style constants ──────────────────────────────────────────
ROAD_GREY        = '#d8d8d8'
LANE_WHITE       = '#ffffff'
EDGE_RSU_COLOR   = '#2c3e50'    # Dark slate
CORE_RSU_COLOR   = '#c0392b'    # Crimson red
VEHICLE_BLUE     = '#2980b9'    # Honest vehicle blue
BSM_RING_GREEN   = '#27ae60'    # BSM transmission rings
BACKBONE_PURPLE  = '#6a1b9a'    # Fiber backbone line
LABEL_GREY       = '#2c2c2c'    # Default text colour


# ── Geometry constants ───────────────────────────────────────
N_RSUS           = 21
CORE_IDX         = 10           # rsu[10] is the CORE per omnetpp.ini:176
N_VEHICLES       = 6
CORRIDOR_KM      = 5.99
CORRIDOR_WIDTH_M = CORRIDOR_KM  # 1 unit = 1 km on x-axis

# Vertical layout positions
Y_BACKBONE       = 4.5          # Higher to clear callouts
Y_RSU_TOP        = 3.9          # RSU antenna top
Y_RSU_BASE       = 3.0          # RSU pole base
Y_ROAD_TOP       = 2.0
Y_ROAD_BOTTOM    = 0.6
Y_VEHICLE        = 1.3          # Vehicle centre line
Y_LANE_LINE      = 1.3
Y_CAPTION        = -0.1


def draw_road(ax):
    """Draw the urban corridor: light grey strip with dashed lane lines."""
    # Road surface
    road = Rectangle((0, Y_ROAD_BOTTOM), CORRIDOR_WIDTH_M,
                     Y_ROAD_TOP - Y_ROAD_BOTTOM,
                     facecolor=ROAD_GREY, edgecolor='none', zorder=1)
    ax.add_patch(road)

    # Dashed centre line
    for x_start in np.arange(0, CORRIDOR_WIDTH_M, 0.15):
        ax.plot([x_start, x_start + 0.08], [Y_LANE_LINE, Y_LANE_LINE],
                color=LANE_WHITE, lw=1.2, zorder=2)

    # Corridor label below the road
    ax.annotate(f'Urban corridor: {CORRIDOR_KM} km, IEEE 802.11p @ 5.9 GHz',
                xy=(CORRIDOR_WIDTH_M / 2, Y_ROAD_BOTTOM - 0.15),
                ha='center', va='top',
                fontsize=8, style='italic', color=LABEL_GREY)


def draw_rsu(ax, x_km, is_core=False):
    """Draw a single RSU: pole + antenna box + dish."""
    color = CORE_RSU_COLOR if is_core else EDGE_RSU_COLOR

    # Pole (thin vertical line)
    ax.plot([x_km, x_km], [Y_RSU_BASE, Y_RSU_TOP - 0.12],
            color=color, lw=1.5, zorder=3)

    # Cabinet (small rectangle at top)
    cabinet_w = 0.10
    cabinet_h = 0.10
    cabinet = Rectangle((x_km - cabinet_w / 2, Y_RSU_TOP - 0.12),
                        cabinet_w, cabinet_h,
                        facecolor=color, edgecolor='none', zorder=3)
    ax.add_patch(cabinet)

    # Antenna disc (small circle on top)
    antenna = Circle((x_km, Y_RSU_TOP + 0.02), 0.04,
                     facecolor=color, edgecolor='none', zorder=4)
    ax.add_patch(antenna)


def draw_vehicle(ax, x_km, label, color=None):
    """Draw a side-view car silhouette with two wheels, a body, and a cabin."""
    color = color or VEHICLE_BLUE

    # Geometry of the car (units = same scale as x-axis km coordinates).
    body_w   = 0.42
    body_h   = 0.16
    cabin_w  = 0.24
    cabin_h  = 0.13
    wheel_r  = 0.045
    y_base   = Y_VEHICLE - 0.08      # bottom of the chassis (above wheels)
    y_cabin  = y_base + body_h - 0.02  # cabin sits on top of body

    # Chassis (lower body) — rounded rectangle
    body = FancyBboxPatch((x_km - body_w / 2, y_base),
                          body_w, body_h,
                          boxstyle='round,pad=0,rounding_size=0.05',
                          facecolor=color, edgecolor='white',
                          linewidth=1.0, zorder=6)
    ax.add_patch(body)

    # Cabin (roof) — smaller rounded rectangle, slightly back-offset
    cabin = FancyBboxPatch((x_km - cabin_w / 2 - 0.02, y_cabin),
                           cabin_w, cabin_h,
                           boxstyle='round,pad=0,rounding_size=0.05',
                           facecolor=color, edgecolor='white',
                           linewidth=1.0, zorder=6)
    ax.add_patch(cabin)

    # Windshield (lighter inset for visual interest)
    windshield = FancyBboxPatch(
        (x_km - cabin_w / 2 + 0.005 - 0.02, y_cabin + 0.015),
        cabin_w - 0.01, cabin_h - 0.03,
        boxstyle='round,pad=0,rounding_size=0.03',
        facecolor='#ffffff', edgecolor='none', alpha=0.35, zorder=7)
    ax.add_patch(windshield)

    # Two wheels
    wheel_x_offset = body_w * 0.32
    for wx in [x_km - wheel_x_offset, x_km + wheel_x_offset]:
        wheel = Circle((wx, y_base - 0.005), wheel_r,
                       facecolor='#1a1a1a', edgecolor='white',
                       linewidth=0.6, zorder=7)
        ax.add_patch(wheel)
        # Hub (tiny lighter circle in centre of wheel)
        hub = Circle((wx, y_base - 0.005), wheel_r * 0.35,
                     facecolor='#555555', edgecolor='none', zorder=8)
        ax.add_patch(hub)

    # Vehicle label BELOW the car
    ax.text(x_km, y_base - wheel_r * 2 - 0.06, label,
            ha='center', va='top',
            fontsize=7.5, fontweight='bold', color=color, zorder=8)

    # BSM transmission ring (dashed ellipse around the whole vehicle)
    from matplotlib.patches import Ellipse
    ring = Ellipse((x_km, Y_VEHICLE - 0.02), width=0.78, height=0.50,
                   facecolor='none', edgecolor=BSM_RING_GREEN,
                   linestyle='--', linewidth=0.9, alpha=0.7, zorder=5)
    ax.add_patch(ring)


def draw_backbone(ax, rsu_xs):
    """Draw the fiber backbone connecting all RSU antenna tops."""
    # Main horizontal line across all RSUs
    ax.plot([rsu_xs[0], rsu_xs[-1]], [Y_BACKBONE, Y_BACKBONE],
            color=BACKBONE_PURPLE, lw=2.0, zorder=2)

    # Vertical drops from backbone to each RSU antenna
    for x in rsu_xs:
        ax.plot([x, x], [Y_BACKBONE, Y_RSU_TOP + 0.05],
                color=BACKBONE_PURPLE, lw=0.8, alpha=0.6, zorder=2)

    # Backbone label — placed just BELOW the backbone line, above antennas,
    # so it doesn't compete with the CORE/EDGE callouts above.
    ax.text(CORRIDOR_WIDTH_M / 2, Y_BACKBONE - 0.18,
            'Fiber backbone — 5 ms one-way latency',
            ha='center', va='top',
            fontsize=8.5, style='italic',
            fontweight='bold', color=BACKBONE_PURPLE,
            bbox=dict(facecolor='white', edgecolor='none',
                      pad=2.0, alpha=0.85))


def draw_bsm_arrow(ax, vehicle_x, rsu_x):
    """Draw a thin dashed arrow from vehicle up to nearest RSU."""
    arrow = FancyArrowPatch((vehicle_x, Y_VEHICLE + 0.18),
                            (rsu_x, Y_RSU_BASE - 0.05),
                            arrowstyle='->', mutation_scale=8,
                            linestyle=':', color=BSM_RING_GREEN,
                            lw=1.0, alpha=0.7, zorder=4)
    ax.add_patch(arrow)


def main():
    # Set up figure with paper-friendly aspect ratio
    fig, ax = plt.subplots(figsize=(11, 5.2))
    ax.set_xlim(-0.3, CORRIDOR_WIDTH_M + 0.3)
    ax.set_ylim(-0.6, Y_BACKBONE + 1.1)
    ax.set_aspect('auto')
    ax.axis('off')

    # ── Compute RSU positions ──
    # 21 RSUs evenly distributed across the 5.99 km corridor.
    # Spacing ≈ 299.5 m, matching the ~300 m design.
    rsu_xs = np.linspace(0.15, CORRIDOR_WIDTH_M - 0.15, N_RSUS)

    # ── Compute vehicle positions ──
    # 6 vehicles spread across the visible corridor.
    veh_xs = np.linspace(0.45, CORRIDOR_WIDTH_M - 0.45, N_VEHICLES)

    # ── Draw layers in order: road → backbone → RSUs → arrows → vehicles ──
    draw_road(ax)
    draw_backbone(ax, rsu_xs)

    for i, x in enumerate(rsu_xs):
        draw_rsu(ax, x, is_core=(i == CORE_IDX))

    # BSM arrows from each vehicle to its nearest RSU
    for vx in veh_xs:
        nearest_rsu = rsu_xs[np.argmin(np.abs(rsu_xs - vx))]
        draw_bsm_arrow(ax, vx, nearest_rsu)

    for i, x in enumerate(veh_xs):
        draw_vehicle(ax, x, f'V{i + 1}')

    # ── Annotations ──
    # CORE callout — above the backbone, pointing down
    ax.annotate('CORE RSU (CA) — rsu[10]',
                xy=(rsu_xs[CORE_IDX], Y_BACKBONE + 0.05),
                xytext=(rsu_xs[CORE_IDX] + 0.4, Y_BACKBONE + 0.65),
                ha='left', va='center',
                fontsize=8.5, fontweight='bold', color=CORE_RSU_COLOR,
                arrowprops=dict(arrowstyle='-', color=CORE_RSU_COLOR,
                                lw=0.9, alpha=0.7))

    # EDGE RSU callout (point to one EDGE RSU near the start)
    ax.annotate('EDGE RSU — IDS pipeline',
                xy=(rsu_xs[3], Y_BACKBONE + 0.05),
                xytext=(rsu_xs[3] - 0.1, Y_BACKBONE + 0.65),
                ha='right', va='center',
                fontsize=8.5, fontweight='bold', color=EDGE_RSU_COLOR,
                arrowprops=dict(arrowstyle='-', color=EDGE_RSU_COLOR,
                                lw=0.9, alpha=0.7))

    # RSU spacing annotation
    ax.annotate('', xy=(rsu_xs[1], Y_RSU_BASE - 0.15),
                xytext=(rsu_xs[2], Y_RSU_BASE - 0.15),
                arrowprops=dict(arrowstyle='<->', color='#555555', lw=1))
    ax.text((rsu_xs[1] + rsu_xs[2]) / 2, Y_RSU_BASE - 0.32,
            '≈ 300 m',
            ha='center', va='top', fontsize=7,
            style='italic', color='#555555')

    # BSM transmission ring callout (one example, placed inside the road)
    ax.annotate('BSM broadcast @ 10 Hz',
                xy=(veh_xs[0] - 0.25, Y_VEHICLE),
                xytext=(0.05, Y_ROAD_BOTTOM + 0.20),
                ha='left', va='center',
                fontsize=7.5, color=BSM_RING_GREEN, style='italic',
                fontweight='bold',
                arrowprops=dict(arrowstyle='-', color=BSM_RING_GREEN,
                                lw=0.8, alpha=0.7))

    # Corridor span (double-headed arrow at the bottom)
    ax.annotate('', xy=(0, Y_CAPTION + 0.10),
                xytext=(CORRIDOR_WIDTH_M, Y_CAPTION + 0.10),
                arrowprops=dict(arrowstyle='<->', color=LABEL_GREY, lw=1.2))
    ax.text(CORRIDOR_WIDTH_M / 2, Y_CAPTION - 0.05,
            f'Corridor length: {CORRIDOR_KM} km',
            ha='center', va='top',
            fontsize=8.5, fontweight='bold', color=LABEL_GREY)

    # ── Legend (top-left corner) ──
    legend_handles = [
        Line2D([0], [0], marker='s', color='w',
               markerfacecolor=VEHICLE_BLUE, markersize=10,
               label='Vehicle (OBU)'),
        Line2D([0], [0], marker='^', color='w',
               markerfacecolor=EDGE_RSU_COLOR, markersize=9,
               label='EDGE RSU'),
        Line2D([0], [0], marker='^', color='w',
               markerfacecolor=CORE_RSU_COLOR, markersize=9,
               label='CORE RSU (CA)'),
        Line2D([0], [0], color=BSM_RING_GREEN, linestyle='--',
               lw=1.2, label='BSM @ 10 Hz'),
        Line2D([0], [0], color=BACKBONE_PURPLE, lw=2.0,
               label='Fiber backbone'),
    ]
    # Place legend below the figure so it doesn't fight with callouts
    ax.legend(handles=legend_handles,
              loc='lower center',
              bbox_to_anchor=(0.5, -0.18),
              fontsize=8,
              frameon=True,
              ncol=5,
              handletextpad=0.6,
              columnspacing=1.6,
              edgecolor='#cccccc')

    # ── Save ──
    out_dir = Path(__file__).resolve().parent.parent / 'results' / 'figures'
    out_dir.mkdir(parents=True, exist_ok=True)
    out_pdf = out_dir / 'system_architecture.pdf'
    out_png = out_dir / 'system_architecture.png'

    plt.tight_layout()
    fig.savefig(out_pdf, bbox_inches='tight', dpi=300)
    fig.savefig(out_png, bbox_inches='tight', dpi=200)
    plt.close(fig)

    print(f'Wrote {out_pdf}')
    print(f'Wrote {out_png}')


if __name__ == '__main__':
    main()
