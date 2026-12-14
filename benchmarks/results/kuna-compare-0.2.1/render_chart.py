"""Render the Zword vs Kuna vs Ghidra timing image (0.2.1 follow-up).

Usage: python render_chart.py chart-data.json out.png
Hero tiles compare with Kuna only. Each binary is a row with one sub-line per
tool: a dot on a labelled log time axis, then functions, peak memory, replay.
"""
import json, sys, textwrap
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.lines
from matplotlib import font_manager
from matplotlib.ticker import FixedLocator, NullLocator

data = json.load(open(sys.argv[1], encoding="utf-8"))
out = sys.argv[2]

FONT = next((f for f in ("Segoe UI", "Noto Sans", "DejaVu Sans")
             if any(f == x.name for x in font_manager.fontManager.ttflist)), "DejaVu Sans")
plt.rcParams.update({"font.family": FONT})
INK, MUTED, GRID, BAND = "#1F2328", "#6B7280", "#E5E7EB", "#F6F7F9"
TOOLS = [("zword", "Zword 0.2.1", "#E8240C"), ("kuna", "Kuna 1.1017", "#2563EB"),
         ("ghidra", "Ghidra 12.2", "#059669")]

rows = data["rows"]
W, H = 14.0, 12.4
fig = plt.figure(figsize=(W, H), dpi=150, facecolor="white")
renderer = fig.canvas.get_renderer()
inv = fig.transFigure.inverted()

fig.text(0.04, 0.962, data["title"], fontsize=22, fontweight="bold", color=INK, va="top")
fig.text(0.04, 0.925, data["subtitle"], fontsize=11.5, color=MUTED, va="top")

placed = []
for big, head, sub in data["tiles"]:
    tb = fig.text(0, 0.878, big, fontsize=36, fontweight="bold", color=TOOLS[0][2], va="top")
    th = fig.text(0, 0.868, head, fontsize=14.5, fontweight="bold", color=INK, va="top")
    ts = fig.text(0, 0.838, sub, fontsize=11, color=INK, va="top")
    wb = tb.get_window_extent(renderer).transformed(inv).width
    wt = max(th.get_window_extent(renderer).transformed(inv).width,
             ts.get_window_extent(renderer).transformed(inv).width)
    placed.append((tb, th, ts, wb, wb + 0.012 + wt))
gap = (0.96 - 0.04 - sum(p[4] for p in placed)) / (len(placed) - 1)
print("tile gap", round(gap, 3))
assert gap > 0.025, gap
x = 0.04
for tb, th, ts, wb, wtot in placed:
    tb.set_x(x)
    th.set_x(x + wb + 0.012)
    ts.set_x(x + wb + 0.012)
    x += wtot + gap

# Time axis
n = len(rows)
SUB = 0.27  # sub-line offset inside a row (row pitch 1.0)
ax = fig.add_axes([0.19, 0.135, 0.44, 0.63])
ax.set_xscale("log")
ax.set_xlim(0.25, 9000)
ax.set_ylim(-0.62, n - 0.38)
centers = list(range(n))[::-1]
for c, r in zip(centers, rows):
    ax.axhspan(c - 0.46, c + 0.46, color=BAND, zorder=0, linewidth=0)
    for i, (key, _, color) in enumerate(TOOLS):
        y = c + SUB * (1 - i)
        v = r[f"{key}_wall"]
        ax.scatter([v], [y], s=70, color=color, zorder=3, edgecolors="white", linewidths=1.5)
        label = f"{v:,.0f} s" if v >= 100 else (f"{v:.1f} s" if v >= 10 else f"{v:.2f} s")
        ax.text(v * 1.16, y, label, ha="left", va="center", fontsize=10.5, color=INK,
                fontweight="bold" if i == 0 else "normal", zorder=4)
    ax.text(-0.02, c + 0.12, r["name"], transform=ax.get_yaxis_transform(), ha="right", va="center",
            fontsize=12.5, color=INK, fontweight="bold")
    ax.text(-0.02, c - 0.2, r["kind"], transform=ax.get_yaxis_transform(), ha="right", va="center",
            fontsize=9.5, color=MUTED)
ax.xaxis.set_major_locator(FixedLocator([1, 10, 100, 1000]))
ax.xaxis.set_minor_locator(NullLocator())
ax.set_xticklabels(["1 s", "10 s", "100 s", "1,000 s"], fontsize=10.5, color=MUTED)
ax.set_yticks([])
ax.grid(axis="x", color=GRID, linewidth=1)
ax.set_axisbelow(True)
for s in ("top", "right", "left"):
    ax.spines[s].set_visible(False)
ax.spines["bottom"].set_color(GRID)
ax.tick_params(axis="both", length=0)
ax.text(0.0, 1.012, "Time to decompile every function, log scale", transform=ax.transAxes,
        fontsize=11, color=MUTED, va="bottom")

# Legend above the columns
lx = 0.655
for i, (_, name, color) in enumerate(TOOLS):
    fig.lines.append(matplotlib.lines.Line2D([lx + i * 0.11], [0.792], marker="o", markersize=8,
                                             color=color, transform=fig.transFigure, figure=fig))
    fig.text(lx + i * 0.11 + 0.01, 0.792, name, fontsize=11, color=INK, va="center")

# Side columns
cols = [("functions", "funcs", "{:,}"), ("peak memory", "rss", "{:,.0f} MiB"),
        ("replay passes", "replay", "{} of 200")]
cx0, cdx = 0.715, 0.083
for j, (head, key, f) in enumerate(cols):
    right = cx0 + j * cdx + 0.07
    fig.text(right, 0.768, head, fontsize=11, color=MUTED, ha="right", va="bottom")
    for c, r in zip(centers, rows):
        for i, (tool, _, color) in enumerate(TOOLS):
            y = c + SUB * (1 - i)
            yf = inv.transform(ax.transData.transform((1, y)))[1]
            fig.text(right, yf, f.format(r[f"{tool}_{key}"]), fontsize=10.5, color=INK, ha="right",
                     va="center", fontweight="bold" if i == 0 else "normal")
            if j == 0:
                fig.lines.append(matplotlib.lines.Line2D([cx0 - 0.012], [yf], marker="o", markersize=5.5,
                                                         color=color, transform=fig.transFigure, figure=fig))

fig.text(0.04, 0.095, "\n".join(textwrap.wrap(data["footnote"], 205)), fontsize=9.2, color=MUTED,
         va="top", linespacing=1.45)
if data.get("draft_note"):
    fig.text(0.96, 0.962, data["draft_note"], fontsize=10, color=TOOLS[0][2], ha="right", va="top")
fig.savefig(out, dpi=150, facecolor="white", metadata={"Software": None})
print("wrote", out)
