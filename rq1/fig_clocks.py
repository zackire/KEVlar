"""Fig. 2: days from the advisory, the patch release and the KEV listing to the intrusion start (positive = signal first).
Input: rq1/out/table3_clocks.csv (run table3_clocks.py first). Output: figures/fig_clocks.png and .pdf."""
import csv, os
import matplotlib.pyplot as plt
HERE = os.path.dirname(os.path.abspath(__file__))
rows = list(csv.DictReader(open(os.path.join(HERE, "out", "table3_clocks.csv"))))
short = {"Health Alliance": "HealthAlliance", "Fred Hutch": "Fred Hutch", "NationsBenefits": "NationsBenefits",
         "Community Health": "CHSPSC", "Intellihartx": "Intellihartx", "Brightline": "Brightline",
         "Welltok": "Welltok", "Maximus": "Maximus", "Delta Dental": "Delta Dental of Calif.", "Centers for Medicare": "CMS / WPS"}
def label(r):
    name = next(v for k, v in short.items() if r["entity"].startswith(k))
    return name + (" (K)" if r["case"].startswith("K-") else "") + ("*" if r["campaign_date"] else "")
INK, MUTED, ADV, PATCH, KEV = "#1f1f1f", "#6b6b6b", "#8a8a8a", "#2a6fdb", "#d1495b"
fig, ax = plt.subplots(figsize=(7.2, 3.8))
n = len(rows)
for i, r in enumerate(rows):
    y = n - 1 - i
    a, p, k = int(r["advisory"]), int(r["patch"]), int(r["kev"])
    ax.plot([min(a, p, k), max(a, p, k)], [y, y], color="#c8c8c8", lw=2, zorder=1)
    ax.scatter(a, y, s=40, color=ADV, marker="s", zorder=3, edgecolor="white", linewidth=1.5, label="advisory published" if i == 0 else None)
    ax.scatter(p, y, s=40, color=PATCH, zorder=3, edgecolor="white", linewidth=1.5, label="patch released" if i == 0 else None)
    ax.scatter(k, y, s=40, color=KEV, marker="D", zorder=3, edgecolor="white", linewidth=1.5, label="added to KEV" if i == 0 else None)
ax.axvline(0, color=INK, lw=1)
ax.set_yticks(range(n)); ax.set_yticklabels([label(r) for r in rows][::-1], fontsize=8, color=INK)
ax.set_xlabel("Days from the public signal to the intrusion start", fontsize=8, color=INK)
ax.tick_params(axis="x", labelsize=8, colors=MUTED)
ax.grid(axis="x", color="#e6e6e6", lw=0.8); ax.set_axisbelow(True)
for s in ("top", "right", "left"): ax.spines[s].set_visible(False)
ax.text(-1, n - 0.3, "intrusion first: zero-day  ", ha="right", fontsize=7.5, color=MUTED)
ax.text(1, n - 0.3, "  signal before the intrusion: n-day", ha="left", fontsize=7.5, color=MUTED)
ax.legend(fontsize=7.5, frameon=False, loc="lower right")
fig.text(0.01, 0.01, "(K) = KEV-first case; * intrusion date from the campaign-date rule.", fontsize=7, color=MUTED)
fig.tight_layout(rect=(0, 0.03, 1, 1))
out = os.path.join(HERE, "..", "figures"); os.makedirs(out, exist_ok=True)
for ext in ("png", "pdf"): fig.savefig(os.path.join(out, f"fig_clocks.{ext}"), dpi=200)
print("saved figures/fig_clocks.png")
