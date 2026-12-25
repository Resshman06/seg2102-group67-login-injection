import matplotlib.pyplot as plt
import numpy as np

# Consistent IEEE-friendly styling
plt.rcParams.update({
    "font.family": "serif",
    "font.size": 10,
    "axes.titlesize": 11,
    "axes.labelsize": 10,
    "legend.fontsize": 8.5,
    "figure.dpi": 300,
})

modes = ["vulnerable", "collection_\nschema_only", "safe_\nbinding", "schema_\nvalidation", "combined"]
labels = ["vulnerable", "collection_schema_only", "safe_binding", "schema_validation", "combined"]
sizes = [1000, 10000, 50000]
x_sizes = np.arange(len(sizes))

# --- FIG. 2: Security Efficacy & Write-Side Integrity ---
prevention_pct = [0, 0, 100, 100, 100]
writes_rejected_pct = [0, 100, 0, 100, 100]  # 0/7 vs 7/7

x = np.arange(len(modes))
width = 0.36

fig, ax = plt.subplots(figsize=(6.5, 3.6))
b1 = ax.bar(x - width/2, prevention_pct, width, label="Read-Side Injection Prevention (%)", color="#1f4e79")
b2 = ax.bar(x + width/2, writes_rejected_pct, width, label="Malformed Writes Rejected (%)", color="#c0504d")

ax.set_ylabel("Percentage (%)")
ax.set_title("Security Efficacy & Write-Side Integrity by Mode")
ax.set_xticks(x)
ax.set_xticklabels(modes)
ax.set_ylim(0, 118)
ax.grid(axis="y", linestyle="--", alpha=0.4)
ax.legend(loc="upper left", frameon=True)

for bar in b1:
    h = bar.get_height()
    ax.text(bar.get_x() + bar.get_width()/2, h + 2, f"{h:.0f}%", ha="center", va="bottom", fontsize=8)
for bar in b2:
    h = bar.get_height()
    ax.text(bar.get_x() + bar.get_width()/2, h + 2, f"{h:.0f}%", ha="center", va="bottom", fontsize=8)

plt.tight_layout()
plt.savefig("fig2_security_integrity.png", bbox_inches="tight")
plt.close()

# --- FIG. 3: Average & p95 Latency Scalability ---
avg_ms = {
    "vulnerable":             [1.578, 1.366, 1.360],
    "safe_binding":           [1.810, 1.481, 1.383],
    "schema_validation":      [1.845, 1.405, 1.665],
    "combined":               [1.699, 1.436, 1.413],
    "collection_schema_only": [1.447, 1.509, 1.427],
}
p95_ms = {
    "vulnerable":             [2.214, 1.790, 1.728],
    "safe_binding":           [3.167, 1.944, 1.687],
    "schema_validation":      [2.616, 1.724, 2.928],
    "combined":               [2.266, 1.898, 1.870],
    "collection_schema_only": [1.916, 2.036, 1.788],
}

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.2, 3.3), sharex=True)
for m in labels:
    ax1.plot(x_sizes, avg_ms[m], marker="o", linewidth=1.6, label=m)
    ax2.plot(x_sizes, p95_ms[m], marker="s", linewidth=1.6, label=m)

ax1.set_title("Average Latency (ms)")
ax1.set_ylabel("Latency (ms)")
ax1.set_xlabel("Dataset Size (users)")
ax1.set_xticks(x_sizes)
ax1.set_xticklabels(["1,000", "10,000", "50,000"])
ax1.set_ylim(1.1, 2.1)
ax1.grid(True, linestyle="--", alpha=0.4)

ax2.set_title("p95 Tail Latency (ms)")
ax2.set_xlabel("Dataset Size (users)")
ax2.set_ylim(1.4, 3.5)
ax2.grid(True, linestyle="--", alpha=0.4)

handles, leg_labels = ax1.get_legend_handles_labels()
fig.legend(handles, leg_labels, loc="lower center", ncol=3, bbox_to_anchor=(0.5, -0.06), frameon=True)
plt.tight_layout(rect=[0, 0.08, 1, 1])
plt.savefig("fig3_latency_scalability.png", bbox_inches="tight")
plt.close()

# --- FIG. 4: RSS Memory Footprint & CPU Scaling ---
rss_mb = {
    "vulnerable":             [294.95, 300.54, 308.71],
    "safe_binding":           [294.17, 298.64, 308.49],
    "schema_validation":      [288.92, 299.64, 308.38],
    "combined":               [293.58, 297.57, 311.37],
    "collection_schema_only": [292.04, 300.23, 307.59],
}
cpu_pct = {
    "vulnerable":             [87.27, 81.47, 76.49],
    "safe_binding":           [87.50, 83.29, 82.25],
    "schema_validation":      [97.97, 83.50, 87.78],
    "combined":               [113.32, 83.60, 83.04],
    "collection_schema_only": [78.87, 72.18, 80.41],
}

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.2, 3.3), sharex=True)
for m in labels:
    ax1.plot(x_sizes, rss_mb[m], marker="o", linewidth=1.6, label=m)
    ax2.plot(x_sizes, cpu_pct[m], marker="^", linewidth=1.6, label=m)

ax1.set_title("Process Memory Usage (RSS MB)")
ax1.set_ylabel("RSS (MB)")
ax1.set_xlabel("Dataset Size (users)")
ax1.set_xticks(x_sizes)
ax1.set_xticklabels(["1,000", "10,000", "50,000"])
ax1.grid(True, linestyle="--", alpha=0.4)

ax2.set_title("Node.js CPU Utilization (%)")
ax2.set_ylabel("CPU (%)")
ax2.set_xlabel("Dataset Size (users)")
ax2.grid(True, linestyle="--", alpha=0.4)

handles, leg_labels = ax1.get_legend_handles_labels()
fig.legend(handles, leg_labels, loc="lower center", ncol=3, bbox_to_anchor=(0.5, -0.06), frameon=True)
plt.tight_layout(rect=[0, 0.08, 1, 1])
plt.savefig("fig4_resource_overhead.png", bbox_inches="tight")
plt.close()

print("Saved: fig2_security_integrity.png, fig3_latency_scalability.png, fig4_resource_overhead.png")