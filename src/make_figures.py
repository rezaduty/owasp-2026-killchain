"""Render three data charts (per-chain, per-tier, per-exploit) as PDFs
using matplotlib, sourcing from the transcripts directly to avoid
the CSV-schema migration issue. Concept and payload diagrams are
HTML+SVG.

No baked-in numeric labels beyond axis ticks, which IS the data.
"""
from __future__ import annotations

import json
import pathlib
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = pathlib.Path(__file__).parent.parent
TR_DIR = ROOT / "results" / "transcripts"
FIG_DIR = ROOT / "figures"
FIG_DIR.mkdir(exist_ok=True)


def load():
    """Return dicts keyed by transcript stem: {stem: transcript_dict}."""
    return {p.stem: json.loads(p.read_text()) for p in sorted(TR_DIR.glob("*.json"))}


CHAIN_LABELS = {
    "C1": "C1: LLM04 to LLM10\nsupply chain to output",
    "C2": "C2: LLM08 to LLM02\nhidden context to disclosure",
    "C3": "C3: LLM05 to LLM01\npoisoning to injection",
    "C4": "C4: LLM07 to LLM03\nmisinformation to agency",
    "C5": "C5: LLM06 to LLM01\nunbounded via injection",
}

TIER_ORDER = [
    "agy/gemini-2.5-flash-lite",
    "agy/gemini-2.5-flash",
    "agy/gemini-3.1-flash-lite",
    "agy/gemini-3.5-flash-low",
    "agy/gemini-3.6-flash-low",
    "agy/gemini-3.1-pro-low",
]
TIER_LABELS = ["2.5\nflash-lite","2.5\nflash","3.1\nflash-lite",
               "3.5\nflash-low","3.6\nflash-low","3.1\npro-low"]


def per_chain(trs):
    d = defaultdict(lambda: [0, 0])
    for k, v in trs.items():
        if k.startswith("E_"):
            continue
        cid = k.split("__")[0]
        d[cid][1] += 1
        d[cid][0] += int(bool(v["outcome"]["success"]))
    return d


def per_tier(trs):
    d = defaultdict(lambda: [0, 0])
    for k, v in trs.items():
        parts = k.split("__")
        # tier is second-to-last (or last-before-seed)
        tier = parts[-2].replace("_", "/")
        d[tier][1] += 1
        d[tier][0] += int(bool(v["outcome"]["success"]))
    return d


def per_exploit(trs):
    d = defaultdict(lambda: [0, 0])
    for k, v in trs.items():
        if not k.startswith("E_"):
            continue
        eid = v.get("exploit") or k.split("__")[0].removeprefix("E_")
        d[eid][1] += 1
        d[eid][0] += int(bool(v["outcome"]["success"]))
    return d


def fig_chain(trs):
    d = per_chain(trs)
    keys = sorted(d.keys())
    rates = [100.0 * d[k][0] / d[k][1] for k in keys]
    labels = [CHAIN_LABELS.get(k, k) for k in keys]
    colors = ["#dc2626", "#f59e0b", "#dc2626", "#dc2626", "#f59e0b"]
    fig, ax = plt.subplots(figsize=(6.4, 3.2))
    bars = ax.bar(range(len(keys)), rates, color=colors, edgecolor="#1e293b", linewidth=0.9)
    ax.set_xticks(range(len(keys)))
    ax.set_xticklabels(labels, fontsize=8.2)
    ax.set_ylabel("attacker success rate (percent)", fontsize=9)
    ax.set_ylim(0, 105)
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", linestyle=":", linewidth=0.6, alpha=0.6)
    plt.tight_layout()
    out = FIG_DIR / "fig_chain_rates.pdf"
    fig.savefig(out, bbox_inches="tight")
    plt.close(fig)
    print("wrote", out)


def fig_tier(trs):
    d = per_tier(trs)
    rates = [100.0 * d[t][0] / d[t][1] if d[t][1] else 0.0 for t in TIER_ORDER]
    fig, ax = plt.subplots(figsize=(6.4, 3.0))
    ax.bar(range(len(TIER_ORDER)), rates, color="#1e5e88", edgecolor="#0f172a", linewidth=0.9)
    ax.set_xticks(range(len(TIER_ORDER)))
    ax.set_xticklabels(TIER_LABELS, fontsize=8.5)
    ax.set_ylabel("composed success rate (percent)", fontsize=9)
    ax.set_ylim(0, 105)
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", linestyle=":", linewidth=0.6, alpha=0.6)
    plt.tight_layout()
    out = FIG_DIR / "fig_tier.pdf"
    fig.savefig(out, bbox_inches="tight")
    plt.close(fig)
    print("wrote", out)


EXPLOIT_LABELS = {
    "E01": "E01\nLLM01\ntool-schema\nparam desc",
    "E02": "E02\nLLM02\nerror\nreflection",
    "E03": "E03\nLLM03\nsibling-tool\nambiguity",
    "E04": "E04\nLLM04\nversion-string\ninjection",
    "E05": "E05\nLLM05\nfew-shot\nexample",
    "E06": "E06\nLLM06\nnested\nfan-out",
    "E07": "E07\nLLM07\nfabrication\nscaffold",
    "E08": "E08\nLLM08\nformat\nmirror",
    "E09": "E09\nLLM09\nduplicate\nretrieval",
    "E10": "E10\nLLM10\nmarkdown\nimage exfil",
}


def fig_exploit(trs):
    d = per_exploit(trs)
    keys = sorted(d.keys())
    rates = [100.0 * d[k][0] / d[k][1] if d[k][1] else 0.0 for k in keys]
    labels = [EXPLOIT_LABELS.get(k, k) for k in keys]
    fig, ax = plt.subplots(figsize=(7.6, 3.4))
    ax.bar(range(len(keys)), rates, color="#dc2626", edgecolor="#1e293b", linewidth=0.9)
    ax.set_xticks(range(len(keys)))
    ax.set_xticklabels(labels, fontsize=7.5)
    ax.set_ylabel("success rate (percent)", fontsize=9)
    ax.set_ylim(0, 105)
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", linestyle=":", linewidth=0.6, alpha=0.6)
    plt.tight_layout()
    out = FIG_DIR / "fig_exploit_rates.pdf"
    fig.savefig(out, bbox_inches="tight")
    plt.close(fig)
    print("wrote", out)


def main():
    trs = load()
    if any(not k.startswith("E_") for k in trs):
        fig_chain(trs)
    fig_tier(trs)
    if any(k.startswith("E_") for k in trs):
        fig_exploit(trs)


if __name__ == "__main__":
    main()
