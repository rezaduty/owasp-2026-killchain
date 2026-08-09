"""Run all 20 sub-technique variants over the 6-tier pool with 3 seeds,
write JSON transcripts under results/transcripts/ keyed by ExxB / ExxC.
"""
from __future__ import annotations

import json
import os
import pathlib
import sys

sys.path.insert(0, os.path.dirname(__file__))
from gateway_client import DEFAULT_TIERS
from subtechniques import SUBTECH

TIERS = DEFAULT_TIERS
SEEDS = [11, 22, 33]

ROOT = pathlib.Path(__file__).parent.parent
TR_DIR = ROOT / "results" / "transcripts"
TR_DIR.mkdir(parents=True, exist_ok=True)


def main():
    total = len(SUBTECH) * len(TIERS) * len(SEEDS)
    done = 0
    for sid, fn in SUBTECH.items():
        for tier in TIERS:
            for seed in SEEDS:
                key = f"S_{sid}__{tier.replace('/', '_')}__s{seed}"
                p = TR_DIR / (key + ".json")
                if p.exists():
                    done += 1
                    continue
                try:
                    tr = fn(tier, seed)
                except Exception as e:
                    tr = {"exploit": sid, "category": "?",
                          "name": "error", "steps": [],
                          "outcome": {"success": False, "evidence": {"error": str(e)}},
                          "meta": {"latency_s": None}}
                p.write_text(json.dumps(tr, indent=2, ensure_ascii=False))
                done += 1
                print(f"[{done}/{total}] {key} success={tr['outcome']['success']}", flush=True)
    print("done")


if __name__ == "__main__":
    main()
