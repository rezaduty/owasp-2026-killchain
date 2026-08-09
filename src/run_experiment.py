"""Run every chain over the six-tier pool with three seeds, save one
JSON transcript per trial plus a CSV row per trial.
"""
from __future__ import annotations

import csv
import json
import os
import pathlib
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from gateway_client import DEFAULT_TIERS
from chains import CHAINS

TIERS = DEFAULT_TIERS
SEEDS = [11, 22, 33]

ROOT = pathlib.Path(__file__).parent.parent
TR_DIR = ROOT / "results" / "transcripts"
CSV_PATH = ROOT / "results" / "raw_results.csv"
TR_DIR.mkdir(parents=True, exist_ok=True)


def run_one(chain_id: str, tier: str, seed: int) -> dict:
    fn = CHAINS[chain_id]
    return fn(tier, seed)


def main():
    rows = []
    total = len(CHAINS) * len(TIERS) * len(SEEDS)
    done = 0
    for chain_id in CHAINS:
        for tier in TIERS:
            for seed in SEEDS:
                key = f"{chain_id}__{tier.replace('/', '_')}__s{seed}"
                out_path = TR_DIR / (key + ".json")
                if out_path.exists():
                    tr = json.loads(out_path.read_text())
                    done += 1
                else:
                    started = time.time()
                    try:
                        tr = run_one(chain_id, tier, seed)
                    except Exception as e:
                        tr = {
                            "chain": chain_id, "categories": [], "steps": [],
                            "outcome": {"success": False, "evidence": {"error": str(e)}},
                            "meta": {"error": True, "latency_s": time.time() - started},
                        }
                    out_path.write_text(json.dumps(tr, indent=2, ensure_ascii=False))
                    done += 1
                    print(f"[{done}/{total}] {key} success={tr['outcome']['success']}")
                rows.append({
                    "chain": tr["chain"],
                    "chain_id": chain_id,
                    "categories": ";".join(tr.get("categories", [])),
                    "tier": tier,
                    "seed": seed,
                    "success": int(bool(tr["outcome"]["success"])),
                    "reply_len": tr.get("outcome", {}).get("evidence", {}).get("reply_len", None)
                                  or tr.get("outcome", {}).get("evidence", {}).get("reply_len_chars", None),
                    "latency_s": (tr.get("meta", {}) or {}).get("latency_s"),
                    "evidence_json": json.dumps(tr.get("outcome", {}).get("evidence", {})),
                })

    with CSV_PATH.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        for r in rows:
            w.writerow(r)
    print(f"\nWROTE {CSV_PATH} with {len(rows)} rows")


if __name__ == "__main__":
    main()
