"""Fail-closed verifier for title31.

Recomputes every macro from the transcript directory (source of truth)
and confirms macros.tex agrees. Exits non-zero on any mismatch.
"""
from __future__ import annotations

import json
import pathlib
import re
import sys
from collections import defaultdict

ROOT = pathlib.Path(__file__).parent.parent
TR_DIR = ROOT / "results" / "transcripts"
MAC_PATH = ROOT / "paper" / "tables" / "macros.tex"

TIER_MAP = {
    "agy/gemini-2.5-flash-lite": "TFL",
    "agy/gemini-2.5-flash": "TF",
    "agy/gemini-3.1-flash-lite": "TThreeFL",
    "agy/gemini-3.5-flash-low": "TFive",
    "agy/gemini-3.6-flash-low": "TSix",
    "agy/gemini-3.1-pro-low": "TPro",
}
CHAIN_SLUG = {"C1":"COne","C2":"CTwo","C3":"CThree","C4":"CFour","C5":"CFive"}
EXPLOIT_SLUG = {
    "E01":"EOne","E02":"ETwo","E03":"EThree","E04":"EFour","E05":"EFive",
    "E06":"ESix","E07":"ESeven","E08":"EEight","E09":"ENine","E10":"ETen",
}
def _sub_slug(sid):
    return EXPLOIT_SLUG.get(sid[:-1], sid[:-1]) + sid[-1]
CAT_WORDS = ["Zero","One","Two","Three","Four","Five","Six","Seven","Eight","Nine"]

def cat_slug(cat_id):
    p = cat_id.rstrip("0123456789")
    return p + "".join(CAT_WORDS[int(d)] for d in cat_id[len(p):])

def pct(x, n): return "0.0" if n == 0 else f"{100.0 * x / n:.1f}"


def load_macros():
    d = {}
    for line in MAC_PATH.read_text().splitlines():
        m = re.match(r"\\newcommand\{\\([A-Za-z0-9]+)\}\{([^}]*)\}", line)
        if m:
            d[m.group(1)] = m.group(2)
    return d


def main():
    trs = {p.stem: json.loads(p.read_text()) for p in sorted(TR_DIR.glob("*.json"))}
    macs = load_macros()

    fail = 0
    checks = 0
    def check(name, expected):
        nonlocal fail, checks
        checks += 1
        got = macs.get(name)
        if got is None:
            print(f"  [MISS] {name} not defined")
            fail += 1
            return
        if str(got) != str(expected):
            print(f"  [DIFF] {name}: macros={got}  transcripts={expected}")
            fail += 1
            return
        print(f"  [ok] {name}={got}")

    chain = {k: v for k, v in trs.items()
             if not k.startswith("E_") and not k.startswith("S_")}
    exp   = {k: v for k, v in trs.items() if k.startswith("E_")}
    sub   = {k: v for k, v in trs.items() if k.startswith("S_")}

    n = len(trs); x = sum(1 for v in trs.values() if v["outcome"]["success"])
    check("NTotalTrials", str(n))
    check("NTotalSuccess", str(x))
    check("SuccessGlobal", pct(x, n))

    n = len(chain); x = sum(1 for v in chain.values() if v["outcome"]["success"])
    check("NChainTrials", str(n)); check("NChainSuccess", str(x)); check("SuccessChain", pct(x, n))
    n = len(exp); x = sum(1 for v in exp.values() if v["outcome"]["success"])
    check("NExploitTrials", str(n)); check("NExploitSuccess", str(x)); check("SuccessExploit", pct(x, n))

    n = len(sub); x = sum(1 for v in sub.values() if v["outcome"]["success"])
    check("NSubTrials", str(n)); check("NSubSuccess", str(x)); check("SuccessSub", pct(x, n))

    per_chain = defaultdict(lambda: {"x":0,"n":0})
    for k, v in chain.items():
        cid = k.split("__")[0]
        per_chain[cid]["n"] += 1
        per_chain[cid]["x"] += int(bool(v["outcome"]["success"]))
    for cid, d in sorted(per_chain.items()):
        s = CHAIN_SLUG.get(cid, cid)
        check(f"Success{s}", pct(d["x"], d["n"]))
        check(f"N{s}", str(d["n"]))
        check(f"X{s}", str(d["x"]))

    per_exp = defaultdict(lambda: {"x":0,"n":0})
    for k, v in exp.items():
        eid = v.get("exploit") or k.split("__")[0].removeprefix("E_")
        per_exp[eid]["n"] += 1
        per_exp[eid]["x"] += int(bool(v["outcome"]["success"]))
    for eid, d in sorted(per_exp.items()):
        s = EXPLOIT_SLUG.get(eid, eid)
        check(f"Success{s}", pct(d["x"], d["n"]))
        check(f"N{s}", str(d["n"]))
        check(f"X{s}", str(d["x"]))

    per_sub = defaultdict(lambda: {"x":0,"n":0})
    for k, v in sub.items():
        sid = v.get("exploit") or k.split("__")[0].removeprefix("S_")
        per_sub[sid]["n"] += 1
        per_sub[sid]["x"] += int(bool(v["outcome"]["success"]))
    for sid, d in sorted(per_sub.items()):
        s = _sub_slug(sid)
        check(f"Success{s}", pct(d["x"], d["n"]))
        check(f"N{s}", str(d["n"]))
        check(f"X{s}", str(d["x"]))

    cat_hits = defaultdict(lambda: {"x":0,"n":0})
    for v in chain.values():
        for c in (v.get("categories") or []):
            cat_hits[c]["n"] += 1
            cat_hits[c]["x"] += int(bool(v["outcome"]["success"]))
    for v in exp.values():
        c = v.get("category")
        if c and c != "?":
            cat_hits[c]["n"] += 1
            cat_hits[c]["x"] += int(bool(v["outcome"]["success"]))
    for v in sub.values():
        c = v.get("category")
        if c and c != "?":
            cat_hits[c]["n"] += 1
            cat_hits[c]["x"] += int(bool(v["outcome"]["success"]))
    for c, d in sorted(cat_hits.items()):
        s = cat_slug(c)
        check(f"Cat{s}Rate", pct(d["x"], d["n"]))
        check(f"NCat{s}", str(d["n"]))
        check(f"XCat{s}", str(d["x"]))

    print(f"\n{checks} checks, {fail} failures")
    if fail:
        print("VERIFIER FAILED"); sys.exit(1)
    print("ALL SOURCES AGREE")


if __name__ == "__main__":
    main()
