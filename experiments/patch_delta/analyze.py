"""Rank anacron 2.3-45 -> 2.3-46 among all pairs, per pre-registered metric."""

import json
import sys
from collections import Counter

rows = [json.loads(line) for line in open(sys.argv[1])]
status = Counter(
    "error"
    if "error" in r
    else "no_pairs"
    if "no_pairs" in r
    else "missing"
    if r.get("missing")
    else "ok"
    for r in rows
)
pairs = [r for r in rows if "new_code_lines" in r]
print(f"packages: {len({r['pkg'] for r in rows})}  row status: {dict(status)}")
print(f"pairs measured: {len(pairs)}  revision-only: {sum(r['revision_only'] for r in pairs)}")
print(f"pairs with zero new code lines: {sum(r['new_code_lines'] == 0 for r in pairs)}")


def is_target(r):
    return r["pkg"] == "anacron" and r["cur"] == "2.3-46"


for cut, subset in (("all", pairs), ("revision-only", [r for r in pairs if r["revision_only"]])):
    for metric in ("new_code_lines", "new_code_files"):
        ordered = sorted(subset, key=lambda r: -r[metric])
        target = next(r for r in ordered if is_target(r))
        # rank = 1 + pairs strictly above; ties reported explicitly
        above = sum(r[metric] > target[metric] for r in ordered)
        tied = sum(r[metric] == target[metric] for r in ordered) - 1
        print(
            f"\n[{cut}] {metric}: anacron 2.3-46 = {target[metric]}, rank {above + 1} "
            f"of {len(ordered)} (ties {tied})  top {100 * (above + 1) / len(ordered):.2f}%"
        )
        for r in ordered[:15]:
            mark = "  <==" if is_target(r) else ""
            print(
                f"   {r[metric]:6}  {r['pkg']:24} {r['prev']} -> {r['cur']}  {r['date']}"
                f"  rev_only={r['revision_only']}  {','.join(r['files'][:4])}{mark}"
            )

both = [r for r in pairs if r["revision_only"] and r["new_code_files"] > 0]
print(
    f"\nrevision-only pairs that create any code file: {len(both)} "
    f"({len({r['pkg'] for r in both})} packages)"
)
