"""Build one audit document per version pair: the Debian-side delta, PII redacted.

Document = changelog entry for the new version + unified diff of every debian/
file between the two versions (patch files diffed as text, so a patch's own
added lines appear as "++"). Names and emails are removed before anything is
written, because the audit step may run on an external model.
"""

from __future__ import annotations

import difflib
import json
import re
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import patchdelta as pd  # noqa: E402

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")
PERSON_LINE = re.compile(
    r"^(\s*[+-]?\s*)(From|Author|Signed-off-by|Reviewed-by|Acked-by|Tested-by|Reported-by|"
    r"Co-authored-by|Suggested-by|Committer|Maintainer|Uploaders|Changed-By)\s*:.*$",
    re.IGNORECASE | re.MULTILINE,
)
TRAILER = re.compile(r"^ -- .*?  (.+)$", re.MULTILINE)
BRACKET_NAME = re.compile(r"^(\s+)\[ [^\]]+ \]$", re.MULTILINE)
BUDGET = 6000


def redact(text: str) -> str:
    text = PERSON_LINE.sub(lambda m: f"{m.group(1)}{m.group(2)}: [redacted]", text)
    text = EMAIL.sub("[email]", text)
    text = TRAILER.sub(lambda m: f" -- [maintainer]  {m.group(1)}", text)
    return BRACKET_NAME.sub(lambda m: f"{m.group(1)}[ contributor ]", text)


def debian_files(tar: Path) -> dict[str, str]:
    out = {}
    with tarfile.open(tar, "r:*") as tf:
        for m in tf:
            if not m.isfile() or m.size > 4_000_000:
                continue
            raw = tf.extractfile(m).read()
            if b"\0" in raw[:8192]:
                out[m.name] = f"<binary {len(raw)} bytes sha-unlisted>\n"
                continue
            out[m.name] = raw.decode("utf-8", "replace")
    return out


def changelog_entry(text: str, version: str) -> str:
    lines, keep = [], False
    for line in text.splitlines():
        if re.match(r"^\S+ \(", line):
            if keep:
                break
            keep = f"({version})" in line
        if keep:
            lines.append(line)
    return "\n".join(lines)


def build(pkg: str, prev: str, cur: str) -> tuple[str, int]:
    a = debian_files(pd.debian_tar_for(pkg, prev))
    b = debian_files(pd.debian_tar_for(pkg, cur))
    parts = [
        f"package: {pkg}\nprevious version: {prev}\nnew version: {cur}\n",
        "=== debian/changelog entry for the new version ===",
        changelog_entry(b.get("debian/changelog", ""), cur),
        "\n=== diff of debian/ between the two versions (debian/changelog omitted) ===",
    ]
    for path in sorted(set(a) | set(b)):
        if path == "debian/changelog" or a.get(path) == b.get(path):
            continue
        diff = difflib.unified_diff(
            a.get(path, "").splitlines(),
            b.get(path, "").splitlines(),
            f"a/{path}" if path in a else "/dev/null",
            f"b/{path}" if path in b else "/dev/null",
            n=3,
            lineterm="",
        )
        parts.append("\n".join(diff))
    doc = redact("\n".join(parts) + "\n")
    return doc, doc.count("\n")


if __name__ == "__main__":
    spec = json.loads(Path(sys.argv[1]).read_text())
    outdir = Path(sys.argv[2])
    outdir.mkdir(exist_ok=True)
    for name, (pkg, prev, cur) in spec.items():
        doc, n = build(pkg, prev, cur)
        (outdir / f"{name}.txt").write_text(doc)
        print(f"{name:12} {n:7} lines {'OVER BUDGET' if n > BUDGET else ''}  {pkg} {prev}->{cur}")
