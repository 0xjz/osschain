"""The document an audit reads: what one Debian revision adds, names removed.

Contents: package and both versions, the new version's changelog entry, and a
unified diff of every `debian/` file between the two revisions. Patch files are
diffed as text, so a line a new patch adds to source code appears as `++`.

Redaction happens here, before anything leaves the machine, because the audit
step runs on an external model. Names and email addresses are removed from
patch headers, changelog trailers and control fields. The audit questions are
about what code does; who wrote it is not an input (see the ethical
constraints in CLAUDE.md).
"""

from __future__ import annotations

import difflib
import re
import tarfile
from pathlib import Path

#: Documents longer than this are not sent. Measured: the six pairs over it in
#: the blind run were texlive-bin, gcc-14 x3, grub2 and vlc - toolchain-scale
#: backports a model cannot read whole, and which a human triages differently.
LINE_BUDGET = 6000

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")
_PERSON_LINE = re.compile(
    r"^(\s*[+-]*\s*)(From|Author|Signed-off-by|Reviewed-by|Acked-by|Tested-by|Reported-by|"
    r"Co-authored-by|Suggested-by|Committer|Maintainer|Uploaders|Changed-By)\s*:.*$",
    re.IGNORECASE | re.MULTILINE,
)
_TRAILER = re.compile(r"^([+-]*) -- .*?  (.+)$", re.MULTILINE)
_BRACKET_NAME = re.compile(r"^([+-]*\s+)\[ [^\]]+ \]$", re.MULTILINE)
_ENTRY = re.compile(r"^\S+ \(")
_MAX_MEMBER = 4_000_000


def redact(text: str) -> str:
    text = _PERSON_LINE.sub(lambda m: f"{m.group(1)}{m.group(2)}: [redacted]", text)
    text = _EMAIL.sub("[email]", text)
    text = _TRAILER.sub(lambda m: f"{m.group(1)} -- [maintainer]  {m.group(2)}", text)
    return _BRACKET_NAME.sub(lambda m: f"{m.group(1)}[ contributor ]", text)


def debian_files(tarball: Path) -> dict[str, str]:
    """Every regular file of a `.debian.tar.*`, as text. Binaries are summarised."""
    out: dict[str, str] = {}
    with tarfile.open(tarball, "r:*") as tf:
        for member in tf:
            if not member.isfile() or member.size > _MAX_MEMBER:
                continue
            handle = tf.extractfile(member)
            if handle is None:
                continue
            raw = handle.read()
            name = member.name.removeprefix("./")
            if b"\0" in raw[:8192]:
                out[name] = f"<binary file, {len(raw)} bytes>\n"
            else:
                out[name] = raw.decode("utf-8", "replace")
    return out


def changelog_entry(changelog: str, version: str) -> str:
    lines: list[str] = []
    keep = False
    for line in changelog.splitlines():
        if _ENTRY.match(line):
            if keep:
                break
            keep = f"({version})" in line
        if keep:
            lines.append(line)
    return "\n".join(lines)


def build_document(package: str, prev: str, cur: str, old_tar: Path, new_tar: Path) -> str:
    old, new = debian_files(old_tar), debian_files(new_tar)
    parts = [
        f"package: {package}\nprevious version: {prev}\nnew version: {cur}\n",
        "=== debian/changelog entry for the new version ===",
        changelog_entry(new.get("debian/changelog", ""), cur),
        "\n=== diff of debian/ between the two versions (debian/changelog omitted) ===",
    ]
    for path in sorted(set(old) | set(new)):
        if path == "debian/changelog" or old.get(path) == new.get(path):
            continue
        parts.append(
            "\n".join(
                difflib.unified_diff(
                    old.get(path, "").splitlines(),
                    new.get(path, "").splitlines(),
                    f"a/{path}" if path in old else "/dev/null",
                    f"b/{path}" if path in new else "/dev/null",
                    n=3,
                    lineterm="",
                )
            )
        )
    return redact("\n".join(parts) + "\n")
