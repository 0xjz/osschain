"""Revision-to-revision growth of a distribution patch series (Model C).

The anacron 2.3-46 backdoor (CVE-2026-159651) sat in `debian/patches` for 371
days. The orig tarball had not changed since 2005, so T1a and T1b never looked,
and the snapshot patch basis (`analyze/patches.py`) reported the same single
Makefile finding on the clean and the backdoored revision alike - it inventories
a series, it does not compare two of them.

What did move was the *amount of new code* the series carried. Measured over
6,326 version pairs of the 1,000 most-installed sid packages
(`docs/m3-patch-delta.md`), 2.3-46 added 1,456 code lines and four new code
files to the series, eleventh of all pairs and first in its week by 1,456 to 17.

**This is a prioritiser, not a detector.** Large deltas are overwhelmingly
legitimate - glibc and gcc stable-branch backports fill the top of the ranking.
A pair that trips a trigger is a candidate for a human (or a human-supervised
audit) to read; it says nothing about the artifact beyond its size, and nothing
at all about whoever wrote it.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass

from .patches import parse_unified_diff
from .reachability import Reach, reachability

#: A single pair adding at least this many code lines is a candidate. Chosen on
#: two years of sid history: 0.73 pairs/week cross it, anacron is 4.9x over it.
LINE_THRESHOLD = 300

#: Lines accumulated across this many days are also a candidate, so splitting a
#: payload over several small uploads does not walk under LINE_THRESHOLD. Added
#: 8 candidates over two years on top of the per-pair triggers.
CUMULATIVE_DAYS = 90

#: Trigger names. Each says which measurement crossed, not what it means.
LINES = "new_code_lines"
NEW_FILE_IN_REVISION = "revision_only_new_code_file"
CUMULATIVE = "cumulative_new_code_lines"

_PKGDIR = re.compile(r"^[^/]+-\d[^/]*$")
_NEWFILE = re.compile(r"^--- (?:a/)?/dev/null\s*$")


def normalise_path(path: str) -> str:
    """Strip the prefix patch tools put in front of a path.

    `a/`, `b/`, `orig/` and `anacron-2.3/` all name the same file, and a series
    refreshed between revisions often switches between them. Without this a
    refresh shows up as every line being new.
    """
    parts = path.split("/")
    if len(parts) > 1 and (parts[0] in ("a", "b", "orig", "new", "old") or _PKGDIR.match(parts[0])):
        parts = parts[1:]
    return "/".join(parts)


@dataclass(frozen=True)
class PatchProfile:
    """What one revision's patch series adds to the build, per target file.

    ``added`` is a multiset so that a line added twice counts twice, and a line
    moved from one patch to another within the same file does not count at all.
    """

    added: dict[str, Counter[str]]
    created: frozenset[str]


def profile(patches: dict[str, bytes]) -> PatchProfile:
    """Profile a series as returned by `ubuntu.read_debian_patches`.

    Only files that reach at least SOURCE count: translations and documentation
    deliver nothing at runtime. Blank lines are ignored so whitespace churn in a
    refresh does not register as growth.
    """
    added: dict[str, Counter[str]] = {}
    created: set[str] = set()
    for name, content in patches.items():
        for hunk in parse_unified_diff(name, content):
            if hunk.reach < Reach.SOURCE:
                continue
            counter = added.setdefault(normalise_path(hunk.path), Counter())
            counter.update(line for line in hunk.added if line.strip())
        lines = content.decode("utf-8", "replace").splitlines()
        for i, line in enumerate(lines[:-1]):
            if not (_NEWFILE.match(line) and lines[i + 1].startswith("+++ ")):
                continue
            target = lines[i + 1][4:].split("\t")[0].strip().removeprefix("b/")
            if target != "/dev/null" and reachability(target) >= Reach.SOURCE:
                created.add(normalise_path(target))
    return PatchProfile(added, frozenset(created))


@dataclass(frozen=True)
class Delta:
    new_code_lines: int
    #: Code files the new series creates that the old one did not.
    new_code_files: tuple[str, ...]
    #: The files carrying most of the new lines, largest first. For the report.
    top_paths: tuple[tuple[str, int], ...]


def delta(old: PatchProfile, new: PatchProfile, *, top: int = 5) -> Delta:
    per_path = {
        path: (counter - old.added.get(path, Counter())).total()
        for path, counter in new.added.items()
    }
    ranked = sorted(((p, n) for p, n in per_path.items() if n), key=lambda x: (-x[1], x[0]))
    return Delta(
        new_code_lines=sum(per_path.values()),
        new_code_files=tuple(sorted(new.created - old.created)),
        top_paths=tuple(ranked[:top]),
    )


def upstream_version(version: str) -> str:
    """The upstream part of a Debian version: no epoch, no Debian revision."""
    version = version.split(":", 1)[-1]
    return version.rsplit("-", 1)[0] if "-" in version else version


def is_revision_only(prev: str, cur: str) -> bool:
    """True when only the Debian revision moved, so the orig tarball did not.

    These pairs are the blind spot: every tarball check skips them correctly, and
    every change they carry lives in the series.
    """
    return upstream_version(prev) == upstream_version(cur)


def triggers(d: Delta, *, revision_only: bool, cumulative_lines: int) -> tuple[str, ...]:
    """Which measurements crossed their threshold. Empty means not a candidate.

    ``cumulative_lines`` includes this pair. The cumulative trigger only fires
    when the pair itself did not, so one large upload is not reported twice.
    """
    fired: list[str] = []
    if d.new_code_lines >= LINE_THRESHOLD:
        fired.append(LINES)
    if revision_only and d.new_code_files:
        fired.append(NEW_FILE_IN_REVISION)
    if not fired and d.new_code_lines and cumulative_lines >= LINE_THRESHOLD:
        fired.append(CUMULATIVE)
    return tuple(fired)


@dataclass(frozen=True)
class Provenance:
    """How much of a pair's new code is published at the commits its patches cite.

    Every new line lands in exactly one bucket, so the five counts add up to
    `new_lines`, which equals `Delta.new_code_lines` for the same pair.

    `found` means "present at the cited URL", which the patch author chose (see
    `collect/commits.py` for why that is weaker than it sounds). It is reported
    next to the candidate and never used to remove one.
    """

    new_lines: int
    #: In a patch whose cited commit was fetched, and present in that commit.
    found: int
    #: In a patch whose cited commit was fetched, but absent from it.
    not_found: int
    #: In a patch that cites no commit this check can read.
    uncited: int
    #: In a patch whose citation could not be fetched.
    unfetched: int
    #: Repositories the found lines came from, for a human to recognise.
    repos: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "new_lines": self.new_lines,
            "found": self.found,
            "not_found": self.not_found,
            "uncited": self.uncited,
            "unfetched": self.unfetched,
            "repos": list(self.repos),
        }


def _commit_added(text: str) -> Counter[str]:
    return Counter(
        line[1:].rstrip()
        for line in text.splitlines()
        if line.startswith("+") and not line.startswith("+++") and line[1:].strip()
    )


def provenance(
    patches: dict[str, bytes],
    old: PatchProfile,
    cited: dict[str, list[tuple[str, str | None]]],
) -> Provenance:
    """Attribute each new line to the commit its own patch cites, if any.

    ``cited`` maps a patch name to ``(repo, commit patch text or None)`` for
    every commit that patch cites. Lines already carried by the old series are
    consumed first, in series order, so only the lines this revision adds are
    counted.
    """
    remaining = {path: Counter(c) for path, c in old.added.items()}
    found = not_found = uncited = unfetched = 0
    repos: set[str] = set()
    for name, content in patches.items():
        new_here: list[str] = []
        for hunk in parse_unified_diff(name, content):
            if hunk.reach < Reach.SOURCE:
                continue
            carried = remaining.setdefault(normalise_path(hunk.path), Counter())
            for line in hunk.added:
                if not line.strip():
                    continue
                if carried[line] > 0:
                    carried[line] -= 1
                else:
                    new_here.append(line.rstrip())
        if not new_here:
            continue
        citations = cited.get(name, [])
        texts = [(repo, text) for repo, text in citations if text is not None]
        if not citations:
            uncited += len(new_here)
            continue
        if not texts:
            unfetched += len(new_here)
            continue
        upstream: Counter[str] = Counter()
        for _repo, text in texts:
            upstream |= _commit_added(text)
        hit = 0
        for line in new_here:
            if upstream[line] > 0:
                upstream[line] -= 1
                hit += 1
        found += hit
        not_found += len(new_here) - hit
        if hit:
            repos.update(repo for repo, _t in texts)
    return Provenance(
        new_lines=found + not_found + uncited + unfetched,
        found=found,
        not_found=not_found,
        uncited=uncited,
        unfetched=unfetched,
        repos=tuple(sorted(repos)),
    )
