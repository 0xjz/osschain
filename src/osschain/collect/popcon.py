"""Install-base popularity, for ranking what to scan first.

Answers a question the ring model does not: *which packages do people actually
install?* Rings measure position in the trust graph - what a compromise would
reach. Popularity measures blast radius - how many machines it would reach. They
select different packages and both matter.

**Source is Debian, not Ubuntu.** `popcon.ubuntu.com` publishes no results; its
`by_inst` path is the submission endpoint and returns "Thanks!". Debian's dataset
is used instead, which is a substitution worth stating: it ranks the same upstream
packages by a different population's installs. For "is this widely deployed?" the
two are close enough to rank by; for anything quantitative they are not the same
number.

Popularity is a *scan priority*, never a criticality input. A package is not
important because many people installed it - see the ring model for what
criticality means here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import httpx

from ..paths import cache_dir

BY_INST = "https://popcon.debian.org/by_inst"
HTTP_TIMEOUT = 300

#: `<rank> <name> <inst> <vote> <old> <recent> <no-files> (<maintainer>)`
_ROW = re.compile(r"^\s*(\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s+")


@dataclass(frozen=True)
class PopconEntry:
    rank: int
    binary: str
    installed: int
    #: How many report using it regularly, as opposed to merely having it.
    votes: int


def fetch_ranking(*, offline: bool = False) -> Path:
    dest = cache_dir("popcon") / "by_inst"
    if dest.exists():
        return dest
    if offline:
        raise FileNotFoundError("popcon data not cached; run without --offline")
    with httpx.stream("GET", BY_INST, follow_redirects=True, timeout=HTTP_TIMEOUT) as r:
        r.raise_for_status()
        tmp = dest.with_suffix(".part")
        with tmp.open("wb") as fh:
            for chunk in r.iter_bytes(1 << 16):
                fh.write(chunk)
        tmp.replace(dest)
    return dest


def load_ranking(path: Path) -> list[PopconEntry]:
    """Parse the ranking, most-installed first."""
    out: list[PopconEntry] = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("#") or line.startswith("-"):
                continue
            match = _ROW.match(line)
            if match is None:
                continue
            rank, name, installed, votes = match.groups()
            # The tail of the file carries summary rows, not packages.
            if name.startswith("("):
                continue
            out.append(PopconEntry(int(rank), name, int(installed), int(votes)))
    return out


def top_source_packages(
    entries: list[PopconEntry], binary_to_source: dict[str, str], limit: int
) -> list[str]:
    """The ``limit`` most-installed *source* packages, in popularity order.

    Ranking is by binary package, so several entries collapse onto one source
    package; the first appearance sets its position.
    """
    seen: dict[str, None] = {}
    for entry in entries:
        source = binary_to_source.get(entry.binary)
        if source is None or source in seen:
            continue
        seen[source] = None
        if len(seen) >= limit:
            break
    return list(seen)
