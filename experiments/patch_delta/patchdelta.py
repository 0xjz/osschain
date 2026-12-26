"""Experiment: does a revision-to-revision patch-series delta rank anacron 2.3-46?

Pre-registered before any result was seen:
  population : popcon top-N source packages present in sid/main
  unit       : consecutive version pairs (prev -> cur), cur dated 2025-01-01..2026-12-26
               in the current sid debian/changelog
  metric a   : code lines newly added by the patch series (multiset diff of added
               lines per target path, Reach >= SOURCE, blank lines ignored)
  metric b   : code files the patch series newly creates (--- /dev/null)
  cut        : all pairs, and Debian-revision-only pairs (same upstream version)

Reads tarballs only; nothing downloaded is executed. Changelog author lines are
not parsed or stored - only version and date.
"""

from __future__ import annotations

import json
import re
import sys
import tarfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path

import httpx

from osschain.analyze.patches import parse_unified_diff
from osschain.analyze.reachability import Reach
from osschain.collect import popcon, ubuntu
from osschain.paths import cache_dir

SNAP = "https://snapshot.debian.org"
WINDOW = (datetime(2025, 1, 1, tzinfo=UTC), datetime(2026, 12, 27, tzinfo=UTC))
CACHE = cache_dir("debian-tar-history")
META = cache_dir("snapshot-srcfiles")
client = httpx.Client(
    timeout=60, follow_redirects=True, headers={"User-Agent": "osschain-research"}
)
lock = threading.Lock()


def get(url: str) -> httpx.Response | None:
    for attempt in range(6):
        try:
            r = client.get(url)
        except httpx.HTTPError:
            time.sleep(2**attempt)
            continue
        if r.status_code == 404:
            return None
        if r.status_code in (429, 500, 502, 503, 504):
            with lock:
                print(
                    f"  rate/server {r.status_code} on {url}, backoff {2**attempt}s",
                    file=sys.stderr,
                )
            time.sleep(2**attempt)
            continue
        r.raise_for_status()
        return r
    return None


_ENTRY = re.compile(r"^(\S+) \(([^)]+)\) ")
_TRAILER = re.compile(r"^ -- .*?>  (.+)$")


def changelog_versions(debian_tar: Path) -> list[tuple[str, datetime]]:
    """(version, date) newest first, from debian/changelog. Authors are discarded."""
    with tarfile.open(debian_tar, "r:*") as tf:
        member = next((m for m in tf if m.name.endswith("debian/changelog") and m.isfile()), None)
        if member is None:
            return []
        text = tf.extractfile(member).read().decode("utf-8", "replace")
    out, version = [], None
    for line in text.splitlines():
        m = _ENTRY.match(line)
        if m:
            version = m.group(2)
            continue
        t = _TRAILER.match(line)
        if t and version:
            try:
                d = parsedate_to_datetime(t.group(1).strip())
                out.append((version, d if d.tzinfo else d.replace(tzinfo=UTC)))
            except (TypeError, ValueError):
                pass
            version = None
    return out


def srcfiles(src: str, version: str) -> dict | None:
    key = META / f"{src}_{version.replace(':', '%3a')}.json"
    if key.exists():
        return json.loads(key.read_text()) or None
    r = get(f"{SNAP}/mr/package/{src}/{version}/srcfiles?fileinfo=1")
    data = r.json() if r is not None else {}
    key.write_text(json.dumps(data))
    return data or None


def debian_tar_for(src: str, version: str) -> Path | None:
    info = srcfiles(src, version)
    if not info:
        return None
    for h, entries in info.get("fileinfo", {}).items():
        if any(".debian.tar." in e["name"] for e in entries):
            dest = CACHE / h
            if not dest.exists():
                r = get(f"{SNAP}/file/{h}")
                if r is None:
                    return None
                tmp = dest.with_suffix(".part")
                tmp.write_bytes(r.content)
                tmp.replace(dest)
            return dest
    return None


_PKGDIR = re.compile(r"^[^/]+-\d[^/]*$")


def norm(path: str) -> str:
    parts = path.split("/")
    if len(parts) > 1 and (parts[0] in ("a", "b", "orig", "new", "old") or _PKGDIR.match(parts[0])):
        parts = parts[1:]
    return "/".join(parts)


_NEWFILE = re.compile(r"^--- (?:a/)?/dev/null\s*$")


def profile(debian_tar: Path) -> tuple[dict[str, Counter], set[str]]:
    patches = ubuntu.read_debian_patches(debian_tar)
    added: dict[str, Counter] = {}
    created: set[str] = set()
    for name, content in patches.items():
        for h in parse_unified_diff(name, content):
            if h.reach < Reach.SOURCE:
                continue
            c = added.setdefault(norm(h.path), Counter())
            c.update(line for line in h.added if line.strip())
        lines = content.decode("utf-8", "replace").splitlines()
        for i, line in enumerate(lines[:-1]):
            if _NEWFILE.match(line) and lines[i + 1].startswith("+++ "):
                p = lines[i + 1][4:].split("\t")[0].strip().removeprefix("b/")
                if p != "/dev/null":
                    from osschain.analyze.reachability import reachability

                    if reachability(p) >= Reach.SOURCE:
                        created.add(norm(p))
    return added, created


def upstream(v: str) -> str:
    v = v.split(":", 1)[-1]
    return v.rsplit("-", 1)[0] if "-" in v else v


def run_package(src: ubuntu.SourcePackage) -> list[dict]:
    current = ubuntu.fetch_debian_tarball(src, dist="debian")
    if current is None:
        return []
    versions = changelog_versions(current)
    rows = []
    # versions newest first; a pair is (versions[i+1] -> versions[i])
    pairs = [
        (versions[i + 1][0], versions[i][0], versions[i][1])
        for i in range(len(versions) - 1)
        if WINDOW[0] <= versions[i][1] < WINDOW[1]
    ]
    profiles: dict[str, tuple | None] = {}

    def prof(v):
        if v not in profiles:
            tar = debian_tar_for(src.name, v)
            profiles[v] = profile(tar) if tar else None
        return profiles[v]

    for prev, cur, date in pairs:
        a, b = prof(prev), prof(cur)
        if a is None or b is None:
            rows.append({"pkg": src.name, "prev": prev, "cur": cur, "missing": True})
            continue
        (old_added, old_created), (new_added, new_created) = a, b
        new_lines = sum(
            (c - old_added.get(path, Counter())).total() for path, c in new_added.items()
        )
        rows.append(
            {
                "pkg": src.name,
                "prev": prev,
                "cur": cur,
                "date": date.date().isoformat(),
                "revision_only": upstream(prev) == upstream(cur),
                "new_code_lines": new_lines,
                "new_code_files": len(new_created - old_created),
                "files": sorted(new_created - old_created)[:10],
            }
        )
    return rows


def main(top: int, out: Path) -> None:
    sources = ubuntu.load_suite_sources("sid", "main", dist="debian")
    binaries = ubuntu.load_suite_binaries("sid", "main", dist="debian")
    b2s = {n: b.source for n, b in binaries.items()}
    ranked = [
        n
        for n in popcon.top_source_packages(
            popcon.load_ranking(popcon.fetch_ranking()), b2s, top * 2
        )
        if n in sources
    ][:top]
    quilt = [sources[n] for n in ranked if sources[n].format == "3.0 (quilt)"]
    print(f"{len(ranked)} popcon top, {len(quilt)} in 3.0 (quilt)", file=sys.stderr)
    done = (
        {json.loads(row)["pkg"] for row in out.read_text().splitlines()} if out.exists() else set()
    )
    todo = [s for s in quilt if s.name not in done]
    start = time.time()
    with out.open("a") as fh, ThreadPoolExecutor(4) as pool:
        for i, rows in enumerate(pool.map(safe, todo), 1):
            with lock:
                for row in rows:
                    fh.write(json.dumps(row) + "\n")
                fh.flush()
            if i % 25 == 0:
                print(f"  {i}/{len(todo)} packages, {time.time() - start:.0f}s", file=sys.stderr)


def safe(src):
    try:
        rows = run_package(src)
        return rows or [{"pkg": src.name, "no_pairs": True}]
    except Exception as exc:  # noqa: BLE001 - an experiment records, it does not stop
        return [{"pkg": src.name, "error": repr(exc)[:200]}]


if __name__ == "__main__":
    main(int(sys.argv[1]), Path(sys.argv[2]))
