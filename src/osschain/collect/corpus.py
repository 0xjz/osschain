"""Build the provenance corpus from the upstreams that publish vendored build content.

Every blob that has *ever* existed under a published path in these repositories is
hashed, because a release tarball may carry a copy taken from any point in that
project's history — whatever the release manager's toolchain had installed, or
whatever gnulib commit `./bootstrap` happened to pin.

Two artifacts come out of it:

- a **hash index**, which answers "is this exact file published upstream?" and
  accounts for both macros and wholesale-vendored trees such as gnulib's;
- a **line index** over macro basenames, which answers "has this line ever appeared
  in a macro of this name?" — the question that separates a distribution-patched
  toolchain file from one carrying an injected payload.

This is a collector: it acquires and hashes, and makes no judgement. Both artifacts
are consumed by ``analyze.provenance``.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import subprocess
import threading
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from ..paths import cache_dir, corpus_dir
from .upstream import mirror_repo, sha256_bytes

# Directories whose contents are published macros. Restricting to these keeps test
# fixtures and unrelated .m4 files out of the corpus: every hash added here widens
# what the analyzer treats as expected, so the corpus is kept deliberately tight.
MACRO_DIRS = {"m4", "gnulib-m4"}


@dataclass(frozen=True)
class RefSource:
    name: str
    url: str
    #: Directories whose contents this project publishes for other projects to
    #: vendor. Restricting the walk to these is also what makes it fast.
    paths: tuple[str, ...] = ("m4",)


# ``*.m4`` is listed separately from the directory names because a bare ``m4``
# pathspec matches only a top-level directory, and gettext keeps its macros under
# gettext-runtime/m4 and gettext-tools/m4. MACRO_DIRS still bounds what counts.
_MACROS = ("*.m4",)

SOURCES = (
    # gnulib is vendored wholesale by `./bootstrap` at release time, so its whole
    # published tree — not just its macros — legitimately appears in tarballs of
    # projects that never commit any of it.
    RefSource(
        "gnulib",
        "https://github.com/coreutils/gnulib.git",
        (*_MACROS, "lib", "build-aux", "tests", "modules", "top"),
    ),
    RefSource(
        "libtool", "https://github.com/autotools-mirror/libtool.git", (*_MACROS, "build-aux")
    ),
    RefSource(
        "gettext", "https://github.com/autotools-mirror/gettext.git", (*_MACROS, "build-aux")
    ),
    RefSource(
        "autoconf-archive", "https://github.com/autoconf-archive/autoconf-archive.git", _MACROS
    ),
    RefSource("automake", "https://github.com/autotools-mirror/automake.git", (*_MACROS, "lib")),
    RefSource(
        "autoconf", "https://github.com/autotools-mirror/autoconf.git", (*_MACROS, "build-aux")
    ),
)


#: Binary packages that install macros into /usr/share/aclocal, with how many
#: historical versions to pull from snapshot.debian.org.
#:
#: Upstream git is not enough on its own: every distribution patches these, and
#: the patched copy is the one `libtoolize` hands to a project. Measured over M2's
#: population, a distro-patched `libtool.m4` accounted for 16 of 43 signals.
#: Several versions are taken per package because projects release against
#: whatever toolchain their maintainer had, and one version does not cover the
#: range in the wild.
DISTRO_MACRO_PACKAGES = (
    ("libtool", 16),
    ("gettext", 12),
    ("automake-1.16", 6),
    ("pkgconf", 8),
    ("pkg-config", 4),
    ("gtk-doc-tools", 4),
    ("autoconf-archive", 4),
    ("intltool", 3),
)

SNAPSHOT = "https://snapshot.debian.org"

#: Ubuntu suites to harvest macro packages from, newest first. A project ships
#: whatever its release manager's toolchain produced, so the corpus needs the
#: range of builds in circulation — not only the current one. Older LTS releases
#: are what packages built years ago were linked against.
UBUNTU_SUITES = ("noble", "jammy", "focal")
UBUNTU_COMPONENTS = ("main", "universe")


_ZERO_OID = "0" * 40


def _published_blobs(repo: Path, paths: tuple[str, ...]) -> dict[str, str]:
    """Map git oid -> path for every blob ever stored under ``paths``.

    Walking the raw diff of every commit that touched those paths is what makes
    this tractable. ``rev-list --objects --all`` enumerates every tree in the
    repository — minutes of work on gnulib — and combining it with a pathspec does
    not help, because a pathspec filters which *commits* are walked and suppresses
    the blob paths in the output entirely.
    """
    proc = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "log",
            "--all",
            "--no-renames",
            "--raw",
            "--full-index",
            "--format=",
            "--",
            *paths,
        ],
        capture_output=True,
        timeout=3600,
        check=True,
    )
    out: dict[str, str] = {}
    for raw in proc.stdout.split(b"\n"):
        if not raw.startswith(b":") or b"\t" not in raw:
            continue
        meta, _, path_b = raw.partition(b"\t")
        fields = meta.decode("ascii", "replace").split()
        if len(fields) < 5:
            continue
        path = path_b.decode("utf-8", "replace")
        # Macros are held to a tighter rule than other published files: only the
        # directories a project actually publishes macros from count, so that a
        # stray .m4 test fixture never becomes evidence of provenance.
        if path.endswith(".m4") and ("/" not in path or path.rsplit("/", 2)[-2] not in MACRO_DIRS):
            continue
        # fields: :<oldmode> <newmode> <oldoid> <newoid> <status>
        # Gitlink entries name a commit, not a blob; feeding one to cat-file
        # yields a commit object whose payload would desynchronise the batch.
        if "160000" in (fields[0].lstrip(":"), fields[1]):
            continue
        for oid in (fields[2], fields[3]):
            if oid != _ZERO_OID:
                out[oid] = path
    return out


#: A macro declares its own version as ``# foo.m4 serial N``, or across two lines
#: as ``# foo.m4`` / ``# serial N``. Both forms occur in gnulib.
_SERIAL_INLINE = re.compile(rb"^#\s*(\S+\.m4)\s+serial\s+(\d+)", re.M)
_SERIAL_OWN_LINE = re.compile(rb"^#\s*serial\s+(\d+)", re.M)

#: Only the header is inspected. A `serial` mentioned further down is prose.
_SERIAL_HEAD = 800


def declared_serial(data: bytes) -> int | None:
    """The version this macro claims for itself, if it declares one.

    ``aclocal`` resolves duplicate macros by preferring the highest serial, so
    this number decides which copy of a macro actually reaches ``configure``.
    """
    head = data[:_SERIAL_HEAD]
    match = _SERIAL_INLINE.search(head)
    if match:
        return int(match.group(2))
    match = _SERIAL_OWN_LINE.search(head)
    return int(match.group(1)) if match else None


def _is_binary(data: bytes) -> bool:
    return b"\0" in data[:8192]


#: The macros a file defines are its identity. Two files can share a filename and
#: have nothing to do with each other — sudo's `m4/visibility.m4` defines
#: SUDO_SYMBOL_VISIBILITY while gnulib's defines gl_VISIBILITY.
_DEFUN = re.compile(rb"^\s*(?:AC_DEFUN|AU_DEFUN|AC_DEFUN_ONCE)\(\[([A-Za-z0-9_]+)\]", re.M)


def defined_macros(data: bytes) -> set[str]:
    return {m.decode("ascii", "replace") for m in _DEFUN.findall(data)}


def _current_macro_names(repo: Path) -> set[str]:
    """Macro filenames the publisher still ships at HEAD.

    A serial comparison against a name the publisher *abandoned* is meaningless:
    gnulib dropped `check-decl.m4`, `prereq.m4` and `jm-macros.m4` in 2005 and
    coreutils took them over, incrementing its own serial line ever since. Their
    serials legitimately exceed anything gnulib ever issued, and reading that as
    version inflation produced three false CRITICALs over noble main.
    """
    proc = subprocess.run(
        ["git", "-C", str(repo), "ls-tree", "-r", "--name-only", "HEAD"],
        capture_output=True,
        timeout=600,
        check=False,
    )
    return {
        line.rsplit("/", 1)[-1]
        for line in proc.stdout.decode("utf-8", "replace").splitlines()
        if line.endswith(".m4")
    }


def normalise_line(line: bytes) -> bytes:
    """Trailing whitespace and CR carry no meaning in an m4 macro.

    Without this, a CRLF checkout or an editor's trailing-space cleanup would make
    every line of a file look novel.
    """
    return line.rstrip(b" \t\r")


def line_key(line: bytes) -> str:
    return hashlib.blake2b(line, digest_size=8).hexdigest()


def content_line_keys(data: bytes) -> set[str]:
    """Line fingerprints of one macro file. Blank lines carry no provenance."""
    return {line_key(n) for raw in data.split(b"\n") if (n := normalise_line(raw)).strip()}


def _hash_blobs(
    repo: Path,
    blobs: dict[str, str],
    lines_by_name: dict[str, set[str]] | None = None,
    serials_by_name: dict[str, set[int]] | None = None,
    defuns_by_name: dict[str, set[str]] | None = None,
) -> dict[str, str]:
    """sha256 of content -> path, for each oid.

    When ``lines_by_name`` is given, every line ever seen in a macro of a given
    basename is accumulated into it. That union is what lets the analyzer ask the
    question that actually separates a backdoor from a toolchain variant: does this
    file contain a line that has never appeared in any published version of a macro
    by this name?

    stdin is fed from a thread. Writing every oid before reading any output
    deadlocks once git's stdout buffer fills, which it does well before the end
    of a repository the size of gnulib.
    """
    if not blobs:
        return {}
    proc = subprocess.Popen(
        ["git", "-C", str(repo), "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    assert proc.stdin and proc.stdout
    oids = list(blobs)

    def _feed() -> None:
        assert proc.stdin
        try:
            proc.stdin.write(("\n".join(oids) + "\n").encode())
        finally:
            proc.stdin.close()

    writer = threading.Thread(target=_feed, daemon=True)
    writer.start()

    result: dict[str, str] = {}
    for oid in oids:
        header = proc.stdout.readline().split()
        if len(header) < 3:  # "<oid> missing" — no payload follows
            continue
        # The payload must be consumed even when it is not wanted. Skipping it
        # leaves the next readline() pointing into the middle of an object, and
        # the resulting bogus length blocks the read forever.
        data = proc.stdout.read(int(header[2]))
        proc.stdout.read(1)  # trailing newline
        if header[1] != b"blob":
            continue
        path = blobs[oid]
        result[sha256_bytes(data)] = path
        # Line-index every published file, not only macros. Projects that
        # bootstrap gnulib vendor its *sources* too, and those copies drift from
        # anything gnulib ever committed — gettext ships `gnulib-lib/c-ctype.h`
        # matching none of gnulib's 37 versions byte for byte. Exact hashing
        # cannot attribute them; the same per-line union that works for macros
        # can. Keyed by basename because consumers relocate the directory
        # (`lib/` becomes `gnulib-lib/`, `gl/`, `gnu/`).
        name = path.rsplit("/", 1)[-1]
        if lines_by_name is not None and not _is_binary(data):
            lines_by_name.setdefault(name, set()).update(content_line_keys(data))
        if path.endswith(".m4"):
            if serials_by_name is not None:
                serial = declared_serial(data)
                if serial is not None:
                    serials_by_name.setdefault(name, set()).add(serial)
            if defuns_by_name is not None:
                found = defined_macros(data)
                if found:
                    defuns_by_name.setdefault(name, set()).update(found)
    writer.join()
    proc.wait()
    return result


def _snapshot_json(url: str) -> dict:
    raw = subprocess.run(["curl", "-sS", "-m", "60", url], capture_output=True).stdout
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {}


def distro_macro_debs(package: str, limit: int, *, offline: bool = False) -> list[Path]:
    """Historical .deb files for one macro-shipping package, newest first."""
    dest_dir = cache_dir("deb")
    if offline:
        return sorted(dest_dir.glob(f"{package}_*.deb"))[-limit:]

    versions = [
        r["version"] for r in _snapshot_json(f"{SNAPSHOT}/mr/package/{package}/").get("result", [])
    ][:limit]
    out: list[Path] = []
    for version in versions:
        info = _snapshot_json(
            f"{SNAPSHOT}/mr/binary/{package}/{urllib.parse.quote(version)}/binfiles?fileinfo=1"
        )
        for record in info.get("result", [])[:1]:
            digest = record.get("hash")
            names = [i["name"] for i in info.get("fileinfo", {}).get(digest, [])]
            if not names:
                continue
            dest = dest_dir / names[0]
            if not dest.exists():
                rc = subprocess.run(
                    ["curl", "-sSL", "-m", "300", "-o", str(dest), f"{SNAPSHOT}/file/{digest}"],
                    capture_output=True,
                ).returncode
                if rc != 0:
                    continue
            out.append(dest)
    return out


def ubuntu_macro_debs(*, offline: bool = False) -> list[Path]:
    """Macro-shipping .debs across several Ubuntu suites.

    Cheap next to the git mirrors — a few MB per package — and it targets the
    single largest noise source measured over the population: a distro-patched
    `libtool.m4` whose added lines say `flang / f18 ... on Debian` in as many
    words, and which pristine libtool git will never contain.
    """
    from .ubuntu import fetch_deb, fetch_index, load_binaries

    wanted = {name for name, _limit in DISTRO_MACRO_PACKAGES}
    wanted |= {"automake-1.17", "automake-1.15", "pkg-config", "libtool-bin"}
    out: list[Path] = []
    for suite in UBUNTU_SUITES:
        for component in UBUNTU_COMPONENTS:
            try:
                index = fetch_index(suite, component, "Packages", offline=offline)
                binaries = load_binaries(index)
            except Exception:
                continue
            for name in sorted(wanted & set(binaries)):
                try:
                    out.append(fetch_deb(binaries[name], offline=offline))
                except Exception:
                    continue
    return out


def _collect_distro_macros(
    hashes: dict[str, str],
    lines_by_name: dict[str, set[str]],
    serials_by_name: dict[str, set[int]],
    defuns_by_name: dict[str, set[str]],
    *,
    offline: bool = False,
) -> int:
    """Fold distribution-shipped aclocal macros into the corpus."""
    from .ubuntu import read_deb_aclocal

    added = 0

    def fold(deb: Path) -> int:
        n = 0
        for name, data in read_deb_aclocal(deb).items():
            hashes.setdefault(sha256_bytes(data), f"distro:{deb.name}/{name}")
            lines_by_name.setdefault(name, set()).update(content_line_keys(data))
            serial = declared_serial(data)
            if serial is not None:
                serials_by_name.setdefault(name, set()).add(serial)
            found = defined_macros(data)
            if found:
                defuns_by_name.setdefault(name, set()).update(found)
            n += 1
        return n

    # Anything already fetched counts too — notably the target suite's own .debs,
    # which are by definition the toolchain that built the tarballs being checked.
    ubuntu = ubuntu_macro_debs(offline=offline)
    print(f"  ubuntu suites {'/'.join(UBUNTU_SUITES)}: {len(ubuntu)} .deb")

    # Rocky ships libtool 2.4.6 where Debian ships 2.4.7, so its patched macros
    # cover builds no Debian version can account for.
    from . import rocky

    rpms = rocky.macro_rpms(offline=offline)
    from_rpm = 0
    for path in rpms:
        for name, data in rocky.read_rpm_aclocal(path).items():
            hashes.setdefault(sha256_bytes(data), f"rocky:{path.name}/{name}")
            lines_by_name.setdefault(name, set()).update(content_line_keys(data))
            serial = declared_serial(data)
            if serial is not None:
                serials_by_name.setdefault(name, set()).add(serial)
            found = defined_macros(data)
            if found:
                defuns_by_name.setdefault(name, set()).update(found)
            from_rpm += 1
    print(f"  rocky {'/'.join(rocky.RELEASES)}: {len(rpms)} .rpm -> {from_rpm} macros")
    added += from_rpm

    cached = sorted(cache_dir("deb").glob("*.deb"))
    from_cache = sum(fold(d) for d in cached)
    print(f"  distro (all cached .debs): {len(cached)} files -> {from_cache} macros")
    added += from_cache

    for package, limit in DISTRO_MACRO_PACKAGES:
        debs = distro_macro_debs(package, limit, offline=offline)
        added += sum(fold(deb) for deb in debs)
        print(f"  distro {package}: {len(debs)} .deb")
    return added


def build_corpus(
    sources: tuple[RefSource, ...] = SOURCES,
    *,
    out_path: Path | None = None,
    lines_path: Path | None = None,
    offline: bool = False,
    include_distro: bool = True,
) -> tuple[Path, Path]:
    """Fetch/refresh each source and write both corpus artifacts. Idempotent.

    Two files, because they have different lifetimes. The hash index is small and
    ships with the repository. The line index is large, is derived entirely from
    the mirrors, and lives in the cache.
    """
    out_path = out_path or (corpus_dir() / "corpus.json.gz")
    lines_path = lines_path or (corpus_dir() / "m4_lines.json.gz")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    hashes: dict[str, str] = {}
    lines_by_name: dict[str, set[str]] = {}
    serials_by_name: dict[str, set[int]] = {}
    defuns_by_name: dict[str, set[str]] = {}
    live_names: set[str] = set()
    meta: dict[str, str] = {}
    for src in sources:
        try:
            repo = mirror_repo(src.url, src.name, offline=offline)
        except (FileNotFoundError, subprocess.CalledProcessError) as exc:
            print(f"  {src.name}: skipped ({type(exc).__name__})")
            continue
        live_names |= _current_macro_names(repo)
        blobs = _published_blobs(repo, src.paths)
        by_hash = _hash_blobs(repo, blobs, lines_by_name, serials_by_name, defuns_by_name)
        for h, path in by_hash.items():
            hashes.setdefault(h, f"{src.name}:{path}")
        head = (
            subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD"],
                capture_output=True,
                check=False,
            )
            .stdout.decode()
            .strip()
        )
        meta[src.name] = head
        print(f"  {src.name}: {len(blobs)} blobs -> {len(by_hash)} distinct contents")

    if include_distro:
        n = _collect_distro_macros(
            hashes, lines_by_name, serials_by_name, defuns_by_name, offline=offline
        )
        print(f"  distro macros folded in: {n}")

    with gzip.open(out_path, "wt") as fh:
        json.dump(
            {
                "sources": meta,
                "hashes": hashes,
                "serials": {n: sorted(v) for n, v in serials_by_name.items()},
                "defuns": {n: sorted(v) for n, v in defuns_by_name.items()},
                "live_names": sorted(live_names),
            },
            fh,
            sort_keys=True,
        )
    with gzip.open(lines_path, "wt") as fh:
        json.dump({name: sorted(keys) for name, keys in lines_by_name.items()}, fh)
    print(f"  line index: {len(lines_by_name)} macro names")
    print(f"  serial index: {len(serials_by_name)} macro names declare a serial")
    print(f"  defun index: {len(defuns_by_name)} macro names define AC_ macros")
    print(f"  still published at HEAD: {len(live_names)} macro names")
    return out_path, lines_path
