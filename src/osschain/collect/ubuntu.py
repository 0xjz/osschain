"""Ubuntu archive metadata: Sources, Packages, and .deb contents.

Collectors return raw data and never interpret it. Everything is written to
``data/cache/`` before parsing and every fetch is idempotent.

The archive indices are the authority on *what actually reaches users*, which is
a different question from what upstream declares — see core design principle 3.
"""

from __future__ import annotations

import dataclasses
import gzip
import lzma
import subprocess
import tarfile
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from ..paths import cache_dir

MIRROR = "http://archive.ubuntu.com/ubuntu"
HTTP_TIMEOUT = 300


@dataclass(frozen=True)
class Distro:
    """One Debian-family archive.

    The data model is shared - RFC822 stanzas, `Priority`, pool layout, orig plus
    `.debian.tar` - so the population and T1b paths need no distro-specific code.
    Three things differ and all three are fatal if assumed:

    * **Index compression.** Debian publishes `Sources.xz` and no longer publishes
      `Sources.gz`; Ubuntu publishes `.gz`. Guessing returns 404.
    * **Where security lives.** Ubuntu serves `-security` from the same mirror as
      everything else. Debian serves it from a different host *and* a different
      archive root (`security.debian.org/debian-security`).
    * **Pool host for files.** Follows from the above: a file named only by the
      security index may not exist on the main mirror.
    """

    name: str
    mirror: str
    #: Where `<suite>-security` is published, when that is not `mirror`.
    security_mirror: str = ""
    index_suffix: str = "gz"
    #: Suites whose release pocket is frozen and which therefore have overlays.
    overlay_pockets: tuple[str, ...] = ("updates", "security")

    def mirror_for(self, suite: str) -> str:
        if suite.endswith("-security") and self.security_mirror:
            return self.security_mirror
        return self.mirror


DISTROS = {
    "ubuntu": Distro("ubuntu", "http://archive.ubuntu.com/ubuntu"),
    "debian": Distro(
        "debian",
        "https://deb.debian.org/debian",
        security_mirror="https://security.debian.org/debian-security",
        index_suffix="xz",
    ),
}


def distro(name: str) -> Distro:
    if name not in DISTROS:
        raise ValueError(f"unknown distribution {name!r}; known: {', '.join(sorted(DISTROS))}")
    return DISTROS[name]


# --------------------------------------------------------------------------
# index acquisition
# --------------------------------------------------------------------------


class PoolFileGone(FileNotFoundError):
    """A file the index lists is no longer in the pool.

    Introduced by reading the `-updates` pocket. The release pocket is frozen, so
    a cached index stays valid forever and every file it names stays in the pool;
    `-updates` replaces packages and the archive deletes what they superseded. A
    stale cached index therefore points at files that have been removed, which is
    a statement about the index rather than about the package, and has to be
    distinguishable from a network failure.
    """


def _fetch(url: str, dest: Path, *, offline: bool = False, max_age: float | None = None) -> Path:
    if dest.exists():
        fresh = max_age is None or (time.time() - dest.stat().st_mtime) < max_age
        if fresh or offline:
            return dest
    if offline:
        raise FileNotFoundError(f"not cached: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    with httpx.stream("GET", url, follow_redirects=True, timeout=HTTP_TIMEOUT) as r:
        if r.status_code == 404:
            raise PoolFileGone(url)
        r.raise_for_status()
        with tmp.open("wb") as fh:
            for chunk in r.iter_bytes(1 << 16):
                fh.write(chunk)
    tmp.replace(dest)
    return dest


#: How long a cached index stays usable. An index of a frozen release pocket never
#: goes out of date, but `-updates` publishes continuously and the pool deletes
#: what a new version supersedes, so an index cached indefinitely starts naming
#: files that no longer exist. Six hours is well inside the archive's own
#: publishing cadence and keeps a repeated sweep from re-fetching 3.5 MB per run.
INDEX_MAX_AGE = 6 * 3600


def fetch_index(
    suite: str,
    component: str,
    kind: str,
    arch: str = "amd64",
    *,
    offline: bool = False,
    max_age: float | None = INDEX_MAX_AGE,
    dist: Distro | str = "ubuntu",
) -> Path:
    """Fetch one archive index. ``kind`` is ``Sources`` or ``Packages``."""
    dist = distro(dist) if isinstance(dist, str) else dist
    ext = dist.index_suffix
    if kind == "Sources":
        rel = f"dists/{suite}/{component}/source/Sources.{ext}"
    else:
        rel = f"dists/{suite}/{component}/binary-{arch}/Packages.{ext}"
    name = f"{dist.name}_{suite}_{component}_{kind}{'' if kind == 'Sources' else '_' + arch}.{ext}"
    return _fetch(
        f"{dist.mirror_for(suite)}/{rel}",
        cache_dir(dist.name) / name,
        offline=offline,
        max_age=max_age,
    )


# --------------------------------------------------------------------------
# RFC822-style stanza parsing
# --------------------------------------------------------------------------


def parse_stanzas(path: Path) -> Iterator[dict[str, str]]:
    """Yield each stanza of a Debian control file as a flat dict.

    Continuation lines are joined with newlines; field names keep their case.
    """
    if path.name.endswith(".gz"):
        opener = gzip.open
    elif path.name.endswith(".xz"):
        opener = lzma.open  # Debian publishes Sources.xz and no longer ships .gz
    else:
        opener = open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        stanza: dict[str, str] = {}
        key = ""
        for line in fh:
            line = line.rstrip("\n")
            if not line.strip():
                if stanza:
                    yield stanza
                    stanza, key = {}, ""
                continue
            if line[0] in " \t":
                if key:
                    stanza[key] += "\n" + line.strip()
                continue
            name, _, value = line.partition(":")
            key = name.strip()
            stanza[key] = value.strip()
        if stanza:
            yield stanza


# --------------------------------------------------------------------------
# typed views over the indices
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class BinaryPackage:
    name: str
    version: str
    source: str  # source package name, resolved from Source: or defaulted
    priority: str
    section: str
    essential: bool
    depends: tuple[str, ...]
    filename: str
    size: int
    sha256: str
    #: Archive root `filename` is relative to. Set from the pocket the stanza came
    #: from; empty means the distribution's main mirror.
    mirror: str = ""


@dataclass(frozen=True)
class SourcePackage:
    name: str
    version: str
    format: str
    directory: str
    #: (filename, size, sha256) for every file in the source package
    files: tuple[tuple[str, int, str], ...] = ()
    vcs_git: str = ""
    vcs_browser: str = ""
    homepage: str = ""
    binaries: tuple[str, ...] = ()
    #: Archive root `directory` is relative to; see `BinaryPackage.mirror`.
    mirror: str = ""

    @property
    def upstream_version(self) -> str:
        """Version with the epoch and Debian revision stripped."""
        v = self.version.split(":", 1)[-1]
        return v.rsplit("-", 1)[0] if "-" in v else v

    @property
    def is_native(self) -> bool:
        return "native" in self.format

    @property
    def orig_tarball(self) -> str | None:
        for name, _size, _digest in self.files:
            if ".orig.tar" in name and not name.endswith(".asc"):
                return name
        return None


def _dep_names(field_value: str) -> tuple[str, ...]:
    """Package names from a Depends-style field, dropping versions and alternatives."""
    out: list[str] = []
    for clause in field_value.replace("\n", " ").split(","):
        clause = clause.strip()
        if not clause:
            continue
        # Take every alternative: any of them can be what actually gets installed.
        for alt in clause.split("|"):
            name = alt.strip().split()[0] if alt.strip() else ""
            name = name.split(":")[0]  # strip :any / :native multiarch qualifiers
            if name:
                out.append(name)
    return tuple(out)


def load_binaries(path: Path) -> dict[str, BinaryPackage]:
    out: dict[str, BinaryPackage] = {}
    for s in parse_stanzas(path):
        name = s.get("Package", "")
        if not name:
            continue
        # "Source: foo (1.2-3)" carries a version; the name is the first token.
        source = s.get("Source", name).split(" ")[0]
        out[name] = BinaryPackage(
            name=name,
            version=s.get("Version", ""),
            source=source,
            priority=s.get("Priority", ""),
            section=s.get("Section", ""),
            essential=s.get("Essential", "no") == "yes",
            depends=_dep_names(s.get("Depends", "")) + _dep_names(s.get("Pre-Depends", "")),
            filename=s.get("Filename", ""),
            size=int(s.get("Size", "0") or 0),
            sha256=s.get("SHA256", ""),
        )
    return out


def load_sources(path: Path) -> dict[str, SourcePackage]:
    out: dict[str, SourcePackage] = {}
    for s in parse_stanzas(path):
        name = s.get("Package", "")
        if not name:
            continue
        files: list[tuple[str, int, str]] = []
        for line in s.get("Checksums-Sha256", "").split("\n"):
            parts = line.split()
            if len(parts) == 3:
                files.append((parts[2], int(parts[1]), parts[0]))
        out[name] = SourcePackage(
            name=name,
            version=s.get("Version", ""),
            format=s.get("Format", ""),
            directory=s.get("Directory", ""),
            files=tuple(files),
            vcs_git=s.get("Vcs-Git", ""),
            vcs_browser=s.get("Vcs-Browser", ""),
            homepage=s.get("Homepage", ""),
            binaries=tuple(
                b.strip() for b in s.get("Binary", "").replace("\n", " ").split(",") if b.strip()
            ),
        )
    return out


# --------------------------------------------------------------------------
# Pockets - what the suite actually ships today
# --------------------------------------------------------------------------

#: Pockets overlaid onto the release pocket, which is frozen at release day and
#: never changes afterwards. Everything published since - security fixes and
#: stable-release updates - lands in these, so the release pocket alone describes
#: a snapshot that is no longer installed anywhere.
#:
#: `-backports` is deliberately absent. apt pins it below the default priority,
#: so a backported package is installed only when asked for by name; it is not
#: what the suite ships.
OVERLAY_POCKETS = ("updates", "security")


def suite_pockets(suite: str, dist: Distro | str = "ubuntu") -> tuple[str, ...]:
    """The release pocket followed by the pockets that overlay it."""
    dist = distro(dist) if isinstance(dist, str) else dist
    return (suite, *(f"{suite}-{pocket}" for pocket in dist.overlay_pockets))


def _version_order(text: str, index: int) -> int:
    """Character ordering for a Debian version fragment.

    ``~`` sorts before everything including the end of the string, so
    ``1.0~rc1`` precedes ``1.0``. Letters sort before all other characters.
    """
    if index >= len(text):
        return 0
    char = text[index]
    if char == "~":
        return -1
    if char.isalpha():
        return ord(char)
    return ord(char) + 256


def _compare_fragment(a: str, b: str) -> int:
    """Compare one version fragment, alternating non-digit and digit runs."""
    ia = ib = 0
    while ia < len(a) or ib < len(b):
        while (ia < len(a) and not a[ia].isdigit()) or (ib < len(b) and not b[ib].isdigit()):
            order_a, order_b = _version_order(a, ia), _version_order(b, ib)
            if order_a != order_b:
                return order_a - order_b
            ia += 1
            ib += 1

        while ia < len(a) and a[ia] == "0":
            ia += 1
        while ib < len(b) and b[ib] == "0":
            ib += 1

        # Equal-length digit runs compare lexically; a longer run is the larger
        # number, which is why the length check below comes first.
        first_diff = 0
        while ia < len(a) and a[ia].isdigit() and ib < len(b) and b[ib].isdigit():
            if first_diff == 0:
                first_diff = int(a[ia]) - int(b[ib])
            ia += 1
            ib += 1
        if ia < len(a) and a[ia].isdigit():
            return 1
        if ib < len(b) and b[ib].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def compare_versions(a: str, b: str) -> int:
    """Order two Debian version strings, as `dpkg --compare-versions` does.

    Needed because the pockets disagree: 47 source packages in noble/main carry
    different versions in `-updates` and `-security`, and the strings involved
    have epochs (`2:24.2.0-0ubuntu2.1`) and tildes (`26.1-0ubuntu1~24.04.1`) that
    a plain string comparison gets wrong in both directions.
    """
    if not a or not b:
        # Not reachable from archive data - `Version` is mandatory - but leaving
        # it undefined would make an empty string compare equal to "0".
        return bool(a) - bool(b)

    epoch_a, _, rest_a = a.partition(":") if ":" in a else ("0", "", a)
    epoch_b, _, rest_b = b.partition(":") if ":" in b else ("0", "", b)
    by_epoch = int(epoch_a or 0) - int(epoch_b or 0)
    if by_epoch:
        return by_epoch

    upstream_a, _, revision_a = rest_a.rpartition("-")
    upstream_b, _, revision_b = rest_b.rpartition("-")
    # rpartition puts everything in the tail when there is no separator.
    if not upstream_a:
        upstream_a, revision_a = revision_a, ""
    if not upstream_b:
        upstream_b, revision_b = revision_b, ""

    return _compare_fragment(upstream_a, upstream_b) or _compare_fragment(revision_a, revision_b)


def _load_pockets(suite, component, kind, loader, arch, offline, dist="ubuntu"):
    """Merge one index kind across a suite's pockets, highest version winning."""
    dist = distro(dist) if isinstance(dist, str) else dist
    merged: dict = {}
    for pocket in suite_pockets(suite, dist):
        try:
            index = fetch_index(pocket, component, kind, arch, offline=offline, dist=dist)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                continue  # a suite need not have every pocket
            raise
        except PoolFileGone:
            # `_fetch` turns a 404 into this, so the HTTPStatusError branch above
            # never sees one. sid publishes no -updates or -security at all.
            continue
        except FileNotFoundError:
            if offline:
                continue  # caller asked for cache-only; a missing pocket is not fatal
            raise
        # Debian's -security pool lives on another host, so a file is fetchable
        # only from the archive whose index named it. Record that here, where the
        # pocket is still known.
        root = dist.mirror_for(pocket)
        for name, package in loader(index).items():
            if root != dist.mirror:
                package = dataclasses.replace(package, mirror=root)
            held = merged.get(name)
            if held is None or compare_versions(package.version, held.version) > 0:
                merged[name] = package
    return merged


def load_suite_binaries(
    suite: str,
    component: str,
    arch: str = "amd64",
    *,
    offline: bool = False,
    dist: Distro | str = "ubuntu",
) -> dict[str, BinaryPackage]:
    """Binary packages as the suite ships them today. See `load_suite_sources`.

    The link graph is read out of real .debs, so this matters for the same reason:
    resolving `DT_NEEDED` from the release-day build describes what a machine
    installed in April 2024 links against, not what it links against now.
    """
    return _load_pockets(suite, component, "Packages", load_binaries, arch, offline, dist)


def load_suite_sources(
    suite: str, component: str, *, offline: bool = False, dist: Distro | str = "ubuntu"
) -> dict[str, SourcePackage]:
    """Source packages as the suite ships them *today*, across all its pockets.

    apt merges the release pocket with `-updates` and `-security` and installs the
    highest version, so reading the release pocket alone examines bytes that are
    no longer installed anywhere. Measured on noble/main: 865 source packages have
    moved on, 480 of them to a different upstream version and therefore a
    different orig tarball.

    Overlay, never replace - `-updates` carries only what changed (1,087 of 2,390),
    so using it alone would drop the rest of the suite.
    """
    return _load_pockets(suite, component, "Sources", load_sources, "amd64", offline, dist)


# --------------------------------------------------------------------------
# .deb contents and the real link graph
# --------------------------------------------------------------------------


def fetch_debian_tarball(
    src: SourcePackage, *, offline: bool = False, dist: Distro | str = "ubuntu"
) -> Path | None:
    """Fetch the ``.debian.tar.*`` component of a source package.

    Small (tens of KB) and worth having: it carries ``debian/upstream/metadata``
    and ``debian/watch``, which are the only machine-readable statements of where
    upstream actually lives. The archive's own ``Homepage`` field is a project
    web page far more often than a repository.
    """
    dist = distro(dist) if isinstance(dist, str) else dist
    for name, _size, _digest in src.files:
        if ".debian.tar" in name:
            return _fetch(
                f"{src.mirror or dist.mirror}/{src.directory}/{name}",
                cache_dir("debian-tar") / name,
                offline=offline,
            )
    return None


def fetch_orig_tarball(
    src: SourcePackage, *, offline: bool = False, dist: Distro | str = "ubuntu"
) -> Path | None:
    """Fetch the upstream ``.orig.tar.*`` component of a source package.

    Returns None for native packages, which have no upstream tarball at all —
    17.5% of the Ring 0/1 candidates measured in M2.
    """
    dist = distro(dist) if isinstance(dist, str) else dist
    name = src.orig_tarball
    if name is None:
        return None
    return _fetch(
        f"{src.mirror or dist.mirror}/{src.directory}/{name}",
        cache_dir("tarball") / name,
        offline=offline,
    )


def read_debian_patches(tarball: Path) -> dict[str, bytes]:
    """The patch series a `.debian.tar.*` applies, keyed by name under `patches/`.

    `debian/patches/series` lists what is applied and in what order; anything in
    the directory but absent from the series is carried but not applied, so the
    order is read and unlisted files are skipped. A `series` that cannot be found
    means the format is not 3.0 (quilt) and every patch file is taken instead.

    Cheap: tens of KB, and `fetch_debian_tarball` already retrieves this component
    for DEP-12 metadata, so the patch surface costs one extra read of a file
    already in the cache.
    """
    raw: dict[str, bytes] = {}
    series: list[str] = []
    try:
        with tarfile.open(tarball, "r:*") as tf:
            for member in tf:
                if not member.isfile() or "debian/patches/" not in member.name:
                    continue
                name = member.name.split("debian/patches/", 1)[1]
                handle = tf.extractfile(member)
                if handle is None:
                    continue
                body = handle.read()
                if name == "series":
                    series = [
                        line.split()[0]
                        for line in body.decode("utf-8", "replace").splitlines()
                        if line.strip() and not line.lstrip().startswith("#")
                    ]
                else:
                    raw[name] = body
    except (tarfile.TarError, OSError, EOFError):
        return {}

    if not series:
        return raw
    ordered = {name: raw[name] for name in series if name in raw}
    return ordered or raw


def read_debian_metadata(tarball: Path) -> dict[str, str]:
    """Extract ``debian/upstream/metadata`` and ``debian/watch`` as raw text."""
    out: dict[str, str] = {}
    try:
        with tarfile.open(tarball, "r:*") as tf:
            for m in tf:
                if not m.isfile():
                    continue
                if m.name.endswith("debian/upstream/metadata"):
                    fh = tf.extractfile(m)
                    if fh:
                        out["metadata"] = fh.read().decode("utf-8", "replace")
                elif m.name.endswith("debian/watch"):
                    fh = tf.extractfile(m)
                    if fh:
                        out["watch"] = fh.read().decode("utf-8", "replace")
    except (tarfile.TarError, EOFError):
        pass
    return out


def fetch_deb(pkg: BinaryPackage, *, offline: bool = False, dist: Distro | str = "ubuntu") -> Path:
    dest = cache_dir("deb") / pkg.filename.rsplit("/", 1)[-1]
    dist = distro(dist) if isinstance(dist, str) else dist
    return _fetch(f"{pkg.mirror or dist.mirror}/{pkg.filename}", dest, offline=offline)


@dataclass
class DebContents:
    """ELF objects shipped by one binary package and what they link against."""

    package: str
    #: member path -> DT_NEEDED entries
    needed: dict[str, tuple[str, ...]] = field(default_factory=dict)
    #: member path -> DT_SONAME, for objects that declare one
    sonames: dict[str, str] = field(default_factory=dict)

    @property
    def all_needed(self) -> set[str]:
        return {n for entries in self.needed.values() for n in entries}


_ELF_MAGIC = b"\x7fELF"


ACLOCAL_DIR = "usr/share/aclocal/"


def read_deb_aclocal(deb: Path) -> dict[str, bytes]:
    """Macros a package installs into ``/usr/share/aclocal``.

    This is the copy `aclocal` and `libtoolize` actually hand to a project, which
    is frequently *not* what upstream published: distributions patch these. The
    dominant noise source when attributing real tarballs is a distro-patched
    ``libtool.m4`` whose added lines say so in as many words
    (``flang / f18. f95 an alias for gfortran or flang on Debian``).
    """
    import io
    import shutil
    import tempfile

    tmp = Path(tempfile.mkdtemp(prefix="osschain-aclocal-"))
    out: dict[str, bytes] = {}
    try:
        subprocess.run(["ar", "x", str(deb.resolve())], cwd=tmp, check=True, capture_output=True)
        data = next((p for p in tmp.iterdir() if p.name.startswith("data.tar")), None)
        if data is None:
            return out
        if data.name.endswith(".zst"):
            raw = subprocess.run(["zstd", "-dc", str(data)], capture_output=True, check=True).stdout
            handle = tarfile.open(fileobj=io.BytesIO(raw))
        elif data.name.endswith(".xz"):
            handle = tarfile.open(fileobj=lzma.open(data))  # type: ignore[arg-type]
        else:
            handle = tarfile.open(data, "r:*")
        with handle as tf:
            for member in tf:
                if not member.isfile() or not member.name.endswith(".m4"):
                    continue
                if ACLOCAL_DIR not in member.name:
                    continue
                fh = tf.extractfile(member)
                if fh is not None:
                    out[member.name.split(ACLOCAL_DIR, 1)[1]] = fh.read()
        return out
    except (subprocess.CalledProcessError, tarfile.TarError, EOFError, OSError):
        return out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def read_elf_tree(root: Path, contents: DebContents) -> DebContents:
    """Read DT_NEEDED / DT_SONAME from every ELF object under an extracted tree.

    Shared with the RPM collector: the ring model is computed from what binaries
    actually link, and that is a property of ELF, not of the packaging format. The
    link closure therefore ports across families with no new logic.
    """
    for member in sorted(root.rglob("*")):
        if not member.is_file() or member.is_symlink():
            continue
        with member.open("rb") as fh:
            if fh.read(4) != _ELF_MAGIC:
                continue
        rel = str(member.relative_to(root))
        needed, soname = _read_dynamic(member)
        if needed:
            contents.needed[rel] = needed
        if soname:
            contents.sonames[rel] = soname
    return contents


def read_deb_elf(deb: Path, workdir: Path | None = None) -> DebContents:
    """Extract a .deb and read DT_NEEDED / DT_SONAME from every ELF object.

    ``readelf`` parses the binary; it never runs it. ``ldd`` is not used — it
    invokes the dynamic loader and partially initialises the target, which is not
    acceptable for packages that may be backdoored, and its answers depend on what
    is installed on the analysis host.
    """
    import shutil
    import tempfile

    tmp = Path(workdir or tempfile.mkdtemp(prefix="osschain-deb-"))
    tmp.mkdir(parents=True, exist_ok=True)
    contents = DebContents(package=deb.name)
    try:
        subprocess.run(["ar", "x", str(deb.resolve())], cwd=tmp, check=True, capture_output=True)
        data = next((p for p in tmp.iterdir() if p.name.startswith("data.tar")), None)
        if data is None:
            return contents
        root = tmp / "root"
        root.mkdir(exist_ok=True)
        _extract(data, root)
        read_elf_tree(root, contents)
        return contents
    finally:
        if workdir is None:
            shutil.rmtree(tmp, ignore_errors=True)


def _regular_files_only(member: tarfile.TarInfo, dest: str) -> tarfile.TarInfo | None:
    """Extraction filter: keep regular files, drop everything else.

    Only ELF objects are read, so links are useless here — and dropping them
    avoids both the traversal risk of absolute symlinks and tarfile's refusal to
    extract them. systemd's .deb ships several (``/etc/systemd/system-generators/*``
    pointing at ``/usr/lib/...``).
    """
    if not member.isfile():
        return None
    member = member.replace(deep=False)
    member.name = member.name.lstrip("./").lstrip("/")
    if ".." in Path(member.name).parts:
        return None
    member.mode = 0o644
    return member


def _extract(archive: Path, dest: Path) -> None:
    if archive.name.endswith(".zst"):
        import io

        raw = subprocess.run(["zstd", "-dc", str(archive)], capture_output=True, check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(raw)) as tf:
            tf.extractall(dest, filter=_regular_files_only)
        return
    if archive.name.endswith(".xz"):
        with lzma.open(archive) as fh, tarfile.open(fileobj=fh) as tf:  # type: ignore[arg-type]
            tf.extractall(dest, filter=_regular_files_only)
        return
    with tarfile.open(archive, "r:*") as tf:
        tf.extractall(dest, filter=_regular_files_only)


def _read_dynamic(path: Path) -> tuple[tuple[str, ...], str]:
    proc = subprocess.run(
        ["readelf", "-d", "-W", str(path)], capture_output=True, timeout=120, check=False
    )
    needed: list[str] = []
    soname = ""
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        if "(NEEDED)" in line and "[" in line:
            needed.append(line.split("[", 1)[1].split("]", 1)[0])
        elif "(SONAME)" in line and "[" in line:
            soname = line.split("[", 1)[1].split("]", 1)[0]
    return tuple(needed), soname
