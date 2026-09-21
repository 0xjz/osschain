"""Which packages are worth watching, and why.

The population is defined by the trust graph the *distribution* actually ships,
not by what upstream declares. The reference case is invisible otherwise: upstream
OpenSSH never declared liblzma, and the link only existed because Debian patched
libsystemd into sshd.

So the graph here is built from ``DT_NEEDED`` read out of the ELF objects inside
published .debs. Nothing is executed, and ``ldd`` is never used.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from ..collect.ubuntu import BinaryPackage, DebContents, SourcePackage

# Ring 1 by name: the build toolchain and the packaging chain. A payload injected
# at build time invalidates the runtime trust path wholesale, which makes these as
# critical as anything on a network-facing path — and priority metadata alone does
# not select them.
TOOLCHAIN = frozenset(
    {
        "autoconf",
        "automake",
        "libtool",
        "m4",
        "make",
        "cmake",
        "meson",
        "ninja-build",
        "gcc",
        "g++",
        "cpp",
        "binutils",
        "glibc-source",
        "libc6-dev",
        "libc-bin",
        "patch",
        "pkg-config",
        "pkgconf",
        "bison",
        "flex",
        "gettext",
        "gperf",
        "dpkg-dev",
        "debhelper",
        "dh-autoreconf",
        "build-essential",
        "fakeroot",
    }
)

PACKAGING_CHAIN = frozenset(
    {"apt", "apt-utils", "dpkg", "gpgv", "gnupg", "debconf", "ucf", "libapt-pkg6.0t64"}
)

#: Ring 0 seeds — pre-auth network exposure on a root execution path.
RING0_SEEDS = ("openssh-server", "systemd", "dbus")


@dataclass
class LinkGraph:
    """Observed ``DT_NEEDED`` relationships between shipped binary packages."""

    #: soname -> the binary package that ships an object declaring that DT_SONAME
    soname_owner: dict[str, str] = field(default_factory=dict)
    #: binary package -> sonames its objects require
    needs: dict[str, set[str]] = field(default_factory=dict)
    #: sonames no scanned package was found to provide
    unresolved: set[str] = field(default_factory=set)

    def providers_of(self, package: str) -> set[str]:
        return {
            owner
            for soname in self.needs.get(package, ())
            if (owner := self.soname_owner.get(soname)) and owner != package
        }


def build_link_closure(
    seeds: tuple[str, ...],
    binaries: dict[str, BinaryPackage],
    scan: Callable[[BinaryPackage], DebContents],
    *,
    max_packages: int = 400,
    log: Callable[[str], None] | None = None,
) -> tuple[set[str], LinkGraph]:
    """Binary packages reachable from ``seeds`` by dynamic linking.

    ``scan`` fetches and reads one .deb; it is injected so tests can avoid the
    network and callers can cache.

    Resolution is bounded by the declared ``Depends`` graph: a soname required by
    a package must be provided by something that package depends on, so only that
    neighbourhood is ever downloaded. Depends is used to *bound the search*, never
    as the edge itself — the edge is always an observed DT_NEEDED.
    """
    graph = LinkGraph()
    scanned: set[str] = set()
    closure: set[str] = set()
    # Packages worth opening: seeds first, then the declared neighbourhood.
    queue: list[str] = [s for s in seeds if s in binaries]

    while queue and len(scanned) < max_packages:
        name = queue.pop(0)
        if name in scanned or name not in binaries:
            continue
        scanned.add(name)
        contents = scan(binaries[name])
        for soname in contents.sonames.values():
            graph.soname_owner.setdefault(soname, name)
        needed = contents.all_needed
        if needed:
            graph.needs[name] = needed
        if log:
            log(f"  scanned {name}: {len(contents.needed)} objects, {len(needed)} sonames")
        # Only follow declared dependencies: that is what bounds the download.
        queue.extend(d for d in binaries[name].depends if d not in scanned)

    # An edge exists only where an observed DT_NEEDED resolves to a scanned provider.
    frontier = [s for s in seeds if s in binaries]
    while frontier:
        name = frontier.pop()
        if name in closure:
            continue
        closure.add(name)
        frontier.extend(p for p in graph.providers_of(name) if p not in closure)

    for name in closure:
        for soname in graph.needs.get(name, ()):
            if soname not in graph.soname_owner:
                graph.unresolved.add(soname)

    return closure, graph


@dataclass
class Rings:
    ring0: set[str] = field(default_factory=set)  # binary package names
    ring1: set[str] = field(default_factory=set)  # binary package names

    def source_packages(self, binaries: dict[str, BinaryPackage]) -> dict[str, str]:
        """Map every ring member to its source package, with the ring that selected it."""
        out: dict[str, str] = {}
        for name in sorted(self.ring1):
            if name in binaries:
                out[binaries[name].source] = "ring1"
        for name in sorted(self.ring0):  # ring0 wins where both apply
            if name in binaries:
                out[binaries[name].source] = "ring0"
        return out


#: Priorities that together make up what a user actually gets on a fresh install.
#:
#: `standard` was originally omitted, which left the population short of a default
#: system by 83 source packages: a freshly installed machine contained packages
#: nothing was watching. Debian's own definition of the default install is
#: required + important + standard, so that is what is taken.
DEFAULT_INSTALL_PRIORITIES = ("required", "important", "standard")


def ring1_members(binaries: dict[str, BinaryPackage]) -> set[str]:
    """The default install, plus the toolchain and the packaging chain."""
    members = {
        n for n, b in binaries.items() if b.priority in DEFAULT_INSTALL_PRIORITIES or b.essential
    }
    members |= {n for n in binaries if n in TOOLCHAIN or n in PACKAGING_CHAIN}
    return members


# --------------------------------------------------------------------------
# Step 0 — how much of the population T1 can actually cover
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class CoverageVerdict:
    source: str
    version: str
    upstream_version: str
    basis: str
    reason: str
    orig_tarball: str | None


#: Version-string markers that mean the orig tarball was not published upstream
#: in that form. `+really` is the interesting one — it is what a distribution uses
#: to ship an *older* upstream than the version number claims, which is exactly
#: what Debian did to xz-utils in response to CVE-2024-3094.
_REPACK_MARKERS = ("+dfsg", "~dfsg", "+ds", ".dfsg", "+repack")
_SNAPSHOT_MARKERS = ("+git", "~git", "+really", "~alpha", "~beta", "~rc", "~pre", "+svn", "+bzr")


#: `+really<version>` means the distribution shipped an *older* upstream than the
#: version number claims. Debian used it on xz-utils responding to CVE-2024-3094:
#: `5.6.1+really5.4.5` is upstream 5.4.5. The stated version corresponds to no
#: tag; the one after `+really` does.
_REALLY = re.compile(r"\+really(?P<version>[0-9][0-9A-Za-z.~+-]*)$")

#: Repack markers. The upstream version is unchanged; only the tarball contents
#: were filtered, so the tag still exists even though the artifact is downstream-built.
_STRIP_SUFFIX = re.compile(r"[+~.](dfsg|ds|repack)[0-9]*$", re.IGNORECASE)


def effective_upstream_version(upstream_version: str) -> str:
    """The version an upstream tag would actually be named for.

    Separate from ``basis``: that records *who built the artifact*, this records
    *which release it claims to be*. A repack is still maintainer-built even
    though its tag is findable.
    """
    match = _REALLY.search(upstream_version)
    if match:
        return match.group("version")
    return _STRIP_SUFFIX.sub("", upstream_version)


def classify_coverage(src: SourcePackage) -> CoverageVerdict:
    """What comparison basis T1 can use for this source package.

    ``upstream`` — the orig tarball is what upstream published; the M1 check
    (upstream tarball vs upstream git tag) applies as built.

    ``maintainer`` — the orig tarball was constructed by the Debian maintainer
    (a repack, or a version that corresponds to no upstream release). T1 can still
    compare it against upstream git, but **the maintainer is then inside the
    verification scope**, because they produced the artifact being verified. That
    is a threat-model expansion, not a technicality.

    ``none`` — a native package: there is no upstream/downstream split at all, so
    there is nothing to diff.
    """
    v = src.upstream_version.lower()

    if src.is_native or src.orig_tarball is None:
        return CoverageVerdict(
            src.name,
            src.version,
            src.upstream_version,
            "none",
            "native package — no upstream/downstream split to diff",
            src.orig_tarball,
        )
    for marker in _REPACK_MARKERS:
        if marker in v:
            return CoverageVerdict(
                src.name,
                src.version,
                src.upstream_version,
                "maintainer",
                f"repacked orig tarball ({marker}) — built by the maintainer, not upstream",
                src.orig_tarball,
            )
    for marker in _SNAPSHOT_MARKERS:
        if marker in v:
            return CoverageVerdict(
                src.name,
                src.version,
                src.upstream_version,
                "maintainer",
                f"version marker ({marker}) corresponds to no upstream release",
                src.orig_tarball,
            )
    if any(ch.isalpha() for ch in v.replace("really", "")) and "+" in v:
        return CoverageVerdict(
            src.name,
            src.version,
            src.upstream_version,
            "maintainer",
            "compound version string with no clear upstream counterpart",
            src.orig_tarball,
        )
    return CoverageVerdict(
        src.name,
        src.version,
        src.upstream_version,
        "upstream",
        "orig tarball version looks like a published upstream release",
        src.orig_tarball,
    )


FORGE_HOSTS = (
    "github.com",
    "gitlab.com",
    "gitlab.freedesktop.org",
    "gitlab.gnome.org",
    "git.savannah.gnu.org",
    "git.savannah.nongnu.org",
    "sourceware.org/git",
    "git.kernel.org",
    "dev.gnupg.org",
    "codeberg.org",
    "bitbucket.org",
)

#: `Vcs-Git` points at the *packaging* repository. Comparing a release against it
#: would verify Debian's packaging history, not upstream's source history, so it is
#: never accepted as an upstream pointer.
PACKAGING_HOSTS = ("salsa.debian.org", "git.launchpad.net", "code.launchpad.net")

_REPOSITORY_FIELD = re.compile(r"^Repository:\s*(\S+)\s*$", re.M)
_GNU_SOFTWARE = re.compile(r"gnu\.org/software/([a-z0-9_+-]+)")
_URL_IN_WATCH = re.compile(r"https?://[^\s\"']+")


#: Manually established upstream repositories for packages whose archive metadata
#: carries no machine-readable pointer.
#:
#: This table exists because automated resolution is worst exactly where it matters
#: most. openssh, openssl, glibc, zlib, pam, krb5 and xz-utils itself all ship no
#: DEP-12 `Repository:` field — they predate the convention and do not live on a
#: forge whose URL can be guessed. Without curation the reference case drops out of
#: its own population.
#:
#: Every entry is confirmed against the remote before use. Curating *where upstream
#: lives* is data acquisition, not criteria tuning: it changes which packages can be
#: examined, never which ones qualify.
CURATED_UPSTREAM = {
    "apparmor": "https://gitlab.com/apparmor/apparmor.git",
    "audit": "https://github.com/linux-audit/audit-userspace.git",
    "bash": "https://git.savannah.gnu.org/git/bash.git",
    "bzip2": "https://gitlab.com/bzip2/bzip2.git",
    "cmake": "https://gitlab.kitware.com/cmake/cmake.git",
    "coreutils": "https://git.savannah.gnu.org/git/coreutils.git",
    "dash": "https://git.kernel.org/pub/scm/utils/dash/dash.git",
    "e2fsprogs": "https://git.kernel.org/pub/scm/fs/ext2/e2fsprogs.git",
    "elfutils": "https://sourceware.org/git/elfutils.git",
    "expat": "https://github.com/libexpat/libexpat.git",
    "findutils": "https://git.savannah.gnu.org/git/findutils.git",
    "gcc-14": "https://gcc.gnu.org/git/gcc.git",
    "glibc": "https://sourceware.org/git/glibc.git",
    "gnutls28": "https://gitlab.com/gnutls/gnutls.git",
    "iso-codes": "https://salsa.debian.org/iso-codes-team/iso-codes.git",
    "keyutils": "https://git.kernel.org/pub/scm/linux/kernel/git/dhowells/keyutils.git",
    "krb5": "https://github.com/krb5/krb5.git",
    "less": "https://github.com/gwsw/less.git",
    "libcap2": "https://git.kernel.org/pub/scm/libs/libcap/libcap.git",
    "libgpg-error": "https://dev.gnupg.org/source/libgpg-error.git",
    "libmnl": "https://git.netfilter.org/libmnl",
    "libzstd": "https://github.com/facebook/zstd.git",
    "lvm2": "https://sourceware.org/git/lvm2.git",
    "nettle": "https://git.lysator.liu.se/nettle/nettle.git",
    "netifaces": "https://github.com/al45tair/netifaces.git",
    "npth": "https://dev.gnupg.org/source/npth.git",
    "openssh": "https://github.com/openssh/openssh-portable.git",
    "openssl": "https://github.com/openssl/openssl.git",
    "pam": "https://github.com/linux-pam/linux-pam.git",
    "patch": "https://git.savannah.gnu.org/git/patch.git",
    "pcre2": "https://github.com/PCRE2Project/pcre2.git",
    "python3.12": "https://github.com/python/cpython.git",
    "readline": "https://git.savannah.gnu.org/git/readline.git",
    "setuptools": "https://github.com/pypa/setuptools.git",
    "slang2": "https://github.com/jedsoft/slang.git",
    "sudo": "https://github.com/sudo-project/sudo.git",
    "xkeyboard-config": ("https://gitlab.freedesktop.org/xkeyboard-config/xkeyboard-config.git"),
    "xz-utils": "https://github.com/tukaani-project/xz.git",
    "zlib": "https://github.com/madler/zlib.git",
}

#: Packages with no public upstream repository at all. Recorded rather than
#: silently dropped: "upstream publishes no git history" is itself a precondition
#: worth knowing, and these cannot be covered by any git-vs-tarball check.
NO_PUBLIC_UPSTREAM_GIT = {
    "db5.3": "Oracle publishes releases only",
    "tcp-wrappers": "unmaintained since 1997; distribution patches are the only history",
    "netcat-openbsd": "OpenBSD CVS, repackaged by Debian",
    "linux-atm": "SourceForge CVS, dormant",
    "gmp": "Mercurial, not git",
}


@dataclass(frozen=True)
class UpstreamRepo:
    source: str
    url: str
    #: How the pointer was obtained, in descending order of authority.
    origin: str  # dep12 | watch | convention | curated
    verified: bool = False


def _looks_like_git_url(url: str) -> bool:
    """A watch file's URL is usually a tarball directory, not a repository."""
    if any(h in url for h in PACKAGING_HOSTS):
        return False
    if not any(h in url for h in FORGE_HOSTS):
        return False
    # Reject download paths and the regex fragments watch files are made of.
    return not any(t in url for t in ("/ftp/", "/pub/", ".tar.", "(", "\\d", "*"))


def resolve_upstream_repo(src: SourcePackage, debian_files: dict[str, str]) -> UpstreamRepo | None:
    """Find upstream's repository for a source package.

    Three tiers, most authoritative first:

    1. ``debian/upstream/metadata`` ``Repository:`` (DEP-12) — the maintainer's own
       machine-readable statement.
    2. ``debian/watch`` — only when the URL is a forge repository rather than the
       tarball directory these files usually point at.
    3. Convention — ``gnu.org/software/X`` implies Savannah's ``X.git``. Must be
       confirmed against the remote before use; it is a guess until then.
    """
    if src.name in CURATED_UPSTREAM:
        return UpstreamRepo(src.name, CURATED_UPSTREAM[src.name], "curated")

    meta = debian_files.get("metadata", "")
    match = _REPOSITORY_FIELD.search(meta)
    if match and not any(h in match.group(1) for h in PACKAGING_HOSTS):
        return UpstreamRepo(src.name, match.group(1), "dep12")

    for url in _URL_IN_WATCH.findall(debian_files.get("watch", "")):
        if _looks_like_git_url(url):
            return UpstreamRepo(src.name, url, "watch")

    gnu = _GNU_SOFTWARE.search(src.homepage)
    if gnu:
        return UpstreamRepo(
            src.name, f"https://git.savannah.gnu.org/git/{gnu.group(1)}.git", "convention"
        )

    for url in (src.homepage, src.vcs_browser):
        if url and _looks_like_git_url(url):
            return UpstreamRepo(src.name, url, "watch")
    return None


# --------------------------------------------------------------------------
# preconditions: bus factor and maintainer concentration
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ContributorStats:
    """Commit-activity shape of a project over a window.

    Author identities are reduced to a truncated hash before they reach this
    object. Bus factor and concentration need only to tell authors *apart*; who
    they are is not required to compute either, so it is not retained.
    """

    source: str
    window_months: int
    commits: int
    authors: int
    bus_factor: int
    top1_share: float
    last_commit_iso: str
    #: hash -> commit count, for the largest few contributors
    top_authors: tuple[tuple[str, int], ...] = ()

    @property
    def low_bus_factor(self) -> bool:
        """M2's filter: `bus_factor <= 2 OR top1_share > 0.7`."""
        return self.bus_factor <= 2 or self.top1_share > 0.7


def author_key(email: str) -> str:
    """Stable pseudonymous key for one committer identity."""
    return hashlib.sha256(email.strip().lower().encode()).hexdigest()[:16]


def contributor_stats(
    source: str,
    log_lines: Iterable[str],
    *,
    window_months: int = 24,
    min_commits: int = 5,
) -> ContributorStats:
    """Summarise ``git log --format=%aE\\t%aI`` output.

    ``bus_factor`` counts authors with at least ``min_commits`` commits in the
    window. A single drive-by patch does not make someone a maintainer, and
    counting it as one is what makes naive bus-factor numbers useless.
    """
    counts: Counter[str] = Counter()
    latest = ""
    for line in log_lines:
        email, _, when = line.partition("\t")
        if not email:
            continue
        counts[author_key(email)] += 1
        if when > latest:
            latest = when

    total = sum(counts.values())
    top1 = counts.most_common(1)[0][1] if counts else 0
    return ContributorStats(
        source=source,
        window_months=window_months,
        commits=total,
        authors=len(counts),
        bus_factor=sum(1 for n in counts.values() if n >= min_commits),
        top1_share=round(top1 / total, 4) if total else 0.0,
        last_commit_iso=latest,
        top_authors=tuple(counts.most_common(3)),
    )


def resolve_tag(repo: Path, upstream_version: str, run_git) -> str | None:
    """Find the tag naming ``upstream_version``, across the conventions observed.

    M2 found no convention at all. Real examples from the population:

        v3.7.2            libssh2-1.11.0     VER-2-13-2
        4.9               popt-1.19-release  readline-8.2
        nettle_3.9.1_release_20230601

    Some projects tag nothing usable at all: bash ships 5.2.21 as a patch level
    and tags only 5.2, so no pattern can find it. Those need ``--ref``.

    A project prefix and a release suffix can both be present at once, and the
    separators between version components vary, so this builds one pattern with
    each part optional rather than enumerating whole shapes.
    """
    tags = run_git(repo, "tag", "-l").split()
    if not tags:
        return None

    # Let ., _ and - stand in for one another between version components.
    parts = re.split(r"[._-]", upstream_version)
    flexible = r"[._-]".join(re.escape(part) for part in parts)
    candidates = [
        # optional project prefix, optional leading v, optional release suffix
        rf"^(?:[A-Za-z0-9_.+]*?[-_])?v?{flexible}"
        rf"(?:[-_](?:release|final|ga|stable)(?:[-_][0-9]+)?)?$",
        # freetype's VER-2-13-2
        rf"^VER[-_]{flexible}$",
    ]
    for pattern in candidates:
        for tag in sorted(set(tags)):
            if re.match(pattern, tag, re.IGNORECASE):
                return tag
    return None


# --------------------------------------------------------------------------
# the whole M2 procedure, so the population is reproducible from the tool
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Candidate:
    """One package that survived ring selection, with everything M2 learned."""

    source: str
    ring: str
    basis: str
    upstream_version: str
    upstream_url: str = ""
    stats: ContributorStats | None = None

    @property
    def selected(self) -> bool:
        """M2's filter, plus dormancy as a precondition in its own right."""
        if self.stats is None:
            return False
        return self.stats.commits == 0 or self.stats.low_bus_factor


def select_population(
    candidates: Iterable[Candidate], *, log: Callable[[str], None] | None = None
) -> list[Candidate]:
    """Apply the M2 filter. The count is an output; nothing here targets one."""
    out = [c for c in candidates if c.selected]
    if log:
        dormant = sum(1 for c in out if c.stats and c.stats.commits == 0)
        log(f"selected {len(out)} ({dormant} dormant upstreams)")
    return out
