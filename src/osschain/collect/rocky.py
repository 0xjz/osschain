"""Rocky Linux: a second packaging family for the corpus, T1b and the patch basis.

Distributions patch the autotools macros they ship, and the patched copy is what
`libtoolize` hands a project. Debian's builds alone do not cover the range in
circulation: measured over the population, `audit` and `fribidi` each carry two
lines that no Debian libtool has and Rocky 9's does, because Rocky ships libtool
2.4.6 where Debian ships 2.4.7.

**T1b needed no porting.** A source RPM contains the pristine upstream tarball, so
the bytes under attribution are the same bytes Debian puts in an orig tarball -
verified on `xz-5.2.5-8.el9_0.src.rpm`, which carries `xz-5.2.5.tar.xz` beside two
patches and the spec. The patch basis is *cheaper* here: RPM exposes the series as
plain files where the Debian family hides it inside a second tarball.

**Ring 0 needed no porting either.** It is the dynamic link closure of sshd,
systemd and dbus, which is a property of ELF rather than of packaging, so
`read_rpm_elf` feeds the same closure code.

Ring 1 does need a substitution and it is not exact. There is no
`Priority: required` in this family; comps groups are the nearest statement of what
a minimal install lays down, and `core` is the group `dnf` installs
unconditionally. A Debian priority is a per-package property the archive maintains;
a comps group is a curated list. Neither is the other, and ring comparisons across
families have to say which was used.

**What a second family does not buy.** It does not improve detection of the
reference case. Debian and Fedora both shipped the poisoned xz 5.6.1 and agreed
with each other, because the tampering happened upstream of both; Rocky escaped by
shipping 5.2.5, which is version conservatism rather than verification. What it
adds is corroboration against *distribution*-level tampering - a compromised
maintainer account, mirror or build host - which the pipeline previously could not
see at all, plus corpus breadth.

RPM is read here rather than shelled out to, because `rpm2cpio` is not present on
a Debian-family analysis host and the format is simple enough not to warrant the
dependency. Nothing is executed; the payload is decompressed and walked.
"""

from __future__ import annotations

import gzip
import re
import struct
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from ..paths import cache_dir

MIRROR = "https://dl.rockylinux.org/pub/rocky"

#: The two trees a release publishes per repository. Binary RPMs carry the ELF
#: objects the ring model reads; source RPMs carry the upstream tarball and the
#: patch series, so both T1b and the patch basis apply unchanged.
BINARY_TREE = "{release}/{repo}/x86_64/os/"
SOURCE_TREE = "{release}/{repo}/source/tree/"

#: Releases to harvest. Older ones matter as much as new: a tarball released in
#: 2021 was built against whatever toolchain was current then.
RELEASES = ("9", "8")
REPOS = ("AppStream", "BaseOS")

#: Ring 0 seeds, under this family's names. The concept is identical - the
#: pre-authentication network surface running as root - but the packaging is not:
#: `openssh-server` rather than `openssh-server`+`openssh-sftp-server`, and dbus
#: split across `dbus-daemon` and `dbus-broker` where Debian ships one `dbus`.
#:
#: Measured on Rocky 9: `openssh-server` links libaudit, libcrypto, libgssapi_krb5,
#: libpam, libselinux and libz - and **neither libsystemd nor liblzma**. The
#: reference attack path does not exist in this family and never did, because the
#: sd_notify patch that pulled libsystemd into sshd was Debian's. That is design
#: principle 4 confirmed from the other side: the path was created by a
#: distribution, so a different distribution simply does not have it.
RING0_SEEDS = ("openssh-server", "systemd", "dbus-daemon", "dbus-broker")

#: Packages that install into /usr/share/aclocal.
MACRO_PACKAGES = (
    "libtool",
    "automake",
    "autoconf",
    "gettext-devel",
    "gettext-common-devel",
    "pkgconf-m4",
    "pkgconfig",
    "intltool",
    "gtk-doc",
)

_RPM_MAGIC = b"\xed\xab\xee\xdb"
_HEADER_MAGIC = b"\x8e\xad\xe8"
_CPIO_MAGIC = b"070701"
ACLOCAL_DIR = "usr/share/aclocal/"

#: `Patch0:` / `Patch:` declarations in a spec file.
_SPEC_PATCH = re.compile(r"^Patch\d*\s*:\s*(.+)$", re.IGNORECASE)


@dataclass(frozen=True)
class RockyPackage:
    name: str
    version: str
    release: str
    location: str

    @property
    def url_suffix(self) -> str:
        return self.location


def _curl(url: str, timeout: int = 300) -> bytes:
    return subprocess.run(["curl", "-sSL", "-m", str(timeout), url], capture_output=True).stdout


def list_macro_packages(release: str, repo: str) -> list[RockyPackage]:
    """Locate macro-shipping RPMs in one repository's metadata.

    yum/dnf metadata is an XML index behind `repodata/repomd.xml`, not a flat
    Packages file. Parsed with a regex rather than an XML tree because the
    document is ~25 MB and only a handful of entries are wanted.
    """
    base = f"{MIRROR}/{release}/{repo}/x86_64/os/"
    repomd = _curl(base + "repodata/repomd.xml", timeout=60).decode("utf-8", "replace")
    match = re.search(r'<data type="primary">.*?<location href="([^"]+)"', repomd, re.S)
    if match is None:
        return []
    raw = _curl(base + match.group(1))
    if match.group(1).endswith(".gz"):
        raw = gzip.decompress(raw)
    xml = raw.decode("utf-8", "replace")

    out: list[RockyPackage] = []
    for wanted in MACRO_PACKAGES:
        for found in re.finditer(
            rf"<name>{re.escape(wanted)}</name>(.*?)<location href=\"([^\"]+)\"", xml, re.S
        ):
            body, location = found.group(1), found.group(2)
            version = re.search(r'<version [^>]*ver="([^"]+)"[^>]*rel="([^"]+)"', body)
            out.append(
                RockyPackage(
                    name=wanted,
                    version=version.group(1) if version else "",
                    release=version.group(2) if version else "",
                    location=base + location,
                )
            )
            break  # newest entry per package name
    return out


def fetch_rpm(package: RockyPackage, *, offline: bool = False) -> Path | None:
    dest = cache_dir("rpm") / package.location.rsplit("/", 1)[-1]
    if dest.exists():
        return dest
    if offline:
        return None
    data = _curl(package.location)
    if not data.startswith(_RPM_MAGIC):
        return None
    dest.write_bytes(data)
    return dest


def _skip_header(data: bytes, offset: int) -> int:
    if data[offset : offset + 3] != _HEADER_MAGIC:
        raise ValueError(f"not an RPM header at offset {offset}")
    count, size = struct.unpack(">II", data[offset + 8 : offset + 16])
    return offset + 16 + count * 16 + size


def _payload(data: bytes) -> bytes:
    """Decompress the cpio payload that follows the RPM's two headers."""
    if not data.startswith(_RPM_MAGIC):
        raise ValueError("not an RPM")
    offset = _skip_header(data, 96)  # after the 96-byte lead
    offset = (offset + 7) & ~7  # the signature header is 8-byte aligned
    offset = _skip_header(data, offset)
    body = data[offset:]

    if body[:4] == b"\x28\xb5\x2f\xfd":
        return subprocess.run(["zstd", "-dc"], input=body, capture_output=True).stdout
    if body[:6] == b"\xfd7zXZ\x00":
        import lzma

        return lzma.decompress(body)
    if body[:2] == b"\x1f\x8b":
        return gzip.decompress(body)
    if body[:3] == b"BZh":
        import bz2

        return bz2.decompress(body)
    raise ValueError(f"unknown RPM payload compression {body[:4]!r}")


def cpio_members(raw: bytes) -> Iterator[tuple[str, bytes]]:
    """Walk a decompressed newc cpio payload, yielding (name, content).

    One implementation for every caller. The macro corpus, the source tarball and
    the patch series are all just different members of the same archive, and
    re-deriving the walk per caller is how the offsets drift apart.
    """
    position = 0
    while position + 110 <= len(raw):
        if raw[position : position + 6] != _CPIO_MAGIC:
            return
        fields = [
            int(raw[position + 6 + i * 8 : position + 6 + (i + 1) * 8], 16) for i in range(13)
        ]
        mode, file_size, name_size = fields[1], fields[6], fields[11]
        name = raw[position + 110 : position + 110 + name_size - 1].decode("utf-8", "replace")
        content_at = (position + 110 + name_size + 3) & ~3
        if name == "TRAILER!!!":
            return
        # Exclude only what is *definitely* not content - directories (S_IFDIR) and
        # symlinks (S_IFLNK). Requiring S_IFREG instead would drop any entry whose
        # mode is unusual or absent, and a file vanishing because of a header field
        # is the wrong direction: unattributable has to fail toward being read.
        if mode & 0o170000 not in (0o040000, 0o120000):
            yield name.removeprefix("./"), raw[content_at : content_at + file_size]
        position = (content_at + file_size + 3) & ~3


def read_rpm_aclocal(path: Path) -> dict[str, bytes]:
    """Macros an RPM installs into /usr/share/aclocal, keyed by filename."""
    try:
        raw = _payload(Path(path).read_bytes())
    except (ValueError, OSError):
        return {}
    return {
        name.split(ACLOCAL_DIR, 1)[1]: body
        for name, body in cpio_members(raw)
        if ACLOCAL_DIR in name and name.endswith(".m4")
    }


# --------------------------------------------------------------------------
# Source RPMs - the upstream tarball and the patch series
# --------------------------------------------------------------------------

#: Suffixes an upstream release archive uses. A source RPM is flat: the tarball,
#: the patches and the spec sit side by side with no directory structure, so the
#: name is all there is to go on.
_ARCHIVE_SUFFIXES = (".tar.xz", ".tar.gz", ".tar.bz2", ".tar.zst", ".tgz", ".tar")
_PATCH_SUFFIXES = (".patch", ".diff")


def read_srpm(path: Path) -> tuple[tuple[str, bytes] | None, dict[str, bytes], str]:
    """Split a source RPM into (upstream archive, patches, spec text).

    A source RPM contains the pristine upstream tarball, which is why T1b needs no
    porting to reach the RPM family: the bytes under attribution are the same bytes
    Debian would put in an orig tarball. Verified on `xz-5.2.5-8.el9_0.src.rpm`,
    which carries `xz-5.2.5.tar.xz` alongside two patches and the spec.

    It also exposes the patch series as plain files, where the Debian family hides
    it inside a second tarball. The RPM side of the patch basis is therefore the
    cheaper of the two.
    """
    try:
        raw = _payload(Path(path).read_bytes())
    except (ValueError, OSError):
        return None, {}, ""

    archive: tuple[str, bytes] | None = None
    patches: dict[str, bytes] = {}
    spec = ""
    for name, body in cpio_members(raw):
        if name.endswith(".spec"):
            spec = body.decode("utf-8", "replace")
        elif name.endswith(_PATCH_SUFFIXES):
            patches[name] = body
        elif name.endswith(_ARCHIVE_SUFFIXES):
            # Several archives can appear (docs, testsuites shipped separately).
            # The largest is the source release in every case measured.
            if archive is None or len(body) > len(archive[1]):
                archive = (name, body)
    return archive, patches, spec


def spec_patch_order(spec: str) -> tuple[str, ...]:
    """Patch filenames the spec declares, in declaration order.

    The RPM analogue of `debian/patches/series`. A `PatchN:` line declares a file;
    only a `%patch` invocation applies it, but unapplied declarations are rare and
    the ordering is what matters for reading a series.
    """
    out: list[str] = []
    for line in spec.splitlines():
        match = _SPEC_PATCH.match(line.strip())
        if match:
            name = match.group(1).strip().rsplit("/", 1)[-1]
            if name and name not in out:
                out.append(name)
    return tuple(out)


# --------------------------------------------------------------------------
# RPM version ordering
# --------------------------------------------------------------------------


def _rpm_segments(text: str) -> list[str]:
    """Split into alphabetic and numeric runs, discarding separators.

    `rpmvercmp` compares runs, not characters, and ignores anything that is
    neither alphanumeric nor a tilde - so `1.2.3`, `1_2_3` and `1-2-3` are equal.
    """
    return re.findall(r"[0-9]+|[A-Za-z]+|~", text)


def compare_versions(a: str, b: str) -> int:
    """Order two RPM version strings, as `rpmvercmp` does.

    Not the same algorithm as dpkg's despite the shared shape. Two differences
    bite: a numeric run always outranks an alphabetic one regardless of value, and
    a longer run of digits is the larger number before any digit is compared.
    Tilde sorts below everything, as in dpkg.
    """
    if not a or not b:
        return bool(a) - bool(b)

    epoch_a, _, rest_a = a.partition(":") if ":" in a else ("0", "", a)
    epoch_b, _, rest_b = b.partition(":") if ":" in b else ("0", "", b)
    by_epoch = int(epoch_a or 0) - int(epoch_b or 0)
    if by_epoch:
        return by_epoch

    seg_a, seg_b = _rpm_segments(rest_a), _rpm_segments(rest_b)
    for left, right in zip(seg_a, seg_b, strict=False):
        if left == "~" or right == "~":
            if left != right:
                return -1 if left == "~" else 1
            continue
        left_num, right_num = left[0].isdigit(), right[0].isdigit()
        if left_num != right_num:
            return 1 if left_num else -1  # a number outranks a word
        if left_num:
            trimmed_l, trimmed_r = left.lstrip("0") or "0", right.lstrip("0") or "0"
            if len(trimmed_l) != len(trimmed_r):
                return len(trimmed_l) - len(trimmed_r)
            if trimmed_l != trimmed_r:
                return -1 if trimmed_l < trimmed_r else 1
        elif left != right:
            return -1 if left < right else 1

    if len(seg_a) == len(seg_b):
        return 0
    # A trailing tilde makes the longer string the *smaller* one.
    longer, sign = (seg_a, 1) if len(seg_a) > len(seg_b) else (seg_b, -1)
    return -sign if longer[min(len(seg_a), len(seg_b))] == "~" else sign


def macro_rpms(*, offline: bool = False) -> list[Path]:
    """Every cached or fetchable macro RPM across the configured releases."""
    if offline:
        return sorted(cache_dir("rpm").glob("*.rpm"))
    out: list[Path] = []
    for release in RELEASES:
        for repo in REPOS:
            try:
                packages = list_macro_packages(release, repo)
            except Exception:
                continue
            for package in packages:
                path = fetch_rpm(package, offline=offline)
                if path is not None:
                    out.append(path)
    return out


# --------------------------------------------------------------------------
# Repository metadata: source packages, and the ring model's inputs
# --------------------------------------------------------------------------


def _primary_xml(base: str, *, offline: bool = False) -> str:
    """The `primary` metadata document for one repository tree, decompressed."""
    cached = cache_dir("rocky-md") / (
        base.replace("https://", "").replace("/", "_").strip("_") + "_primary.xml"
    )
    if cached.exists():
        return cached.read_text(encoding="utf-8", errors="replace")
    if offline:
        return ""
    repomd = _curl(base + "repodata/repomd.xml", timeout=60).decode("utf-8", "replace")
    match = re.search(r'<data type="primary">.*?<location href="([^"]+)"', repomd, re.S)
    if match is None:
        return ""
    raw = _curl(base + match.group(1))
    if match.group(1).endswith(".gz"):
        raw = gzip.decompress(raw)
    text = raw.decode("utf-8", "replace")
    cached.write_text(text, encoding="utf-8")
    return text


def _packages_from_primary(xml: str, base: str) -> dict[str, RockyPackage]:
    """Every package the document lists, newest version per name.

    Parsed with a regex rather than an XML tree because the document is tens of MB
    and the fields wanted are three attributes per entry. `compare_versions` picks
    the winner: a repository carries several builds of the same name, and taking
    the last occurrence would pick by document order rather than by version.
    """
    out: dict[str, RockyPackage] = {}
    for entry in re.finditer(
        r"<name>([^<]+)</name>.*?"
        r'<version[^>]*epoch="([^"]*)"[^>]*ver="([^"]+)"[^>]*rel="([^"]+)".*?'
        r'<location href="([^"]+)"',
        xml,
        re.S,
    ):
        name, epoch, ver, rel, href = entry.groups()
        candidate = RockyPackage(name=name, version=ver, release=rel, location=base + href)
        held = out.get(name)
        if held is None or (
            compare_versions(f"{epoch or 0}:{ver}-{rel}", f"0:{held.version}-{held.release}") > 0
        ):
            out[name] = candidate
    return out


def source_packages(
    release: str = "9", repos: tuple[str, ...] = REPOS, *, offline: bool = False
) -> dict[str, RockyPackage]:
    """Source RPMs available for a release, keyed by source package name."""
    out: dict[str, RockyPackage] = {}
    for repo in repos:
        base = f"{MIRROR}/{SOURCE_TREE.format(release=release, repo=repo)}"
        out.update(_packages_from_primary(_primary_xml(base, offline=offline), base))
    return out


def binary_packages(
    release: str = "9", repos: tuple[str, ...] = REPOS, *, offline: bool = False
) -> dict[str, RockyPackage]:
    """Binary RPMs available for a release, keyed by binary package name."""
    out: dict[str, RockyPackage] = {}
    for repo in repos:
        base = f"{MIRROR}/{BINARY_TREE.format(release=release, repo=repo)}"
        out.update(_packages_from_primary(_primary_xml(base, offline=offline), base))
    return out


def fetch_package(package: RockyPackage, *, offline: bool = False) -> Path | None:
    """Download one RPM into the cache, keyed by its filename."""
    dest = cache_dir("rpm") / package.location.rsplit("/", 1)[-1]
    if dest.exists():
        return dest
    if offline:
        return None
    data = _curl(package.location)
    if not data.startswith(_RPM_MAGIC):
        return None
    dest.write_bytes(data)
    return dest


def read_rpm_elf(path: Path, workdir: Path | None = None):
    """DT_NEEDED / DT_SONAME for every ELF object a binary RPM ships.

    The ring model needs no porting beyond this. Ring 0 is the dynamic link closure
    of sshd, systemd and dbus, which is a property of the ELF objects rather than of
    the packaging, so the same closure code consumes this.

    `readelf` parses; nothing is executed. See the note against `ldd` in the Ubuntu
    collector - it applies identically here, and more so, since an RPM analysed on a
    Debian host would resolve against the wrong libraries anyway.
    """
    import shutil
    import tempfile

    from .ubuntu import DebContents, read_elf_tree

    contents = DebContents(package=path.name)
    tmp = Path(workdir or tempfile.mkdtemp(prefix="osschain-rpm-"))
    tmp.mkdir(parents=True, exist_ok=True)
    try:
        raw = _payload(path.read_bytes())
    except (ValueError, OSError):
        return contents
    try:
        for name, body in cpio_members(raw):
            if not body.startswith(b"\x7fELF"):
                continue
            target = tmp / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(body)
        return read_elf_tree(tmp, contents)
    finally:
        if workdir is None:
            shutil.rmtree(tmp, ignore_errors=True)


def core_group_packages(release: str = "9", *, offline: bool = False) -> set[str]:
    """Binary packages in the `core` comps group - the Ring 1 basis for RPM.

    There is no `Priority: required` in this family. comps groups are the nearest
    equivalent statement of "what a minimal install lays down", and `core` is the
    one group `dnf` installs unconditionally.

    The substitution is not exact and the difference matters when comparing rings
    across families: Debian's priorities are a per-package property maintained by
    the archive, while a comps group is a curated list. Neither is the other.
    """
    base = f"{MIRROR}/{BINARY_TREE.format(release=release, repo='BaseOS')}"
    cached = cache_dir("rocky-md") / f"comps-{release}.xml"
    if cached.exists():
        xml = cached.read_text(encoding="utf-8", errors="replace")
    elif offline:
        return set()
    else:
        repomd = _curl(base + "repodata/repomd.xml", timeout=60).decode("utf-8", "replace")
        match = re.search(r'<data type="group">.*?<location href="([^"]+)"', repomd, re.S)
        if match is None:
            return set()
        raw = _curl(base + match.group(1))
        if match.group(1).endswith(".gz"):
            raw = gzip.decompress(raw)
        xml = raw.decode("utf-8", "replace")
        cached.write_text(xml, encoding="utf-8")

    group = re.search(r"<group>.*?<id>core</id>(.*?)</group>", xml, re.S)
    if group is None:
        return set()
    return set(re.findall(r"<packagereq[^>]*>([^<]+)</packagereq>", group.group(1)))
