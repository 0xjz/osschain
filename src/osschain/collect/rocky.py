"""Rocky Linux packages, for the macro corpus.

Distributions patch the autotools macros they ship, and the patched copy is what
`libtoolize` hands a project. Debian's builds alone do not cover the range in
circulation: measured over the population, `audit` and `fribidi` each carry two
lines that no Debian libtool has and Rocky 9's does, because Rocky ships libtool
2.4.6 where Debian ships 2.4.7.

Only the corpus side is implemented. Deriving a *population* from Rocky would be a
separate port: there is no `Priority: required`, no DEP-12 `Repository:` field,
and the source model is a spec file plus patches rather than an orig tarball.

RPM is read here rather than shelled out to, because `rpm2cpio` is not present on
a Debian-family analysis host and the format is simple enough not to warrant the
dependency. Nothing is executed; the payload is decompressed and walked.
"""

from __future__ import annotations

import gzip
import re
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path

from ..paths import cache_dir

MIRROR = "https://dl.rockylinux.org/pub/rocky"

#: Releases to harvest. Older ones matter as much as new: a tarball released in
#: 2021 was built against whatever toolchain was current then.
RELEASES = ("9", "8")
REPOS = ("AppStream", "BaseOS")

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


def read_rpm_aclocal(path: Path) -> dict[str, bytes]:
    """Macros an RPM installs into /usr/share/aclocal, keyed by filename."""
    try:
        raw = _payload(Path(path).read_bytes())
    except (ValueError, OSError):
        return {}

    out: dict[str, bytes] = {}
    position = 0
    while position + 110 <= len(raw):
        if raw[position : position + 6] != _CPIO_MAGIC:
            break
        fields = [
            int(raw[position + 6 + i * 8 : position + 6 + (i + 1) * 8], 16) for i in range(13)
        ]
        name_size, file_size = fields[11], fields[6]
        name = raw[position + 110 : position + 110 + name_size - 1].decode("utf-8", "replace")
        content_at = (position + 110 + name_size + 3) & ~3
        if name == "TRAILER!!!":
            break
        if ACLOCAL_DIR in name and name.endswith(".m4"):
            out[name.split(ACLOCAL_DIR, 1)[1]] = raw[content_at : content_at + file_size]
        position = (content_at + file_size + 3) & ~3
    return out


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
