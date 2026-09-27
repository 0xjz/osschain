"""RPM reading for the macro corpus.

`rpm2cpio` is not present on a Debian-family analysis host, so the format is
parsed directly. These tests build a minimal RPM in memory rather than shipping
a 600 KB fixture, and never touch the network.
"""

from __future__ import annotations

import gzip
import struct

import pytest

from osschain.collect import rocky


def _header(entries: int = 0, store: int = 0) -> bytes:
    """An RPM header: magic, version, reserved, index count, store size."""
    return b"\x8e\xad\xe8\x01" + b"\x00" * 4 + struct.pack(">II", entries, store)


def _cpio_entry(name: str, content: bytes, mode: int = 0o100644) -> bytes:
    name_bytes = name.encode() + b"\x00"
    fields = [0] * 13
    fields[1] = mode  # S_IFREG plus permissions, as a real RPM sets it
    fields[6] = len(content)  # filesize
    fields[11] = len(name_bytes)  # namesize
    head = b"070701" + b"".join(f"{v:08X}".encode() for v in fields)
    block = head + name_bytes
    block += b"\x00" * (-len(block) % 4)
    block += content
    block += b"\x00" * (-len(block) % 4)
    return block


def _rpm(payload: bytes) -> bytes:
    lead = b"\xed\xab\xee\xdb" + b"\x00" * 92
    signature = _header()
    body = lead + signature
    body += b"\x00" * (-len(body) % 8)  # the main header is 8-byte aligned
    return body + _header() + gzip.compress(payload)


MACRO = b"# libtool.m4 serial 59\nAC_DEFUN([LT_INIT], [:])\n"


def test_reads_macros_an_rpm_installs_into_aclocal(tmp_path):
    payload = (
        _cpio_entry("./usr/share/aclocal/libtool.m4", MACRO)
        + _cpio_entry("./usr/bin/libtool", b"#!/bin/sh\n")
        + _cpio_entry("TRAILER!!!", b"")
    )
    path = tmp_path / "libtool.rpm"
    path.write_bytes(_rpm(payload))

    got = rocky.read_rpm_aclocal(path)

    assert list(got) == ["libtool.m4"]
    assert got["libtool.m4"] == MACRO


def test_a_non_rpm_yields_nothing_rather_than_raising(tmp_path):
    """A truncated or mislabelled download must not abort a corpus build."""
    path = tmp_path / "broken.rpm"
    path.write_bytes(b"not an rpm at all")

    assert rocky.read_rpm_aclocal(path) == {}


def test_files_outside_aclocal_are_ignored(tmp_path):
    payload = _cpio_entry("./usr/share/doc/libtool/README.m4", MACRO) + _cpio_entry(
        "TRAILER!!!", b""
    )
    path = tmp_path / "x.rpm"
    path.write_bytes(_rpm(payload))

    assert rocky.read_rpm_aclocal(path) == {}


@pytest.mark.parametrize("marker", [b"\xed\xab\xee\xdb", b"XXXX"])
def test_payload_requires_the_rpm_magic(marker):
    with pytest.raises(ValueError):
        rocky._payload(marker + b"\x00" * 200)


def test_a_directory_entry_is_not_read_as_content(tmp_path):
    """Directories and symlinks carry no payload. Everything else is read."""
    payload = (
        _cpio_entry("./usr/share/aclocal", b"", mode=0o040755)
        + _cpio_entry("./usr/share/aclocal/x.m4", MACRO)
        + _cpio_entry("TRAILER!!!", b"")
    )
    path = tmp_path / "p.rpm"
    path.write_bytes(_rpm(payload))
    assert list(rocky.read_rpm_aclocal(path)) == ["x.m4"]


def test_an_entry_with_no_mode_is_still_read(tmp_path):
    """Unattributable fails toward being read, not toward disappearing.

    Requiring S_IFREG would silently drop any entry whose mode header is unusual,
    which is the wrong direction for a tool whose job is to notice content.
    """
    payload = _cpio_entry("./usr/share/aclocal/y.m4", MACRO, mode=0) + _cpio_entry(
        "TRAILER!!!", b""
    )
    path = tmp_path / "p.rpm"
    path.write_bytes(_rpm(payload))
    assert list(rocky.read_rpm_aclocal(path)) == ["y.m4"]


def test_a_source_rpm_splits_into_tarball_patches_and_spec(tmp_path):
    """Verified against xz-5.2.5-8.el9_0.src.rpm, which has exactly this shape."""
    payload = (
        _cpio_entry("xz-5.2.5.tar.xz", b"\xfd7zXZ\x00" + b"x" * 500)
        + _cpio_entry("xz-cve-2022-1271.patch", b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n")
        + _cpio_entry("xz.spec", b"Name: xz\nPatch0: xz-cve-2022-1271.patch\n")
        + _cpio_entry("TRAILER!!!", b"")
    )
    path = tmp_path / "xz.src.rpm"
    path.write_bytes(_rpm(payload))

    archive, patches, spec = rocky.read_srpm(path)
    assert archive is not None and archive[0] == "xz-5.2.5.tar.xz"
    assert list(patches) == ["xz-cve-2022-1271.patch"]
    assert rocky.spec_patch_order(spec) == ("xz-cve-2022-1271.patch",)


def test_the_largest_archive_is_taken_as_the_source_release(tmp_path):
    """Several archives can appear; docs and test corpora ship separately."""
    payload = (
        _cpio_entry("foo-docs.tar.gz", b"\x1f\x8b" + b"d" * 50)
        + _cpio_entry("foo-1.0.tar.gz", b"\x1f\x8b" + b"s" * 5000)
        + _cpio_entry("TRAILER!!!", b"")
    )
    path = tmp_path / "foo.src.rpm"
    path.write_bytes(_rpm(payload))
    archive, _patches, _spec = rocky.read_srpm(path)
    assert archive is not None and archive[0] == "foo-1.0.tar.gz"


@pytest.mark.parametrize(
    "lower, higher",
    [
        ("1.0", "1.0.0"),  # the longer segment list wins
        ("1.0~rc1", "1.0"),  # tilde sorts below the end
        ("1.a", "1.1"),  # a number outranks a word, whatever its value
        ("1.9", "1.0010"),  # digit-run length decides before value
        ("2.4.6", "2.4.7"),
        ("252-67.el9", "252-68.el9"),
        ("1:1.0", "2:0.1"),  # epoch first
    ],
)
def test_rpm_version_ordering_is_not_dpkg_ordering(lower, higher):
    """`rpmvercmp` differs from dpkg in two ways that bite.

    A numeric run always outranks an alphabetic one, and separators are discarded
    entirely, so `1.2.3` and `1_2_3` compare equal.
    """
    assert rocky.compare_versions(lower, higher) < 0
    assert rocky.compare_versions(higher, lower) > 0


def test_separators_are_not_significant_to_rpm():
    assert rocky.compare_versions("1.2.3", "1_2_3") == 0
