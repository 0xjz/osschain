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


def _cpio_entry(name: str, content: bytes) -> bytes:
    name_bytes = name.encode() + b"\x00"
    fields = [0] * 13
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
