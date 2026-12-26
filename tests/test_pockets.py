"""A suite is four pockets, not one index.

The release pocket is frozen at release day. Reading it alone describes a snapshot
that is no longer installed anywhere - which is how the pipeline came to be
scanning April 2024 bytes seventeen months later.
"""

from __future__ import annotations

import gzip

import pytest

from osschain.collect import ubuntu


def write_index(path, stanzas: list[dict[str, str]]) -> None:
    body = "\n\n".join("\n".join(f"{k}: {v}" for k, v in s.items()) for s in stanzas)
    path.write_bytes(gzip.compress((body + "\n").encode()))


# --------------------------------------------------------------------------
# Version ordering
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "lower, higher",
    [
        ("1.0", "1.1"),
        ("1.0-1", "1.0-2"),
        ("1.9", "1.10"),  # numeric, not lexical
        ("1.0~rc1", "1.0"),  # a tilde sorts below the end of the string
        ("1.0~rc1", "1.0~rc2"),
        ("2.42-4ubuntu2.8", "2.42-4ubuntu2.10"),
        ("25.1.4-0ubuntu0~24.04.1", "26.1-0ubuntu1~24.04.1"),
        ("1:9.6p1-3ubuntu13", "1:9.6p1-3ubuntu13.19"),
        ("5.6.1+really5.4.5-1", "5.6.1+really5.4.5-1ubuntu0.3"),
        ("1.0-1", "1:0.1-1"),  # an epoch outranks everything after it
        ("2:24.0.0-0ubuntu1.3", "2:24.2.0-0ubuntu2.1"),
    ],
)
def test_version_ordering_matches_dpkg(lower: str, higher: str) -> None:
    assert ubuntu.compare_versions(lower, higher) < 0
    assert ubuntu.compare_versions(higher, lower) > 0
    assert ubuntu.compare_versions(lower, lower) == 0


def test_leading_zeros_do_not_change_a_number() -> None:
    assert ubuntu.compare_versions("1.007", "1.7") == 0


# --------------------------------------------------------------------------
# Pocket overlay
# --------------------------------------------------------------------------


def test_release_pocket_is_overlaid_not_replaced(tmp_path, monkeypatch) -> None:
    """`-updates` carries only what changed, so it cannot be used on its own."""
    indexes = {
        "noble": [
            {"Package": "stable-pkg", "Version": "1.0-1"},
            {"Package": "patched-pkg", "Version": "2.0-1"},
        ],
        "noble-updates": [{"Package": "patched-pkg", "Version": "2.0-1ubuntu0.1"}],
        "noble-security": [],
    }
    written = {}
    for pocket, stanzas in indexes.items():
        path = tmp_path / f"{pocket}.gz"
        write_index(path, stanzas)
        written[pocket] = path
    monkeypatch.setattr(ubuntu, "fetch_index", lambda s, *a, **k: written[s])

    merged = ubuntu.load_suite_sources("noble", "main")

    assert set(merged) == {"stable-pkg", "patched-pkg"}, "release-only packages must survive"
    assert merged["patched-pkg"].version == "2.0-1ubuntu0.1"


def test_highest_version_wins_when_pockets_disagree(tmp_path, monkeypatch) -> None:
    """47 source packages in noble/main differ between `-updates` and `-security`.

    Applying the pockets in a fixed order would let a stale one overwrite a newer
    one, which is the very failure this overlay exists to prevent.
    """
    indexes = {
        "noble": [{"Package": "p", "Version": "1.0-1"}],
        "noble-updates": [{"Package": "p", "Version": "1.0-1ubuntu0.3"}],
        "noble-security": [{"Package": "p", "Version": "1.0-1ubuntu0.2"}],
    }
    written = {}
    for pocket, stanzas in indexes.items():
        path = tmp_path / f"{pocket}.gz"
        write_index(path, stanzas)
        written[pocket] = path
    monkeypatch.setattr(ubuntu, "fetch_index", lambda s, *a, **k: written[s])

    assert ubuntu.load_suite_sources("noble", "main")["p"].version == "1.0-1ubuntu0.3"


def test_backports_is_not_read() -> None:
    """apt pins backports below the default priority, so it is not what ships."""
    assert ubuntu.suite_pockets("noble") == ("noble", "noble-updates", "noble-security")


def test_a_missing_pocket_is_not_fatal_offline(tmp_path, monkeypatch) -> None:
    """A devel suite has no `-updates`; the cache may not have every pocket."""
    path = tmp_path / "noble.gz"
    write_index(path, [{"Package": "p", "Version": "1.0-1"}])

    def fetch(suite, *a, **k):
        if suite != "noble":
            raise FileNotFoundError(suite)
        return path

    monkeypatch.setattr(ubuntu, "fetch_index", fetch)
    assert set(ubuntu.load_suite_sources("noble", "main", offline=True)) == {"p"}

    with pytest.raises(FileNotFoundError):
        ubuntu.load_suite_sources("noble", "main", offline=False)


# --------------------------------------------------------------------------
# More than one Debian-family archive
# --------------------------------------------------------------------------


def test_debian_publishes_xz_indexes_and_ubuntu_gz() -> None:
    """Guessing the compression returns 404. Debian no longer ships Sources.gz."""
    assert ubuntu.distro("ubuntu").index_suffix == "gz"
    assert ubuntu.distro("debian").index_suffix == "xz"


def test_debian_serves_security_from_a_different_archive_root() -> None:
    """Not merely a different host - a different root, so the path differs too."""
    debian = ubuntu.distro("debian")
    assert debian.mirror_for("trixie") == "https://deb.debian.org/debian"
    assert debian.mirror_for("trixie-security") == "https://security.debian.org/debian-security"

    ubu = ubuntu.distro("ubuntu")
    assert ubu.mirror_for("noble-security") == ubu.mirror_for("noble")


def test_an_unknown_distribution_says_what_is_known() -> None:
    with pytest.raises(ValueError, match="debian, ubuntu"):
        ubuntu.distro("fedora")


def test_index_cache_expires_so_a_stale_index_stops_naming_deleted_files(tmp_path) -> None:
    """The failure mode reading `-updates` introduced.

    The release pocket is frozen, so a cached index stayed valid forever. `-updates`
    replaces packages and the archive deletes what they superseded, so an index
    cached indefinitely starts pointing at files that are gone.
    """
    assert ubuntu.INDEX_MAX_AGE > 0
    assert issubclass(ubuntu.PoolFileGone, FileNotFoundError), (
        "the sweep catches FileNotFoundError to skip a package; a gone pool file "
        "must take that path rather than crash the run"
    )


def test_debian_security_files_are_fetched_from_the_security_archive(tmp_path, monkeypatch) -> None:
    """Debian's -security pool is another host and archive root.

    A file named only by the security index (`pool/updates/...`) does not exist
    on deb.debian.org; asking for it there was a 404 that stopped the first
    trixie sweep at dbus.
    """
    indexes = {
        "trixie": [
            {"Package": "dbus", "Version": "1.16.2-2", "Filename": "pool/main/d/dbus/a.deb"},
            {"Package": "zlib1g", "Version": "1:1.3-1", "Filename": "pool/main/z/zlib/z.deb"},
        ],
        "trixie-updates": [],
        "trixie-security": [
            {
                "Package": "dbus",
                "Version": "1.16.6-0+deb13u1",
                "Filename": "pool/updates/main/d/dbus/b.deb",
            }
        ],
    }
    written = {}
    for pocket, stanzas in indexes.items():
        path = tmp_path / f"{pocket}.gz"
        write_index(path, stanzas)
        written[pocket] = path
    monkeypatch.setattr(ubuntu, "fetch_index", lambda s, *a, **k: written[s])
    monkeypatch.setattr(ubuntu, "cache_dir", lambda kind: tmp_path)
    urls: list[str] = []
    monkeypatch.setattr(ubuntu, "_fetch", lambda url, dest, **k: urls.append(url) or dest)

    merged = ubuntu.load_suite_binaries("trixie", "main", dist="debian")
    ubuntu.fetch_deb(merged["dbus"], dist="debian")
    ubuntu.fetch_deb(merged["zlib1g"], dist="debian")

    assert urls == [
        "https://security.debian.org/debian-security/pool/updates/main/d/dbus/b.deb",
        "https://deb.debian.org/debian/pool/main/z/zlib/z.deb",
    ]


def test_a_pocket_the_archive_does_not_publish_is_skipped(tmp_path, monkeypatch) -> None:
    """sid has no -updates or -security; `_fetch` reports their 404 as PoolFileGone."""
    path = tmp_path / "sid.gz"
    write_index(path, [{"Package": "p", "Version": "1.0-1"}])

    def fetch(suite, *a, **k):
        if suite != "sid":
            raise ubuntu.PoolFileGone(f"https://deb.debian.org/debian/dists/{suite}/x")
        return path

    monkeypatch.setattr(ubuntu, "fetch_index", fetch)
    assert ubuntu.load_suite_sources("sid", "main", dist="debian")["p"].version == "1.0-1"
