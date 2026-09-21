"""Popularity ranking, used to choose what to scan first.

Offline: the ranking is parsed from a fixture-shaped string, never fetched.
"""

from __future__ import annotations

from osschain.collect import popcon

SAMPLE = """\
#Format
#<name> is the package name;
#
#rank name inst vote old recent no-files (maintainer)
1 debconf 282247 15000 260000 7000 0 (Debconf Developers)
2 adduser 282245 12000 260000 7000 0 (Debian QA Group)
3 libacl1 282238 11000 260000 7000 0 (Guillem Jover)
4 vim-common 150000 90000 50000 9000 0 (Debian Vim Maintainers)
5 vim-runtime 149000 89000 50000 9000 0 (Debian Vim Maintainers)
--------------------------------------------------------------
"""


def _entries(tmp_path):
    path = tmp_path / "by_inst"
    path.write_text(SAMPLE)
    return popcon.load_ranking(path)


def test_ranking_parses_in_popularity_order(tmp_path):
    entries = _entries(tmp_path)

    assert [e.binary for e in entries] == [
        "debconf",
        "adduser",
        "libacl1",
        "vim-common",
        "vim-runtime",
    ]
    assert entries[0].installed == 282247
    assert entries[0].votes == 15000


def test_comment_and_separator_rows_are_ignored(tmp_path):
    assert all(not e.binary.startswith(("#", "-")) for e in _entries(tmp_path))


def test_binaries_collapse_onto_their_source_package(tmp_path):
    """Ranking is by binary; several map to one source, and the best rank wins."""
    entries = _entries(tmp_path)
    binary_to_source = {
        "debconf": "debconf",
        "adduser": "adduser",
        "libacl1": "acl",
        "vim-common": "vim",
        "vim-runtime": "vim",
    }

    got = popcon.top_source_packages(entries, binary_to_source, limit=10)

    assert got == ["debconf", "adduser", "acl", "vim"]


def test_limit_counts_source_packages_not_binaries(tmp_path):
    entries = _entries(tmp_path)
    binary_to_source = {
        "debconf": "debconf",
        "adduser": "adduser",
        "libacl1": "acl",
        "vim-common": "vim",
        "vim-runtime": "vim",
    }

    assert popcon.top_source_packages(entries, binary_to_source, limit=2) == [
        "debconf",
        "adduser",
    ]


def test_binaries_with_no_known_source_are_skipped(tmp_path):
    entries = _entries(tmp_path)

    got = popcon.top_source_packages(entries, {"libacl1": "acl"}, limit=10)

    assert got == ["acl"]
