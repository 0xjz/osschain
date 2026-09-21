"""Ring model and the M2 Step 0 coverage classification.

Offline: the link closure takes an injected scan function, so no .deb is fetched.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from osschain.analyze import population
from osschain.collect.ubuntu import BinaryPackage, DebContents, SourcePackage


def _bin(name, *, source=None, priority="optional", depends=(), essential=False):
    return BinaryPackage(
        name=name,
        version="1",
        source=source or name,
        priority=priority,
        section="libs",
        essential=essential,
        depends=tuple(depends),
        filename=f"pool/{name}.deb",
        size=1,
        sha256="",
    )


def _src(name, version, fmt="3.0 (quilt)", orig=True):
    files = ((f"{name}_{version.rsplit('-', 1)[0]}.orig.tar.xz", 1, "x"),) if orig else ()
    return SourcePackage(name=name, version=version, format=fmt, directory="", files=files)


# --------------------------------------------------------------------------
# link closure
# --------------------------------------------------------------------------


def test_closure_follows_observed_links_not_declared_dependencies():
    """The reference case in miniature.

    sshd declares no dependency on liblzma, and never did. The edge exists only
    because the shipped binary links libsystemd, which links liblzma. A closure
    built from Depends alone misses it; this one must not.
    """
    binaries = {
        "openssh-server": _bin("openssh-server", source="openssh", depends=["libsystemd0"]),
        "libsystemd0": _bin("libsystemd0", source="systemd", depends=["liblzma5"]),
        "liblzma5": _bin("liblzma5", source="xz-utils"),
    }
    contents = {
        "openssh-server": DebContents("openssh-server", {"usr/sbin/sshd": ("libsystemd.so.0",)}),
        "libsystemd0": DebContents(
            "libsystemd0",
            {"usr/lib/libsystemd.so.0": ("liblzma.so.5",)},
            {"usr/lib/libsystemd.so.0": "libsystemd.so.0"},
        ),
        "liblzma5": DebContents("liblzma5", {}, {"usr/lib/liblzma.so.5": "liblzma.so.5"}),
    }

    closure, graph = population.build_link_closure(
        ("openssh-server",), binaries, lambda p: contents[p.name]
    )

    assert closure == {"openssh-server", "libsystemd0", "liblzma5"}
    assert graph.soname_owner["liblzma.so.5"] == "liblzma5"

    rings = population.Rings(ring0=closure)
    assert rings.source_packages(binaries)["xz-utils"] == "ring0"


def test_declared_dependency_without_a_link_is_not_an_edge():
    """Depends bounds the search; it is not itself evidence of a trust path."""
    binaries = {
        "app": _bin("app", depends=["helper"]),
        "helper": _bin("helper"),
    }
    contents = {
        "app": DebContents("app", {"usr/bin/app": ("libc.so.6",)}),
        "helper": DebContents("helper", {}, {}),  # ships no library
    }

    closure, _graph = population.build_link_closure(("app",), binaries, lambda p: contents[p.name])

    assert closure == {"app"}


def test_unresolved_sonames_are_reported():
    binaries = {"app": _bin("app")}
    contents = {"app": DebContents("app", {"usr/bin/app": ("libmystery.so.9",)})}

    _closure, graph = population.build_link_closure(("app",), binaries, lambda p: contents[p.name])

    assert "libmystery.so.9" in graph.unresolved


# --------------------------------------------------------------------------
# ring 1
# --------------------------------------------------------------------------


def test_ring1_selects_priority_and_toolchain():
    binaries = {
        "libc6": _bin("libc6", priority="required"),
        "systemd": _bin("systemd", priority="important"),
        "autoconf": _bin("autoconf", priority="optional"),
        "cowsay": _bin("cowsay", priority="optional"),
    }

    members = population.ring1_members(binaries)

    assert members == {"libc6", "systemd", "autoconf"}


# --------------------------------------------------------------------------
# Step 0 coverage
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "fmt", "basis"),
    [
        ("5.4.5-0.3", "3.0 (quilt)", "upstream"),
        ("1.35-4", "3.0 (quilt)", "upstream"),
        ("2.9.14+dfsg-1", "3.0 (quilt)", "maintainer"),
        ("1.2.0+ds-2", "3.0 (quilt)", "maintainer"),
        ("5.6.1+really5.4.5-1", "3.0 (quilt)", "maintainer"),
        ("1.0~git20240101-1", "3.0 (quilt)", "maintainer"),
        ("2.5-1", "3.0 (native)", "none"),
    ],
)
def test_coverage_classification(version, fmt, basis):
    src = _src("pkg", version, fmt, orig="native" not in fmt)
    assert population.classify_coverage(src).basis == basis


def test_reference_case_is_not_upstream_comparable():
    """xz-utils in noble ships 5.6.1+really5.4.5.

    The distribution's response to CVE-2024-3094 was to ship an older upstream
    under a higher version number. The resulting orig tarball corresponds to no
    upstream tag named for that version, so the maintainer is inside the
    verification scope for it.
    """
    verdict = population.classify_coverage(_src("xz-utils", "5.6.1+really5.4.5-1"))

    assert verdict.basis == "maintainer"
    assert "+really" in verdict.reason


# --------------------------------------------------------------------------
# upstream resolution
# --------------------------------------------------------------------------


def test_packaging_repository_is_never_accepted_as_upstream():
    """Vcs-Git points at Debian's packaging repo, not upstream's source history."""
    src = SourcePackage(
        name="pkg",
        version="1-1",
        format="3.0 (quilt)",
        directory="",
        vcs_git="https://salsa.debian.org/team/pkg.git",
        vcs_browser="https://salsa.debian.org/team/pkg",
    )
    files = {"metadata": "Repository: https://salsa.debian.org/team/pkg.git\n"}

    assert population.resolve_upstream_repo(src, files) is None


def test_dep12_repository_wins():
    src = SourcePackage(
        name="pkg",
        version="1-1",
        format="3.0 (quilt)",
        directory="",
        homepage="https://example.invalid/",
    )
    files = {"metadata": "Contact: x\nRepository: https://github.com/o/pkg.git\n"}

    got = population.resolve_upstream_repo(src, files)

    assert got is not None and got.origin == "dep12"
    assert got.url == "https://github.com/o/pkg.git"


def test_watch_tarball_directory_is_not_a_repository():
    """Watch files usually point at a download directory, not a git remote."""
    src = SourcePackage(name="pkg", version="1-1", format="3.0 (quilt)", directory="")
    files = {
        "watch": "version=4\nhttps://sourceware.org/elfutils/ftp/(\\d.\\d*)/pkg-(.*).tar.bz2\n"
    }

    assert population.resolve_upstream_repo(src, files) is None


def test_curated_table_covers_what_metadata_does_not():
    """The reference case has no DEP-12 pointer; without curation it is invisible."""
    src = SourcePackage(
        name="xz-utils", version="5.6.1+really5.4.5-1", format="3.0 (quilt)", directory=""
    )

    got = population.resolve_upstream_repo(src, {})

    assert got is not None and got.origin == "curated"
    assert "tukaani" in got.url


def test_gnu_homepage_convention():
    src = SourcePackage(
        name="somegnu",
        version="1-1",
        format="3.0 (quilt)",
        directory="",
        homepage="https://www.gnu.org/software/somegnu/",
    )

    got = population.resolve_upstream_repo(src, {})

    assert got is not None and got.origin == "convention"
    assert got.url == "https://git.savannah.gnu.org/git/somegnu.git"


# --------------------------------------------------------------------------
# contributor stats
# --------------------------------------------------------------------------


def test_contributor_stats_does_not_retain_addresses():
    """Ethical constraint: identities are needed only to tell authors apart."""
    lines = ["alice@example.invalid\t2026-01-01T00:00:00+00:00"] * 10

    stats = population.contributor_stats("pkg", lines)

    assert stats.commits == 10
    assert all("@" not in key for key, _n in stats.top_authors)
    assert "alice" not in repr(stats)


def test_drive_by_contributors_do_not_raise_bus_factor():
    """One patch does not make a maintainer; counting it as one is the classic error."""
    lines = ["core@x\t2026-01-01T00:00:00+00:00"] * 50
    lines += [f"drive{i}@x\t2026-01-01T00:00:00+00:00" for i in range(40)]

    stats = population.contributor_stats("pkg", lines)

    assert stats.authors == 41
    assert stats.bus_factor == 1
    assert stats.low_bus_factor


# --------------------------------------------------------------------------
# version mangling and tag naming
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        # Debian's CVE-2024-3094 response: an older upstream under a higher number.
        ("5.6.1+really5.4.5", "5.4.5"),
        ("2.9.14+dfsg", "2.9.14"),
        ("1.19+dfsg", "1.19"),
        ("1.3.dfsg", "1.3"),
        ("1.2.0+ds", "1.2.0"),
        ("5.3.28+dfsg2", "5.3.28"),
        ("5.4.5", "5.4.5"),
    ],
)
def test_effective_upstream_version(version, expected):
    assert population.effective_upstream_version(version) == expected


@pytest.mark.parametrize(
    ("version", "tags", "expected"),
    [
        ("5.4.5", ["v5.4.5", "v5.6.1"], "v5.4.5"),
        ("1.11.0", ["libssh2-1.11.0"], "libssh2-1.11.0"),
        ("2.13.2", ["VER-2-13-2"], "VER-2-13-2"),
        ("4.9", ["4.9", "4.8"], "4.9"),
        # prefix and suffix at once
        ("1.19", ["popt-1.19-release", "popt-1.18-release"], "popt-1.19-release"),
        # a dated release suffix
        ("3.9.1", ["nettle_3.9.1_release_20230601"], "nettle_3.9.1_release_20230601"),
        # separators differ between the version and the tag
        ("1.16", ["popt-1_16-release"], "popt-1_16-release"),
        # bash tags 5.2 only; the patch level is not a tag and must not be guessed
        ("5.2.21", ["bash-5.2", "bash-5.1"], None),
    ],
)
def test_resolve_tag_across_observed_conventions(version, tags, expected):
    assert population.resolve_tag(Path("."), version, lambda r, *a: " ".join(tags)) == expected
