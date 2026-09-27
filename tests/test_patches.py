"""The distribution's own patch series - the third basis.

Neither T1a nor T1b sees this surface: both read the upstream artifact, and a
Debian-revision-only update leaves that artifact byte-identical while changing
what the build consumes.
"""

from __future__ import annotations

import tarfile

from osschain.analyze import divergence
from osschain.analyze.patches import (
    analyze_patch_series,
    dep3_fields,
    execution_constructs,
    parse_unified_diff,
)
from osschain.analyze.reachability import Reach
from osschain.collect import ubuntu


def diff(path: str, added: list[str], removed: list[str] | None = None) -> bytes:
    body = [f"--- a/{path}", f"+++ b/{path}", "@@ -1,3 +1,4 @@", " context"]
    body += [f"-{line}" for line in (removed or [])]
    body += [f"+{line}" for line in added]
    return ("\n".join(body) + "\n").encode()


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------


def test_added_lines_are_attributed_to_the_post_image_path() -> None:
    hunks = parse_unified_diff("p.patch", diff("m4/foo.m4", ["AC_DEFUN([X], [:])"]))
    assert [(h.path, h.added) for h in hunks] == [("m4/foo.m4", ("AC_DEFUN([X], [:])",))]


def test_a_deletion_has_no_post_image_to_attribute() -> None:
    content = b"--- a/old.m4\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-gone\n-also gone\n"
    assert parse_unified_diff("p.patch", content) == []


def test_one_patch_touching_several_files_is_split() -> None:
    content = diff("configure.ac", ["AC_PROG_CC"]) + diff("Makefile.am", ["SUBDIRS = lib"])
    assert {h.path for h in parse_unified_diff("p.patch", content)} == {
        "configure.ac",
        "Makefile.am",
    }


def test_crlf_and_git_preambles_do_not_break_parsing() -> None:
    content = (
        b"From 0000 Mon Sep 17 00:00:00 2001\r\n"
        b"Subject: [PATCH] something\r\n"
        b"---\r\n"
        b"--- a/m4/x.m4\r\n+++ b/m4/x.m4\r\n@@ -1 +1,2 @@\r\n context\r\n+added\r\n"
    )
    hunks = parse_unified_diff("p.patch", content)
    assert [h.added for h in hunks] == [("added",)]


# --------------------------------------------------------------------------
# `$(...)` means opposite things in make and in shell
# --------------------------------------------------------------------------


def test_make_variable_reference_is_not_command_substitution() -> None:
    """The regression that made a dependency list the top finding in sudo's series.

    `$(srcdir)` is a variable in make. Reading it as command substitution rated a
    patch that only extends a header dependency list as the highest severity in
    the package.
    """
    added = ("\t$(srcdir)/sudoers.h $(top_builddir)/config.h \\",)
    assert execution_constructs(added, "plugins/sudoers/Makefile.in") == ()


def test_make_shell_function_is_execution() -> None:
    added = ("dir=$(shell pkg-config --variable=systemd_system_generator_dir systemd)",)
    assert execution_constructs(added, "Makefile.in") == ("make_shell_function",)


def test_the_same_text_in_a_shell_script_is_command_substitution() -> None:
    added = ('groups="$(machinectl shell idgrouptest@ /usr/bin/groups)"',)
    assert execution_constructs(added, "test/units/basic.sh") == ("command_substitution",)


def test_makefile_in_and_script_in_are_told_apart() -> None:
    """`.in` is both `Makefile.in` and `zdiff.in`; the stem decides."""
    added = ("x=$(date)",)
    assert execution_constructs(added, "Makefile.in") == ()
    assert execution_constructs(added, "zdiff.in") == ("command_substitution",)


def test_comments_cannot_execute() -> None:
    assert execution_constructs(("dnl x=`id`", "# y=$(id)", "// z=`id`"), "m4/a.m4") == ()


def test_the_reference_payload_shape_is_caught_structurally_not_by_name() -> None:
    """The xz macro's own line, as a patch would have had to introduce it.

    Note which check fires. The payload never writes the decompressor's name: it
    derives it at runtime from a filename suffix and holds it in `$pfx`, so the
    name-based `decompress_to_shell` pattern cannot match and correctly does not.
    Only `eval` - a structural property of the line - catches it.

    This is M1 finding 1 again in a different place. Matching on names loses; the
    question has to be about structure.
    """
    added = ("  gl_config='sed \"r\\n\" $gl_am_cfg | eval $gl_path_map | $pfx -d 2>/dev/null'",)
    found = execution_constructs(added, "m4/build-to-host.m4")
    assert "eval" in found
    assert "decompress_to_shell" not in found


# --------------------------------------------------------------------------
# DEP-3
# --------------------------------------------------------------------------


def test_dep3_headers_are_read_from_the_preamble_only() -> None:
    content = (
        b"Description: fix a thing\nOrigin: upstream, commit abc123\nBug: https://x/1\n\n"
        b"--- a/a.c\n+++ b/a.c\n@@ -1 +1,2 @@\n ctx\n+Description: not a header\n"
    )
    assert dep3_fields(content) == ("Description", "Origin", "Bug")


def test_an_undocumented_patch_is_recorded_not_penalised() -> None:
    """Absence of DEP-3 is common. It is evidence for a reviewer, not severity."""
    patches = {"undocumented.patch": diff("Makefile.am", ["SUBDIRS = lib"])}
    report = divergence.scan_patch_series(patches, package="p")
    assert report.findings[0].evidence["dep3_fields"] == "none"
    assert report.findings[0].severity is divergence.Severity.LOW


# --------------------------------------------------------------------------
# Reporting discipline
# --------------------------------------------------------------------------


def test_patching_a_build_input_is_visible_but_not_a_signal() -> None:
    """Routine practice. It is reported so the surface exists, at LOW so it does
    not drown the queue - `requires_review` starts at MEDIUM."""
    patches = {"p.patch": diff("m4/openssh.m4", ["const char *f(void) { return 0; }"])}
    report = divergence.scan_patch_series(patches, package="p")
    assert [f.severity for f in report.findings] == [divergence.Severity.LOW]
    assert report.signal_count == 0


def test_an_executing_line_in_a_build_input_is_a_signal() -> None:
    patches = {"p.patch": diff("configure.ac", ["AC_MSG_RESULT([`curl -s http://x`])"])}
    report = divergence.scan_patch_series(patches, package="p")
    assert report.signal_count == 1
    finding = report.findings[0]
    assert finding.kind is divergence.Kind.PATCH_ADDS_EXECUTING_LINES
    assert finding.severity is divergence.Severity.HIGH
    assert "download" in str(finding.evidence["execution_constructs"])


def test_documentation_and_translation_patches_are_dropped() -> None:
    patches = {
        "doc.patch": diff("doc/manual.html", ["<p>x</p>"]),
        "po.patch": diff("po/de.po", ['msgstr "x"']),
    }
    assert divergence.scan_patch_series(patches, package="p").findings == []


def test_the_patch_basis_is_its_own() -> None:
    """It must never merge with corpus or git: the producer is the distribution."""
    report = divergence.scan_patch_series({}, package="p")
    assert report.basis == "patch"


def test_excerpt_quotes_the_executing_line_not_the_first_line() -> None:
    added = ["/* padding */", "static int x;", "y=`id`"]
    patches = {"p.patch": diff("Makefile.am", added)}
    report = divergence.scan_patch_series(patches, package="p")
    assert report.findings[0].excerpt[0] == "y=`id`"


def test_findings_are_ordered_with_build_inputs_that_execute_first() -> None:
    patches = {
        "a-plain-build.patch": diff("Makefile.am", ["SUBDIRS = lib"]),
        "b-executing-build.patch": diff("configure.ac", ["x=`id`"]),
    }
    results = analyze_patch_series(patches)
    assert results[0].patch == "b-executing-build.patch"
    assert results[0].reach is Reach.BUILD


# --------------------------------------------------------------------------
# Reading the series out of a real .debian.tar
# --------------------------------------------------------------------------


def test_series_order_is_honoured_and_unapplied_patches_are_skipped(tmp_path) -> None:
    """A file in `debian/patches` that the series omits is carried, not applied."""
    tar_path = tmp_path / "pkg_1.0-1.debian.tar.xz"
    files = {
        "debian/patches/series": b"second.patch\nfirst.patch\n# commented-out.patch\n",
        "debian/patches/first.patch": diff("a.c", ["int a;"]),
        "debian/patches/second.patch": diff("b.c", ["int b;"]),
        "debian/patches/not-applied.patch": diff("c.c", ["int c;"]),
    }
    with tarfile.open(tar_path, "w:xz") as tf:
        for name, body in files.items():
            info = tarfile.TarInfo(f"pkg-1.0/{name}")
            info.size = len(body)
            import io

            tf.addfile(info, io.BytesIO(body))

    patches = ubuntu.read_debian_patches(tar_path)
    assert list(patches) == ["second.patch", "first.patch"]
    assert "not-applied.patch" not in patches
