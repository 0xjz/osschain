"""Reachability drives severity, so its edges are worth pinning down."""

from __future__ import annotations

import pytest

from osschain.analyze.reachability import Reach, reachability


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("m4/build-to-host.m4", Reach.BUILD),
        ("configure", Reach.BUILD),
        ("configure.ac", Reach.BUILD),
        ("Makefile.am", Reach.BUILD),
        ("build-aux/git-version-gen", Reach.BUILD),
        ("src/main.c", Reach.SOURCE),
        ("tests/files/good.xz", Reach.TESTDATA),
        ("po/de.po", Reach.TRANSLATION),
        ("po4a/man/ko/xz.1", Reach.TRANSLATION),
        ("doc/api/index.html", Reach.DOCUMENTATION),
        ("doc/man/pdf-a4/xz-a4.pdf", Reach.DOCUMENTATION),
        ("README", Reach.DOCUMENTATION),
    ],
)
def test_reachability(path, expected):
    assert reachability(path) is expected


def test_build_input_under_doc_is_still_a_build_input():
    """Location must not be able to launder a build input into documentation."""
    assert reachability("doc/generate.sh") is Reach.BUILD
    assert reachability("doc/Makefile.am") is Reach.BUILD
