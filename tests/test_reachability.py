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


def test_a_test_corpus_is_test_data_wherever_the_project_put_it() -> None:
    """`testsuite/` and `check/` were missing from the directory pattern.

    rsync keeps its whole test corpus under `testsuite/`, so those shell scripts
    classified as SOURCE and 15 of them became review findings in one package.
    """
    assert reachability("testsuite/clean-fname-underflow.test") is Reach.TESTDATA
    assert reachability("t/basic.t") is Reach.TESTDATA
    assert reachability("tests/testsuite.at") is Reach.TESTDATA


def test_an_executable_under_a_test_directory_is_still_a_build_input() -> None:
    """Unchanged by the above, and deliberately so - see the module docstring.

    A build input is a build input wherever it sits. Demoting `.sh` because of its
    directory would grow a whitelist in the direction an attacker wants.
    """
    assert reachability("tests/configure.sh") is Reach.BUILD
    assert reachability("testsuite/Makefile.am") is Reach.BUILD
