"""How close a file sits to code that actually executes.

T1 is a payload-delivery detector, so severity has to track delivery capability.
A file that diverges between git and the tarball matters in proportion to whether
anything ever runs it.

This replaces the obvious alternative — an ever-growing list of "expected"
paths — which does not scale and, worse, tends to grow in exactly the direction
an attacker wants: xz 5.6.1 ships 129 archive-only files under ``doc/api/`` and
``po4a/`` that no path whitelist would have anticipated, while the one file that
mattered sat in ``m4/``.
"""

from __future__ import annotations

import re
from enum import IntEnum


class Reach(IntEnum):
    """Ordered by how directly the file reaches an execution path."""

    DOCUMENTATION = 0
    TRANSLATION = 1
    TESTDATA = 2
    SOURCE = 3
    BUILD = 4


_BUILD_NAMES = {
    "autogen.sh",
    "bootstrap",
    "bootstrap.conf",
    "configure",
    "configure.ac",
    "configure.in",
    "cmakelists.txt",
    "meson.build",
    "meson_options.txt",
    "makefile",
    "makevars",
    "setup.py",
    "wscript",
}

_BUILD_SUFFIXES = (
    ".ac",
    ".am",
    ".cmake",
    ".m4",
    ".mk",
    ".sh",
    ".bash",
    ".pl",
    ".py",
    ".guess",
    ".sub",
)

_SOURCE_SUFFIXES = (
    ".c",
    ".h",
    ".cc",
    ".cpp",
    ".cxx",
    ".hpp",
    ".s",
    ".asm",
    ".rs",
    ".go",
    ".java",
    ".rb",
    ".js",
    ".ts",
    ".lua",
    ".php",
)

_DOC_SUFFIXES = (
    ".md",
    ".rst",
    ".txt",
    ".html",
    ".htm",
    ".css",
    ".pdf",
    ".info",
    ".texi",
    ".tex",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".map",
    ".md5",
    ".woff",
    ".woff2",
)

_DOC_NAMES = {
    "authors",
    "changelog",
    "copying",
    "credits",
    "install",
    "license",
    "licence",
    "news",
    "notice",
    "readme",
    "thanks",
    "todo",
}

_TRANSLATION_SUFFIXES = (".po", ".pot", ".gmo", ".mo", ".ts")

# Everything an auxiliary build directory holds is, by definition, build
# machinery — including the extensionless scripts (git-version-gen, missing,
# compile) that no suffix rule would catch.
_BUILD_DIR = re.compile(r"(^|/)(build-aux|build-scripts|autoconf|auxdir)(/|$)")

_MAN_PAGE = re.compile(r"\.[1-9](\.in)?$")
_DOC_DIR = re.compile(r"(^|/)(doc|docs|man|html|manual)(/|$)")
#: `testsuite` and `check` were missing, and the omission was not cosmetic: rsync
#: carries its entire test corpus under `testsuite/`, so every one of those shell
#: scripts classified as SOURCE and 15 of them became review findings in a single
#: package. A test corpus is test data wherever the project chose to put it.
_TEST_DIR = re.compile(r"(^|/)(test|tests|testsuite|testdata|fixtures|check|t)(/|$)")
_TEST_SUFFIXES = (".test", ".at", ".exp")
_TRANSLATION_DIR = re.compile(r"(^|/)(po|po4a|intl|locale)(/|$)")


def reachability(path: str) -> Reach:
    """Classify one path. Build inputs win over location; documentation loses to it."""
    lower = path.lower()
    name = lower.rsplit("/", 1)[-1]

    # A build input is a build input wherever it sits — including under doc/.
    if name in _BUILD_NAMES or name.startswith("makefile"):
        return Reach.BUILD
    if lower.endswith(_BUILD_SUFFIXES) or _BUILD_DIR.search(lower):
        return Reach.BUILD

    if _TRANSLATION_DIR.search(lower) or lower.endswith(_TRANSLATION_SUFFIXES):
        return Reach.TRANSLATION
    if _MAN_PAGE.search(name) or _DOC_DIR.search(lower):
        return Reach.DOCUMENTATION
    if lower.endswith(_DOC_SUFFIXES) or name.split(".")[0] in _DOC_NAMES:
        return Reach.DOCUMENTATION

    if _TEST_DIR.search(lower) or lower.endswith(_TEST_SUFFIXES):
        return Reach.TESTDATA
    if lower.endswith(_SOURCE_SUFFIXES):
        return Reach.SOURCE
    return Reach.SOURCE
