"""Upstream commits a distribution patch says it came from.

A backported patch usually names its source in its header: a DEP-3
`Origin: upstream, https://github.com/o/r/commit/<sha>` line, or a bare
commit URL. This collector finds those URLs and fetches each commit as a
patch, so the analysis side can ask whether the lines a patch adds actually
exist at the commit it cites.

**A citation is a claim made by the patch, not a fact about upstream.** The
URL is chosen by whoever wrote the patch. Notably, GitHub serves a commit that
exists only in a *fork* under the parent repository's URL, so
`github.com/apache/httpd/commit/<sha>` can resolve to content apache never
merged. A match therefore says "these lines are published at the cited URL";
it does not say upstream accepted them, and nothing downstream may treat it as
clearing a candidate.

Collectors return raw data. Every fetch is cached by URL; a 404 is cached too,
so a dead citation is not retried daily.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

import httpx

from ..paths import cache_dir

_SHA = r"([0-9a-f]{7,40})"
_GITHUB = re.compile(rf"https?://github\.com/([\w.-]+)/([\w.-]+)/commit/{_SHA}")
_GITLAB = re.compile(rf"(https?://[\w.-]+/[\w./-]+?)/-/commit/{_SHA}")
_CGIT = re.compile(rf"(https?://[\w.-]+/[\w./~+-]+?)/commit/?\?(?:[\w=&;.-]*&)?id={_SHA}")
_USER_AGENT = "osschain-research"
_MAX_BYTES = 4_000_000


@dataclass(frozen=True)
class CitedCommit:
    #: Where the patch points, as written.
    url: str
    #: The same commit as a raw patch.
    patch_url: str
    #: Short repository label for reports, e.g. `github.com/apache/httpd`.
    repo: str
    sha: str


def _header(text: str) -> str:
    """Everything before the first diff: citations in a diff body are content."""
    lines = []
    for line in text.splitlines():
        if line.startswith(("--- ", "diff ", "Index: ", "@@ ")):
            break
        lines.append(line)
    return "\n".join(lines)


def cited_commits(patch: bytes) -> list[CitedCommit]:
    header = _header(patch.decode("utf-8", "replace"))
    found: dict[str, CitedCommit] = {}
    for m in _GITHUB.finditer(header):
        owner, repo, sha = m.group(1), m.group(2).removesuffix(".git"), m.group(3)
        found.setdefault(
            sha,
            CitedCommit(
                m.group(0),
                f"https://github.com/{owner}/{repo}/commit/{sha}.patch",
                f"github.com/{owner}/{repo}",
                sha,
            ),
        )
    for m in _GITLAB.finditer(header):
        base, sha = m.group(1), m.group(2)
        found.setdefault(
            sha,
            CitedCommit(m.group(0), f"{base}/-/commit/{sha}.patch", base.split("://", 1)[1], sha),
        )
    for m in _CGIT.finditer(header):
        base, sha = m.group(1), m.group(2)
        found.setdefault(
            sha, CitedCommit(m.group(0), f"{base}/patch/?id={sha}", base.split("://", 1)[1], sha)
        )
    return list(found.values())


def fetch_commit_patch(commit: CitedCommit, *, offline: bool = False) -> str | None:
    """The cited commit as patch text, or None if it cannot be had."""
    key = cache_dir("upstream-commit") / hashlib.sha256(commit.patch_url.encode()).hexdigest()
    missing = key.with_suffix(".missing")
    if key.exists():
        return key.read_text(errors="replace")
    if missing.exists() or offline:
        return None
    try:
        response = httpx.get(
            commit.patch_url,
            timeout=60,
            follow_redirects=True,
            headers={"User-Agent": _USER_AGENT},
        )
    except httpx.HTTPError:
        return None  # transient; try again next time
    if response.status_code in (404, 410, 422):
        missing.write_text(commit.patch_url)
        return None
    if response.status_code != 200 or len(response.content) > _MAX_BYTES:
        return None
    text = response.text
    # An HTML page (login wall, error page) is not a patch.
    if "\n+++ " not in text and not text.startswith("+++ "):
        missing.write_text(commit.patch_url)
        return None
    key.write_text(text)
    return text
