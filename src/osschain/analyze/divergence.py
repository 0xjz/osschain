"""T1 — deterministic divergence between a git tag and the shipped release archive.

The XZ backdoor never appeared in the git tree. It shipped in the release tarball
only. That asymmetry is what this module measures.

T1 stands alone. It takes no input from T2 and emits no behavioural judgement
about any person. Findings describe files.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from ..collect.upstream import FileEntry, archive_members, archive_tree, git_tree
from .patches import analyze_patch_series
from .provenance import (
    M4Corpus,
    Verdict,
    check_serial,
    default_corpus,
    is_generated_artifact,
    is_m4_macro,
    is_stamped_generated_macro,
    rank_novel_lines,
    scan_macros,
)
from .reachability import Reach, reachability


class Severity(StrEnum):
    """Triage priority, not a verdict."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_SEVERITY_ORDER = {s: i for i, s in enumerate(Severity)}


class Kind(StrEnum):
    ARCHIVE_ONLY_MACRO_NOVEL_CONTENT = "archive_only_macro_novel_content"
    ARCHIVE_ONLY_MACRO_UNKNOWN_NAME = "archive_only_macro_unknown_name"
    ARCHIVE_ONLY_MACRO_UNVERIFIED = "archive_only_macro_unverified"
    ARCHIVE_ONLY_BINARY = "archive_only_binary"
    ARCHIVE_ONLY_EXECUTABLE = "archive_only_executable"
    ARCHIVE_ONLY_UNEXPLAINED = "archive_only_unexplained"
    ARCHIVE_ONLY_GENERATED = "archive_only_generated"
    ARCHIVE_ONLY_VENDORED = "archive_only_vendored"
    ARCHIVE_ONLY_VENDORED_VARIANT = "archive_only_vendored_variant"
    ARCHIVE_ONLY_MACRO_VERIFIED = "archive_only_macro_verified"
    CONTENT_MISMATCH = "content_mismatch"
    GIT_ONLY = "git_only"
    PATCH_MODIFIES_BUILD_INPUT = "patch_modifies_build_input"
    PATCH_ADDS_EXECUTING_LINES = "patch_adds_executing_lines"


@dataclass
class Finding:
    kind: Kind
    severity: Severity
    path: str
    detail: str
    evidence: dict[str, str | int | bool] = field(default_factory=dict)
    excerpt: list[str] = field(default_factory=list)

    @property
    def requires_review(self) -> bool:
        return _SEVERITY_ORDER[self.severity] >= _SEVERITY_ORDER[Severity.MEDIUM]

    def key(self, package: str) -> str:
        """Stable identity for triage, bound to the bytes that were reviewed.

        The content hash is part of the key on purpose. A triage decision records
        that a human read *this file* and found it explained; it must not carry
        over to different content that happens to sit at the same path. When the
        bytes change the key changes and the finding surfaces again.
        """
        content = ""
        for candidate in ("sha256", "archive_sha256"):
            value = self.evidence.get(candidate)
            if isinstance(value, str) and value:
                content = value
                break
        if not content:
            content = hashlib.sha256(json.dumps(self.evidence, sort_keys=True).encode()).hexdigest()
        raw = "\0".join((package, self.path, str(self.kind), content))
        return hashlib.sha256(raw.encode()).hexdigest()[:32]


@dataclass
class DivergenceReport:
    package: str
    ref: str
    archive: str
    git_file_count: int
    archive_file_count: int
    findings: list[Finding]
    #: "git" for T1a (tarball diffed against a tag), "corpus" for T1b
    #: (attribution with no git tree), or "patch" for the distribution's own patch
    #: series. They answer different questions and their findings must not be read
    #: as the same evidence - in particular "patch" is a prioritiser, not a
    #: detector, and its producer is the distribution rather than upstream.
    basis: str = "git"

    @property
    def review_findings(self) -> list[Finding]:
        return sorted(
            (f for f in self.findings if f.requires_review),
            key=lambda f: (-_SEVERITY_ORDER[f.severity], f.path),
        )

    @property
    def signal_count(self) -> int:
        return len(self.review_findings)

    def open_findings(self, settled: Collection[str] = ()) -> list[Finding]:
        """Review findings a human has not already settled.

        This is what makes the watchlist a queue rather than a report: without it
        every run re-presents the same unattributed files, and the ones that
        appeared since the last look are buried among them.
        """
        keys = set(settled)
        return [f for f in self.review_findings if f.key(self.package) not in keys]

    def open_signal_count(self, settled: Collection[str] = ()) -> int:
        return len(self.open_findings(settled))


# --------------------------------------------------------------------------

_NUL_SAMPLE = 8192

# Content-mismatch noise: these files legitimately differ because the release
# process rewrites them. Substantive divergence here is invisible to us either way.
_EXPECTED_TO_DIFFER = {"ChangeLog", "INSTALL", ".gitignore", "Makefile.am"}

# Severity for an archive-only file with no release-artifact explanation, by how
# close it sits to something that executes.
_UNEXPLAINED_SEVERITY = {
    Reach.BUILD: Severity.CRITICAL,
    Reach.SOURCE: Severity.HIGH,
    Reach.TESTDATA: Severity.LOW,
    Reach.TRANSLATION: Severity.INFO,
    Reach.DOCUMENTATION: Severity.INFO,
}

# Severity for a file present in both but with differing content.
_MISMATCH_SEVERITY = {
    Reach.BUILD: Severity.CRITICAL,
    Reach.SOURCE: Severity.HIGH,
    Reach.TESTDATA: Severity.MEDIUM,
    Reach.TRANSLATION: Severity.INFO,
    Reach.DOCUMENTATION: Severity.INFO,
}

# Passive media. A binary under doc/ with one of these extensions is a rendered
# document; any other binary there still deserves a look.
_MEDIA_SUFFIXES = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".pdf",
    ".info",
    ".woff",
    ".woff2",
    ".gmo",
    ".mo",
)

# How many novel lines to carry into the report. Enough to read the injection,
# not so many that the watchlist becomes a file dump.
_MAX_EXCERPT = 12


def _excerpt(novel: tuple[str, ...]) -> list[str]:
    """Excerpt for the report: executable lines first, and say when it is cut.

    Truncating in file order hides a payload appended below existing content —
    observed while simulating an injection into a macro whose legitimate novel
    lines are all comments at the top.
    """
    ranked = rank_novel_lines(novel)
    shown = list(ranked[:_MAX_EXCERPT])
    if len(ranked) > _MAX_EXCERPT:
        shown.append(f"... {len(ranked) - _MAX_EXCERPT} more novel line(s) not shown")
    return shown


def _looks_binary(data: bytes) -> bool:
    return b"\0" in data[:_NUL_SAMPLE]


def analyze(
    repo: Path,
    ref: str,
    archive: Path,
    *,
    package: str,
    corpus: M4Corpus | None = None,
) -> DivergenceReport:
    """Diff the git tree at ``ref`` against the release archive."""
    corpus = corpus if corpus is not None else default_corpus()
    git = git_tree(repo, ref)
    arc = archive_tree(archive)

    archive_only = sorted(set(arc) - set(git))
    # One pass over the archive for every file whose content we need to classify.
    needs_content = [p for p in archive_only if is_m4_macro(p) or not is_generated_artifact(p)]
    contents = archive_members(archive, needs_content)

    findings: list[Finding] = []
    for path in archive_only:
        findings.append(_classify_archive_only(arc[path], contents.get(path, b""), corpus))
    for path in sorted(set(git) - set(arc)):
        findings.append(
            Finding(
                kind=Kind.GIT_ONLY,
                severity=Severity.INFO,
                path=path,
                detail="present in git, absent from the release archive",
                evidence={"git_size": git[path].size},
            )
        )
    for path in sorted(set(git) & set(arc)):
        if git[path].sha256 == arc[path].sha256:
            continue
        name = path.rsplit("/", 1)[-1]
        expected = name in _EXPECTED_TO_DIFFER or is_generated_artifact(path)
        reach = reachability(path)
        findings.append(
            Finding(
                kind=Kind.CONTENT_MISMATCH,
                severity=Severity.INFO if expected else _MISMATCH_SEVERITY[reach],
                path=path,
                detail=(
                    "content differs between git and the archive"
                    + (" (release process rewrites this file)" if expected else "")
                ),
                evidence={
                    "git_sha256": git[path].sha256,
                    "archive_sha256": arc[path].sha256,
                    "git_size": git[path].size,
                    "archive_size": arc[path].size,
                    "reachability": reach.name.lower(),
                },
            )
        )

    return DivergenceReport(
        package=package,
        ref=ref,
        archive=archive.name,
        git_file_count=len(git),
        archive_file_count=len(arc),
        findings=findings,
    )


def _classify_archive_only(entry: FileEntry, data: bytes, corpus: M4Corpus) -> Finding:
    path = entry.path
    reach = reachability(path)
    ev: dict[str, str | int | bool] = {
        "sha256": entry.sha256,
        "size": entry.size,
        "reachability": reach.name.lower(),
    }

    if is_m4_macro(path):
        return _classify_macro(entry, data, corpus, ev)

    if is_generated_artifact(path):
        return Finding(
            kind=Kind.ARCHIVE_ONLY_GENERATED,
            severity=Severity.INFO,
            path=path,
            detail="expected autotools release artifact (name rule; content unverified)",
            evidence=ev,
        )

    # Projects that bootstrap gnulib vendor its tree at release time and commit
    # none of it, so their git tree is not a superset of their tarball. Content
    # published by such a dependency is accounted for by exact match.
    hit = corpus.lookup(entry.sha256)
    if hit is not None:
        return Finding(
            kind=Kind.ARCHIVE_ONLY_VENDORED,
            severity=Severity.INFO,
            path=path,
            detail=f"content published by {hit.source} at {hit.path}",
            evidence=ev | {"provenance": f"{hit.source}:{hit.path}"},
        )

    # No exact match. A project that bootstraps gnulib vendors its sources, and
    # those copies drift from anything gnulib committed — so ask the same
    # line-level question used for macros: does this file consist entirely of
    # content published under a file of this name?
    if data and not _looks_binary(data):
        nov = corpus.novelty(path, data)
        if nov.known_name and nov.novel_code_count == 0:
            return Finding(
                kind=Kind.ARCHIVE_ONLY_VENDORED_VARIANT,
                severity=Severity.INFO,
                path=path,
                detail=(
                    "every line outside a comment appears in the published history of a "
                    "file of this name — a vendored copy that drifted only in its header"
                ),
                evidence=ev
                | {
                    "total_lines": nov.total_lines,
                    "novel_lines": nov.novel_count,
                    "novel_code_lines": 0,
                },
            )

    # An executable bit is a delivery capability regardless of where the file sits.
    if entry.is_executable:
        return Finding(
            kind=Kind.ARCHIVE_ONLY_EXECUTABLE,
            severity=Severity.HIGH,
            path=path,
            detail="executable file present in the archive and absent from git",
            evidence=ev | {"mode": oct(entry.mode)},
        )

    if _looks_binary(data):
        is_media = path.lower().endswith(_MEDIA_SUFFIXES)
        if reach <= Reach.TRANSLATION and is_media:
            severity = Severity.INFO
            detail = "rendered documentation or catalogue asset, absent from git"
        else:
            severity = Severity.CRITICAL if reach >= Reach.SOURCE else Severity.MEDIUM
            detail = "binary file present in the archive and absent from git"
        return Finding(
            kind=Kind.ARCHIVE_ONLY_BINARY,
            severity=severity,
            path=path,
            detail=detail,
            evidence=ev,
        )

    extra: dict[str, str | int | bool] = {}
    excerpt: list[str] = []
    if data and not _looks_binary(data):
        nov = corpus.novelty(path, data)
        if nov.known_name:
            extra = {
                "total_lines": nov.total_lines,
                "novel_lines": nov.novel_count,
                "novel_code_lines": nov.novel_code_count,
            }
            excerpt = _excerpt(nov.novel_code_lines or nov.novel_lines)
    return Finding(
        kind=Kind.ARCHIVE_ONLY_UNEXPLAINED,
        severity=_UNEXPLAINED_SEVERITY[reach],
        path=path,
        detail="file present in the archive and absent from git, matching no release-artifact rule",
        evidence=ev | extra,
        excerpt=excerpt,
    )


def _classify_macro(
    entry: FileEntry, data: bytes, corpus: M4Corpus, ev: dict[str, str | int | bool]
) -> Finding:
    """Provenance check for an archive-only m4 macro.

    Name-based whitelisting is deliberately not used here: ``build-to-host.m4`` is
    a legitimate gnulib module name and would pass one.
    """
    path = entry.path
    hit = corpus.lookup(entry.sha256)
    if hit is not None:
        return Finding(
            kind=Kind.ARCHIVE_ONLY_MACRO_VERIFIED,
            severity=Severity.INFO,
            path=path,
            detail=f"macro content matches {hit.source}:{hit.path}",
            evidence=ev | {"provenance": f"{hit.source}:{hit.path}"},
        )

    if is_stamped_generated_macro(path, data):
        return Finding(
            kind=Kind.ARCHIVE_ONLY_MACRO_VERIFIED,
            severity=Severity.INFO,
            path=path,
            detail="generator-stamped macro matching its expected structure",
            evidence=ev | {"provenance": "structural:ltversion"},
        )

    # No exact match. Ask the question that separates a toolchain variant from an
    # injection: does this file contain lines no published version of this macro
    # has ever had?
    if not corpus.has_line_index:
        return Finding(
            kind=Kind.ARCHIVE_ONLY_MACRO_UNVERIFIED,
            severity=Severity.HIGH,
            path=path,
            detail=(
                "m4 macro absent from git and matching no known upstream copy; "
                "no line index available to narrow this further — run `osschain refdata`"
            ),
            evidence=ev | {"corpus_size": len(corpus)},
        )

    nov = corpus.novelty(path, data)
    ev = ev | {"corpus_size": len(corpus), "total_lines": nov.total_lines}

    # Checked before the novel-line count so the finding can be labelled precisely.
    # Correctness does not depend on this ordering: an unknown name reports every
    # line as novel, so reversing these branches would still flag the file.
    if not nov.known_name:
        return Finding(
            kind=Kind.ARCHIVE_ONLY_MACRO_UNKNOWN_NAME,
            severity=Severity.HIGH,
            path=path,
            detail=(
                "m4 macro absent from git, and no macro of this name is published by any "
                "known provider — no line in it has any published precedent"
            ),
            evidence=ev | {"novel_lines": nov.novel_count},
            excerpt=_excerpt(nov.novel_lines),
        )

    if nov.novel_count == 0:
        return Finding(
            kind=Kind.ARCHIVE_ONLY_MACRO_VERIFIED,
            severity=Severity.INFO,
            path=path,
            detail=(
                "macro is not a byte-exact copy of any published version, but every line "
                "in it appears in the published history of this macro — consistent with a "
                "distribution-patched or snapshot build of the generating toolchain"
            ),
            evidence=ev | {"novel_lines": 0},
        )

    serial = check_serial(corpus, path, data)
    if serial.checkable:
        ev = ev | {"declared_serial": serial.declared, "published_serial_max": serial.published_max}
    if serial.ahead:
        ev = ev | {"serial_ahead_of_publisher": True}
    return Finding(
        kind=Kind.ARCHIVE_ONLY_MACRO_NOVEL_CONTENT,
        severity=Severity.CRITICAL,
        path=path,
        detail=(
            f"m4 macro absent from git contains {nov.novel_count} line(s) that appear in no "
            "published version of this macro — this is the shape of the CVE-2024-3094 delivery"
            + (
                f"; it also declares serial {serial.declared}, which its publisher has "
                f"never issued (highest published: {serial.published_max})"
                if serial.ahead
                else ""
            )
        ),
        evidence=ev
        | {
            "novel_lines": nov.novel_count,
            "novel_fraction": round(nov.novel_count / max(nov.total_lines, 1), 4),
        },
        excerpt=_excerpt(nov.novel_lines),
    )


# --------------------------------------------------------------------------
# T1b — the same reporting surface, without a git tree
# --------------------------------------------------------------------------

_T1B_SEVERITY = {
    # Without git this cannot be separated from a project's own customisation of
    # a published macro — xz commits `m4/getopt.m4` with 21 novel lines. HIGH,
    # not CRITICAL: T1a is what makes the same shape conclusive.
    Verdict.KNOWN_NAME_NOVEL_CONTENT: Severity.HIGH,
    # Content that is largely published, under a name no provider publishes.
    # Renaming a macro to dodge the name check produces exactly this.
    Verdict.UNPUBLISHED_NAME_PUBLISHED_CONTENT: Severity.HIGH,
}

_T1B_KIND = {
    Verdict.KNOWN_NAME_NOVEL_CONTENT: Kind.ARCHIVE_ONLY_MACRO_NOVEL_CONTENT,
    Verdict.UNPUBLISHED_NAME_PUBLISHED_CONTENT: Kind.ARCHIVE_ONLY_MACRO_UNKNOWN_NAME,
}

_T1B_DETAIL = {
    Verdict.KNOWN_NAME_NOVEL_CONTENT: (
        "macro carries {n} line(s) that appear in no published version of a macro by "
        "this name; without a git tree this cannot be separated from a customisation "
        "the project made itself"
    ),
    Verdict.UNPUBLISHED_NAME_PUBLISHED_CONTENT: (
        "{overlap:.0%} of this macro's lines are published upstream, but no provider "
        "publishes a macro under this name — the shape a relabelled macro would take"
    ),
}


def scan_archive(
    archive: Path,
    *,
    package: str,
    ref: str = "",
    corpus: M4Corpus | None = None,
) -> DivergenceReport:
    """T1b: attribute every macro in a release archive, with no git side at all.

    Applicable to any package that ships a tarball, including the 17.5% of
    candidates that are native packages and the 23% whose upstream repository
    could not be resolved. No clone, which is what dominates cost.
    """
    corpus = corpus if corpus is not None else default_corpus()
    arc = archive_tree(archive)
    macros = [p for p in arc if is_m4_macro(p)]
    contents = archive_members(archive, macros)

    findings: list[Finding] = []
    for att in scan_macros(corpus, contents):
        severity = _T1B_SEVERITY.get(att.verdict, Severity.INFO)
        # Two independent axes agreeing is the conjunction that T1b otherwise
        # lacks: unpublished content *and* a version its publisher never issued.
        # A project customising a macro keeps a valid serial; a payload that has
        # to out-rank the system copy cannot.
        if severity is Severity.HIGH and att.serial is not None and att.serial.ahead:
            severity = Severity.CRITICAL
        evidence: dict[str, str | int | bool] = {
            "sha256": arc[att.path].sha256,
            "size": arc[att.path].size,
            "verdict": str(att.verdict),
            "total_lines": att.total_lines,
            "novel_lines": att.novel_count,
            "published_overlap": round(att.published_overlap, 4),
        }
        if att.provenance:
            evidence["provenance"] = att.provenance
        if att.serial is not None and att.serial.checkable:
            evidence["declared_serial"] = att.serial.declared
            evidence["published_serial_max"] = att.serial.published_max
            if att.serial.ahead:
                evidence["serial_ahead_of_publisher"] = True
        detail = _T1B_DETAIL.get(att.verdict, f"macro attributed as {att.verdict}")
        findings.append(
            Finding(
                kind=_T1B_KIND.get(att.verdict, Kind.ARCHIVE_ONLY_MACRO_VERIFIED),
                severity=severity,
                path=att.path,
                detail=detail.format(n=att.novel_count, overlap=att.published_overlap),
                evidence=evidence,
                excerpt=_excerpt(att.novel_lines),
            )
        )

    return DivergenceReport(
        package=package,
        ref=ref or "(no git tree)",
        archive=archive.name,
        git_file_count=0,
        archive_file_count=len(arc),
        findings=findings,
        basis="corpus",
    )


def scan_patch_series(
    patches: dict[str, bytes],
    *,
    package: str,
    ref: str = "",
    source: str = "debian/patches",
) -> DivergenceReport:
    """Inventory what the distribution's own patch series changes.

    The third basis. T1a and T1b both read the upstream artifact, so neither sees
    this: 29 of the 75 monitored packages were updated after release by Debian
    revision only, leaving the orig tarball digest - and therefore the sweep -
    untouched.

    Severity is capped at HIGH and reached only when added lines can execute.
    Patching a build input is normal distribution practice and is reported as
    LOW so the surface is visible; what ranks a patch for a human is whether it
    introduces a construct that runs something at build time.
    """
    findings: list[Finding] = []
    for result in analyze_patch_series(patches):
        if result.executes:
            kind = Kind.PATCH_ADDS_EXECUTING_LINES
            severity = Severity.HIGH if result.reaches_build else Severity.MEDIUM
            detail = (
                f"patch adds {result.added_lines} line(s) to a "
                f"{'build input' if result.reaches_build else 'source file'} containing "
                f"{', '.join(result.executes)}; this says the added content can run "
                f"something at build time, not that it does anything untoward"
            )
        else:
            kind = Kind.PATCH_MODIFIES_BUILD_INPUT
            severity = Severity.LOW
            detail = (
                f"patch modifies a build input, adding {result.added_lines} and "
                f"removing {result.removed_lines} line(s). Routine distribution "
                f"practice; reported because no tarball check sees it"
            )
        evidence: dict[str, str | int | bool] = {
            "patch": result.patch,
            "source": source,
            "added_lines": result.added_lines,
            "removed_lines": result.removed_lines,
            "reach": result.reach.name.lower(),
            # Not a severity input. A patch accountable to an upstream commit or a
            # bug is easier for a reviewer to resolve; absence is common and says
            # nothing adverse about whoever wrote it.
            "dep3_fields": ", ".join(result.declared) or "none",
        }
        if result.executes:
            evidence["execution_constructs"] = ", ".join(result.executes)
        findings.append(
            Finding(
                kind=kind,
                severity=severity,
                path=f"{result.patch} -> {result.path}",
                detail=detail,
                evidence=evidence,
                excerpt=list(result.excerpt),
            )
        )

    return DivergenceReport(
        package=package,
        ref=ref or "(patch series)",
        archive=source,
        git_file_count=0,
        archive_file_count=len(patches),
        findings=findings,
        basis="patch",
    )
