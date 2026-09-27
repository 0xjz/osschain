"""What the distribution itself adds to the build, which no tarball check sees.

T1a and T1b both read the upstream artifact. Neither sees the patch series the
distribution applies on top of it, and that series is not a marginal surface:
measured on noble, **29 of the 75 monitored source packages** were updated after
release by Debian revision only, meaning the orig tarball digest is unchanged and
every change lives in `.debian.tar.xz`. Those packages currently pass a sweep
because the bytes T1b reads did not move.

It is also the surface design principle 4 points at. Upstream OpenSSH does not
link liblzma; Debian patched in libsystemd and liblzma arrived transitively, so
the attack path in the reference case was created by patching, not by upstream.

**This is a prioritiser, not a detector, and it is a third basis of its own.**
A patch's added lines are by construction absent from every published upstream
version - that is what a patch is - so the novel-line test that makes T1b precise
degenerates here and fires on essentially every patch that touches `m4/`. What
separates patches is not novelty but whether the added content can *execute* at
build time, which is the `configure`-skeleton reasoning from M1 applied to a far
smaller surface. Results are recorded under `basis="patch"` and never merged into
the corpus or git bases: the producer differs, and so does what a finding means.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .reachability import Reach, reachability

#: `+++ b/path` is the authoritative target. `--- a/path` is the pre-image and
#: reads `/dev/null` for an added file, so it cannot be relied on alone.
_TARGET = re.compile(r"^\+\+\+ (?:b/)?(\S+)")
_SOURCE = re.compile(r"^--- (?:a/)?(\S+)")
_HUNK = re.compile(r"^@@ ")

#: DEP-3 (`debian/patches` structured headers). Their presence says the patch is
#: accountable to something outside the packaging - an upstream commit or a bug -
#: which is recorded as evidence. Absence is common and is not itself adverse.
_DEP3 = re.compile(
    r"^(Description|Subject|Origin|Bug|Bug-Debian|Bug-Ubuntu|Forwarded|Author|From|"
    r"Reviewed-by|Last-Update|Applied-Upstream)\s*:\s*(.*)",
    re.IGNORECASE,
)

#: Constructs that let a line run something rather than merely name a value.
_COMMON = (
    ("backtick_substitution", re.compile(r"`[^`]*[a-z][^`]*`")),
    ("eval", re.compile(r"(^|[;&|(\s])eval(\s|$)")),
    ("pipe_to_shell", re.compile(r"\|\s*(\$?\{?(SHELL|BASH)\}?|/?bin/(ba)?sh|sh)\b")),
    ("process_substitution", re.compile(r"<\(")),
    ("download", re.compile(r"\b(curl|wget|nc|ncat)\b")),
    ("decompress_to_shell", re.compile(r"\b(xz|gzip|bzip2|zstd|base64)\b.*-d\b")),
)

#: `$(...)` means opposite things in the two languages a patch series touches, and
#: getting it wrong is not a judgement call but a misclassification. In make it is
#: a variable reference - `$(srcdir)`, `$(MKDIR_P)`, `$(top_builddir)` - and reading
#: those as command substitution made a dependency-list patch the highest-severity
#: finding in the series. Execution in make has to be spelled `$(shell ...)`.
_SHELL_ONLY = (("command_substitution", re.compile(r"\$\(\s*[a-z./]")),)
_MAKE_ONLY = (("make_shell_function", re.compile(r"\$\(\s*shell\s")),)

#: Files whose `$(...)` is a variable reference. `.in` is ambiguous - it is both
#: `Makefile.in` and `zdiff.in` - so the stem is what decides.
_MAKE_NAMES = ("makefile", "gnumakefile", "meson.build", "meson_options.txt")
_MAKE_SUFFIXES = (".mk", ".am", ".mak", ".make")


def _is_make_like(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    stem = name[:-3] if name.endswith(".in") else name
    return (
        stem.startswith(_MAKE_NAMES)
        or name.startswith(_MAKE_NAMES)
        or stem.endswith(_MAKE_SUFFIXES)
    )


@dataclass(frozen=True)
class PatchHunk:
    """One target file within one patch, and the lines it introduces."""

    patch: str
    path: str
    added: tuple[str, ...]
    removed: int

    @property
    def reach(self) -> Reach:
        return reachability(self.path)


@dataclass(frozen=True)
class PatchFinding:
    patch: str
    path: str
    reach: Reach
    added_lines: int
    removed_lines: int
    #: Names of the execution constructs found in the added lines, if any.
    executes: tuple[str, ...] = ()
    #: DEP-3 fields the patch declares. Evidence only.
    declared: tuple[str, ...] = ()
    excerpt: tuple[str, ...] = field(default_factory=tuple)

    @property
    def reaches_build(self) -> bool:
        return self.reach is Reach.BUILD


def dep3_fields(content: bytes) -> tuple[str, ...]:
    """DEP-3 header names a patch declares, read from its preamble.

    Stops at the first hunk: a `Description:` inside a diff body belongs to the
    patched file, not to the patch.
    """
    found: list[str] = []
    for raw in content.decode("utf-8", "replace").splitlines():
        if raw.startswith(("--- ", "+++ ", "diff ", "Index: ")) or _HUNK.match(raw):
            break
        match = _DEP3.match(raw)
        if match and match.group(2).strip():
            name = match.group(1).title()
            if name not in found:
                found.append(name)
    return tuple(found)


def parse_unified_diff(patch: str, content: bytes) -> list[PatchHunk]:
    """Split one patch into its target files and the lines each one gains.

    Tolerant by design. A patch series is hand-maintained text and carries
    `quilt` refresh noise, `git format-patch` preambles and occasional CRLF; a
    parser that rejects those would silently drop the surface being measured.
    """
    hunks: list[PatchHunk] = []
    target: str | None = None
    added: list[str] = []
    removed = 0
    in_body = False

    def flush() -> None:
        nonlocal target, added, removed, in_body
        if target is not None and (added or removed):
            hunks.append(PatchHunk(patch, target, tuple(added), removed))
        target, added, removed, in_body = None, [], 0, False

    for raw in content.decode("utf-8", "replace").splitlines():
        line = raw.rstrip("\r")

        if _SOURCE.match(line):
            flush()
            continue
        match = _TARGET.match(line)
        if match:
            path = match.group(1)
            # `+++ /dev/null` is a deletion; there is no post-image to attribute.
            target = None if path == "/dev/null" else path.removeprefix("./")
            added, removed, in_body = [], 0, False
            continue

        if _HUNK.match(line):
            in_body = True
            continue
        if not in_body or target is None:
            continue

        if line.startswith("+"):
            added.append(line[1:])
        elif line.startswith("-"):
            removed += 1

    flush()
    return hunks


def execution_constructs(lines: tuple[str, ...], path: str = "") -> tuple[str, ...]:
    """Which execution constructs the added lines contain, in the target's language.

    Answers "can this run something?", not "is this bad?" - the same provenance
    framing the `configure` skeleton work uses. Obfuscation makes a line *more*
    conspicuous here, not less, because the question is about structure.
    """
    patterns = _COMMON + (_MAKE_ONLY if _is_make_like(path) else _SHELL_ONLY)
    found: list[str] = []
    for line in lines:
        stripped = line.strip()
        # Comments cannot execute. dnl is m4, # is shell/make, // and /* are C.
        if stripped.startswith(("dnl", "#", "//", "/*", "*")):
            continue
        for name, pattern in patterns:
            if name not in found and pattern.search(stripped):
                found.append(name)
    return tuple(found)


def analyze_patch_series(patches: dict[str, bytes]) -> list[PatchFinding]:
    """Inventory what a distribution's patch series changes, build inputs first.

    Every patch that touches a build input is reported. That is the point: the
    surface is currently invisible, so an inventory is the deliverable, and the
    execution constructs are what rank it for a human rather than classify it.
    """
    findings: list[PatchFinding] = []
    for name in sorted(patches):
        content = patches[name]
        declared = dep3_fields(content)
        for hunk in parse_unified_diff(name, content):
            if hunk.reach < Reach.SOURCE:
                continue  # translations and documentation deliver nothing
            executes = execution_constructs(hunk.added, hunk.path)
            if hunk.reach is not Reach.BUILD and not executes:
                continue  # an ordinary source patch is not this check's subject
            findings.append(
                PatchFinding(
                    patch=name,
                    path=hunk.path,
                    reach=hunk.reach,
                    added_lines=len(hunk.added),
                    removed_lines=hunk.removed,
                    executes=executes,
                    declared=declared,
                    excerpt=_rank_excerpt(hunk.added, executes, hunk.path),
                )
            )
    # Build inputs that execute first, then build inputs, then the rest.
    findings.sort(key=lambda f: (-int(f.reaches_build), -len(f.executes), f.patch, f.path))
    return findings


def _rank_excerpt(
    added: tuple[str, ...], executes: tuple[str, ...], path: str = "", limit: int = 4
) -> tuple[str, ...]:
    """Quote the lines that carry the execution constructs, not the first lines."""
    if not added:
        return ()
    if executes:
        interesting = [
            line.strip() for line in added if line.strip() and execution_constructs((line,))
        ]
        if interesting:
            return tuple(interesting[:limit])
    return tuple(line.strip() for line in added if line.strip())[:limit]
