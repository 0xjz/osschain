"""Ranked output for human triage.

This is an internal watchlist. Nothing here publishes, posts, or exports to any
external destination — rendering to stdout or a local file is the only output
path. The HTML renderer emits one self-contained file with no server, no external
requests, and no scripting; it is a document, not a dashboard.

The wording is deliberately non-conclusive: a finding says what was observed and
what a reviewer should check, never what it means about anyone.
"""

from __future__ import annotations

import html
import json
from collections.abc import Collection
from dataclasses import asdict
from datetime import UTC, datetime

from ..analyze.divergence import DivergenceReport, Finding, Kind, Severity

_MARK = {
    Severity.CRITICAL: "!!",
    Severity.HIGH: "! ",
    Severity.MEDIUM: "? ",
    Severity.LOW: "  ",
    Severity.INFO: "  ",
}

_NEXT_STEP = {
    Kind.ARCHIVE_ONLY_MACRO_NOVEL_CONTENT: (
        "Read the lines with no published precedent, then check what they inject into "
        "the generated configure script."
    ),
    Kind.ARCHIVE_ONLY_MACRO_UNKNOWN_NAME: (
        "Identify which tool placed this macro in the release and whether the project "
        "intends to carry it."
    ),
    Kind.ARCHIVE_ONLY_MACRO_UNVERIFIED: (
        "Read the macro. Compare against the upstream module of the same name and "
        "check what it injects into configure."
    ),
    Kind.ARCHIVE_ONLY_BINARY: (
        "Identify the file type and why the release includes it. Test-data blobs are "
        "common and usually benign; correlate with build system changes."
    ),
    Kind.ARCHIVE_ONLY_EXECUTABLE: "Read the script and check whether the build invokes it.",
    Kind.ARCHIVE_ONLY_UNEXPLAINED: "Determine which release step produced this file.",
    Kind.CONTENT_MISMATCH: "Diff the two versions.",
}


def _selected(report: DivergenceReport, settled: Collection[str], show_all: bool) -> list[Finding]:
    return report.review_findings if show_all else report.open_findings(settled)


def _triage_hint(package: str, finding: Finding) -> str:
    return f"osschain triage accept {finding.key(package)} --reason '...'"


# --------------------------------------------------------------------------


def render_terminal(
    reports: list[DivergenceReport],
    settled: Collection[str] = (),
    *,
    show_all: bool = False,
) -> str:
    lines: list[str] = []
    for rep in sorted(reports, key=lambda r: -r.open_signal_count(settled)):
        shown = _selected(rep, settled, show_all)
        hidden = rep.signal_count - len(shown)
        lines.append(f"{rep.package} @ {rep.ref}  [{rep.archive}]")
        scope = (
            f"git={rep.git_file_count} archive={rep.archive_file_count}"
            if rep.basis == "git"
            else f"corpus-only, no git tree; archive={rep.archive_file_count}"
        )
        summary = f"  {scope} signal_count={len(shown)}"
        if hidden:
            summary += f" ({hidden} already triaged)"
        lines.append(summary)
        for f in shown:
            lines.append(f"  {_MARK[f.severity]} {f.severity:<8} {f.path}")
            lines.append(f"       {f.detail}")
            for ln in f.excerpt[:6]:
                lines.append(f"       | {ln[:96]}")
            lines.append(f"       key {f.key(rep.package)}")
        if not shown:
            lines.append(
                "     nothing open" + (" (all findings triaged)" if hidden else " requiring review")
            )
        lines.append("")
    return "\n".join(lines)


def render_markdown(
    reports: list[DivergenceReport],
    settled: Collection[str] = (),
    *,
    show_all: bool = False,
) -> str:
    lines = [
        "# T1 integrity watchlist",
        "",
        "Deterministic git-vs-archive divergence. Entries are review priorities, not conclusions.",
        "",
    ]
    for rep in sorted(reports, key=lambda r: -r.open_signal_count(settled)):
        shown = _selected(rep, settled, show_all)
        hidden = rep.signal_count - len(shown)
        lines += [
            f"## {rep.package} @ {rep.ref}",
            "",
            f"- archive: `{rep.archive}`",
            (
                f"- files: {rep.git_file_count} in git, {rep.archive_file_count} in archive"
                if rep.basis == "git"
                else f"- basis: corpus-only (no git tree); "
                f"{rep.archive_file_count} files in archive"
            ),
            f"- signal_count: **{len(shown)}**"
            + (f" ({hidden} already triaged)" if hidden else ""),
            "",
        ]
        if not shown:
            lines += ["Nothing open.", ""]
            continue
        for f in shown:
            lines.append(f"### `{f.path}` — {f.severity.upper()}")
            lines += ["", f"- kind: `{f.kind}`", f"- {f.detail}"]
            for k, v in sorted(f.evidence.items()):
                lines.append(f"- {k}: `{v}`")
            if f.excerpt:
                lines += ["", "Lines with no published precedent:", "", "```"]
                lines += f.excerpt
                lines += ["```"]
            step = _NEXT_STEP.get(f.kind)
            if step:
                lines += ["", f"**Next step:** {step}"]
            lines += ["", f"Settle with: `{_triage_hint(rep.package, f)}`", ""]
    return "\n".join(lines)


def render_json(
    reports: list[DivergenceReport],
    settled: Collection[str] = (),
    *,
    show_all: bool = False,
) -> str:
    payload = []
    for rep in reports:
        shown = _selected(rep, settled, show_all)
        data = asdict(rep)
        data["findings"] = [asdict(f) | {"key": f.key(rep.package)} for f in shown]
        data["signal_count"] = len(shown)
        data["triaged_count"] = rep.signal_count - len(shown)
        payload.append(data)
    return json.dumps(payload, indent=2, sort_keys=True)


# --------------------------------------------------------------------------
# static HTML
# --------------------------------------------------------------------------

_CSS = """
:root { color-scheme: light dark;
  --bg:#fff; --fg:#1a1a1a; --muted:#666; --line:#e2e2e2; --card:#fafafa;
  --crit:#b3261e; --high:#a35200; --med:#6b6b00; }
@media (prefers-color-scheme: dark) { :root {
  --bg:#161618; --fg:#e8e8e8; --muted:#9a9a9a; --line:#2e2e32; --card:#1e1e21;
  --crit:#ff8a80; --high:#ffb267; --med:#d8d86a; } }
* { box-sizing:border-box; }
body { margin:0 auto; padding:2rem 1.25rem 4rem; background:var(--bg); color:var(--fg);
  font:15px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
  max-width:64rem; }
h1 { font-size:1.35rem; margin:0 0 .3rem; }
h2 { font-size:1.05rem; margin:2.5rem 0 .2rem; padding-top:1rem; border-top:1px solid var(--line); }
.lede, .meta { color:var(--muted); font-size:.85rem; margin:0 0 .2rem; }
.counts { margin:.6rem 0 1rem; font-size:.85rem; }
.f { border:1px solid var(--line); border-radius:6px; background:var(--card);
  padding:.8rem .9rem; margin:.6rem 0; }
.f > summary { cursor:pointer; list-style:none; display:flex; gap:.6rem;
  align-items:baseline; flex-wrap:wrap; }
.f > summary::-webkit-details-marker { display:none; }
.sev { font-size:.7rem; font-weight:700; letter-spacing:.06em; text-transform:uppercase;
  border:1px solid currentColor; border-radius:3px; padding:.05rem .35rem; flex:none; }
.critical { color:var(--crit); } .high { color:var(--high); } .medium { color:var(--med); }
.path { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.85rem;
  overflow-wrap:anywhere; }
.kind { color:var(--muted); font-size:.75rem; }
.detail { margin:.5rem 0 0; }
dl { display:grid; grid-template-columns:max-content 1fr; gap:.15rem .8rem;
  margin:.7rem 0 0; font-size:.8rem; }
dt { color:var(--muted); } dd { margin:0; font-family:ui-monospace,monospace;
  overflow-wrap:anywhere; }
pre { background:var(--bg); border:1px solid var(--line); border-radius:4px;
  padding:.6rem .7rem; overflow-x:auto; font-size:.78rem; margin:.7rem 0 0; }
.step { margin:.7rem 0 0; font-size:.85rem; }
.settle { margin:.7rem 0 0; font-size:.75rem; color:var(--muted); }
.settle code { user-select:all; }
.empty { color:var(--muted); font-style:italic; }
footer { margin-top:3rem; padding-top:1rem; border-top:1px solid var(--line);
  color:var(--muted); font-size:.75rem; }
"""


def render_html(
    reports: list[DivergenceReport],
    settled: Collection[str] = (),
    *,
    show_all: bool = False,
) -> str:
    """One self-contained file. No scripts, no external requests, no server."""
    e = html.escape
    total_open = sum(r.open_signal_count(settled) for r in reports)
    total_triaged = sum(r.signal_count - r.open_signal_count(settled) for r in reports)

    out = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        "<title>T1 integrity watchlist</title>",
        f"<style>{_CSS}</style>",
        "</head><body>",
        "<h1>T1 integrity watchlist</h1>",
        '<p class="lede">Deterministic git-vs-archive divergence. '
        "Entries are review priorities, not conclusions — each describes a file, "
        "not a person.</p>",
        f'<p class="counts"><strong>{total_open}</strong> open across '
        f"{len(reports)} package(s); {total_triaged} already triaged.</p>",
    ]

    for rep in sorted(reports, key=lambda r: -r.open_signal_count(settled)):
        shown = _selected(rep, settled, show_all)
        hidden = rep.signal_count - len(shown)
        out.append(f"<h2>{e(rep.package)} @ {e(rep.ref)}</h2>")
        scope = (
            f"{rep.git_file_count} files in git, {rep.archive_file_count} in archive"
            if rep.basis == "git"
            else f"corpus-only, no git tree — {rep.archive_file_count} files in archive"
        )
        out.append(
            f'<p class="meta">{e(rep.archive)} — {scope}'
            + (f" — {hidden} triaged" if hidden else "")
            + "</p>"
        )
        if not shown:
            out.append('<p class="empty">Nothing open.</p>')
            continue
        for f in shown:
            sev = str(f.severity)
            out.append('<details class="f" open><summary>')
            out.append(f'<span class="sev {sev}">{e(sev)}</span>')
            out.append(f'<span class="path">{e(f.path)}</span>')
            out.append(f'<span class="kind">{e(str(f.kind))}</span></summary>')
            out.append(f'<p class="detail">{e(f.detail)}</p>')
            if f.evidence:
                out.append("<dl>")
                for k, v in sorted(f.evidence.items()):
                    out.append(f"<dt>{e(k)}</dt><dd>{e(str(v))}</dd>")
                out.append("</dl>")
            if f.excerpt:
                out.append(f"<pre>{e(chr(10).join(f.excerpt))}</pre>")
            step = _NEXT_STEP.get(f.kind)
            if step:
                out.append(f'<p class="step"><strong>Next step:</strong> {e(step)}</p>')
            out.append(
                f'<p class="settle">Settle with <code>{e(_triage_hint(rep.package, f))}</code></p>'
            )
            out.append("</details>")

    out.append(
        "<footer>Internal watchlist — not for external distribution. "
        f"Generated {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}.</footer>"
    )
    out.append("</body></html>")
    return "\n".join(out)
