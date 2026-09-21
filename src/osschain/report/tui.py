"""Interactive triage queue.

A reader over what is already in SQLite. It never scans and never fetches — the
sweep does that, on its own schedule — so this cannot block, cannot half-finish,
and cannot leave the database in a state a crash would have to reconcile. The
only thing it writes is a reviewer's own conclusion.

Terminal only, no server, no scripting: it is a keyboard front end to
``osschain triage``, not a dashboard.
"""

from __future__ import annotations

import curses
from dataclasses import dataclass, field

from ..store import db

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class PackageRow:
    name: str
    ring: str
    basis: str
    findings: list[db.StoredFinding] = field(default_factory=list)
    expanded: bool = False

    @property
    def open_count(self) -> int:
        return sum(1 for f in self.findings if f.triage_state == db.OPEN)

    @property
    def settled_count(self) -> int:
        return len(self.findings) - self.open_count

    @property
    def worst(self) -> str:
        live = [f.severity for f in self.findings if f.triage_state == db.OPEN]
        return min(live, key=lambda s: SEVERITY_ORDER.get(s, 9)) if live else ""


@dataclass
class Row:
    """One visible line: either a package or one of its findings."""

    package: PackageRow
    finding: db.StoredFinding | None = None


def build_packages(
    entries: list[db.PopulationEntry], findings: list[db.StoredFinding]
) -> list[PackageRow]:
    by_package: dict[str, list[db.StoredFinding]] = {}
    for finding in findings:
        if finding.severity in ("info", "low"):
            continue
        by_package.setdefault(finding.package, []).append(finding)
    for group in by_package.values():
        group.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.path))

    rows = [PackageRow(e.source, e.ring, e.basis, by_package.get(e.source, [])) for e in entries]
    # Most to answer for first; ties by name so the order is stable between runs.
    rows.sort(key=lambda p: (-p.open_count, p.name))
    return rows


def visible_rows(packages: list[PackageRow], *, show_clean: bool) -> list[Row]:
    """Rows to display. Clean packages are hidden by default — 31 of the 52 real
    ones have nothing open, and showing them buries the queue.

    An *expanded* package stays visible even once its last finding is settled.
    Otherwise accepting the final item makes the package vanish mid-keystroke,
    taking the undo target with it.
    """
    out: list[Row] = []
    for package in packages:
        if not show_clean and package.open_count == 0 and not package.expanded:
            continue
        out.append(Row(package))
        if package.expanded:
            out.extend(Row(package, f) for f in package.findings)
    return out


# --------------------------------------------------------------------------


class Queue:
    """Curses application state. Kept separate from drawing so it can be tested."""

    def __init__(self, packages: list[PackageRow], suite: str, new_count: int = 0):
        self.packages = packages
        self.suite = suite
        self.new_count = new_count
        self.show_clean = False
        self.cursor = 0
        self.top = 0
        self.detail_scroll = 0
        self.filter = ""
        self.status = ""

    # -- derived ---------------------------------------------------------
    @property
    def rows(self) -> list[Row]:
        packages = self.packages
        if self.filter:
            needle = self.filter.lower()
            packages = [
                p
                for p in packages
                if needle in p.name.lower() or any(needle in f.path.lower() for f in p.findings)
            ]
        return visible_rows(packages, show_clean=self.show_clean)

    @property
    def current(self) -> Row | None:
        rows = self.rows
        if not rows:
            return None
        self.cursor = max(0, min(self.cursor, len(rows) - 1))
        return rows[self.cursor]

    @property
    def total_open(self) -> int:
        return sum(p.open_count for p in self.packages)

    # -- actions ---------------------------------------------------------
    def move(self, delta: int) -> None:
        rows = self.rows
        if rows:
            self.cursor = max(0, min(self.cursor + delta, len(rows) - 1))
            self.detail_scroll = 0

    def toggle_expand(self) -> None:
        row = self.current
        if row is not None:
            row.package.expanded = not row.package.expanded

    def settle(self, state: str, reason: str) -> str:
        """Record a conclusion for the finding under the cursor."""
        row = self.current
        if row is None or row.finding is None:
            return "select a finding first (press Enter to expand a package)"
        finding = row.finding
        with db.connect() as conn:
            db.set_triage(
                conn,
                finding.finding_key,
                package=finding.package,
                path=finding.path,
                kind=finding.kind,
                state=state,
                reason=reason,
            )
        finding.triage_state = state
        finding.triage_reason = reason
        return f"{finding.path} -> {state}"

    def undo(self) -> str:
        row = self.current
        if row is None or row.finding is None:
            return "select a finding first"
        finding = row.finding
        with db.connect() as conn:
            db.clear_triage(conn, finding.finding_key)
        finding.triage_state = db.OPEN
        finding.triage_reason = ""
        return f"{finding.path} returned to the queue"


# --------------------------------------------------------------------------
# drawing
# --------------------------------------------------------------------------

_LEFT_WIDTH = 34
_MARK = {"critical": "!!", "high": "! ", "medium": "? "}


def _init_colours() -> dict[str, int]:
    if not curses.has_colors():
        return {}
    curses.start_color()
    curses.use_default_colors()
    pairs = {"critical": 1, "high": 2, "medium": 3, "dim": 4, "head": 5}
    for name, index in pairs.items():
        colour = {
            "critical": curses.COLOR_RED,
            "high": curses.COLOR_YELLOW,
            "medium": curses.COLOR_BLUE,
            "dim": curses.COLOR_CYAN,
            "head": curses.COLOR_GREEN,
        }[name]
        curses.init_pair(index, colour, -1)
    return {name: curses.color_pair(i) for name, i in pairs.items()}


def _clip(text: str, width: int) -> str:
    if width <= 0:
        return ""
    return text if len(text) <= width else text[: max(0, width - 1)] + "…"


def _draw_left(win, app: Queue, colours: dict[str, int], height: int) -> None:
    rows = app.rows
    if app.cursor < app.top:
        app.top = app.cursor
    if app.cursor >= app.top + height:
        app.top = app.cursor - height + 1

    for offset in range(height):
        index = app.top + offset
        if index >= len(rows):
            break
        row = rows[index]
        selected = index == app.cursor
        attr = curses.A_REVERSE if selected else curses.A_NORMAL
        if row.finding is None:
            package = row.package
            mark = _MARK.get(package.worst, "· ")
            ring = "ring0" if package.ring == "ring0" else "     "
            basis = "*mnt" if package.basis == "maintainer" else "    "
            count = f"{package.open_count:3}" if package.open_count else "  ."
            check = " ✓" if package.settled_count and not package.open_count else "  "
            arrow = "▸" if package.expanded else " "
            text = f"{arrow}{mark}{package.name:<16}{ring} {basis}{count}{check}"
            colour = colours.get(package.worst, 0) if package.worst else colours.get("dim", 0)
            win.addstr(offset, 0, _clip(text, _LEFT_WIDTH), attr | colour)
        else:
            finding = row.finding
            novel = finding.evidence.get("novel_lines")
            suffix = f"n={novel}" if novel not in (None, "") else ""
            if len(finding.bases) > 1:
                suffix = "BOTH"
            state = "✓" if finding.triage_state != db.OPEN else " "
            name = finding.path.rsplit("/", 1)[-1]
            text = f"   {state} {name:<20}{suffix:>6}"
            win.addstr(offset, 0, _clip(text, _LEFT_WIDTH), attr | curses.A_DIM)


def _detail_lines(row: Row | None, width: int) -> list[tuple[str, str]]:
    """(style, text) pairs for the detail pane."""
    if row is None:
        return [("dim", "nothing to show")]
    package = row.package
    if row.finding is None:
        out = [
            ("head", package.name),
            ("dim", f"{package.ring} · {package.basis}"),
            ("", ""),
        ]
        if not package.findings:
            out.append(("dim", "no findings requiring review"))
            return out
        out.append(("", f"{package.open_count} open, {package.settled_count} settled"))
        out.append(("", ""))
        for finding in package.findings:
            state = "✓ " if finding.triage_state != db.OPEN else "  "
            out.append((finding.severity, f"{state}{finding.severity:<9}{finding.path}"))
        out.append(("", ""))
        out.append(("dim", "press Enter to expand, then select a finding"))
        return out

    finding = row.finding
    evidence = finding.evidence
    reported_by = "+".join(finding.bases) or "?"
    agree = "  (both checks agree)" if len(finding.bases) > 1 else ""
    out = [
        (finding.severity, f"{finding.severity.upper()} · {finding.kind}"),
        ("dim", f"{finding.package} · {package.ring} · reported by {reported_by}{agree}"),
        ("dim", "─" * max(0, width - 1)),
    ]
    for chunk in _wrap(finding.detail, width):
        out.append(("", chunk))
    serial = evidence.get("declared_serial")
    if serial not in (None, ""):
        published = evidence.get("published_serial_max", "?")
        ahead = evidence.get("serial_ahead_of_publisher")
        note = "  ⚠ never published" if ahead else ""
        out.append(("critical" if ahead else "dim", f"serial {serial} / {published}{note}"))
    out.append(("", ""))
    for line in finding.excerpt:
        out.append(("dim", "  " + line))
    out.append(("", ""))
    if finding.triage_state != db.OPEN:
        out.append(("head", f"triaged: {finding.triage_state}"))
        if finding.triage_reason:
            for chunk in _wrap(finding.triage_reason, width):
                out.append(("head", "  " + chunk))
        out.append(("", ""))
    facts = " · ".join(
        f"{k} {evidence[k]}" for k in ("size", "novel_lines", "total_lines") if k in evidence
    )
    if facts:
        out.append(("dim", facts))
    out.append(("dim", f"key {finding.finding_key}"))
    return out


def _wrap(text: str, width: int) -> list[str]:
    words, line, out = text.split(), "", []
    for word in words:
        if len(line) + len(word) + 1 > width - 1:
            out.append(line)
            line = word
        else:
            line = f"{line} {word}".strip()
    if line:
        out.append(line)
    return out or [""]


def _prompt(stdscr, height: int, width: int, label: str) -> str:
    curses.echo()
    curses.curs_set(1)
    try:
        stdscr.move(height - 1, 0)
        stdscr.clrtoeol()
        stdscr.addstr(height - 1, 0, _clip(label, width - 1))
        stdscr.refresh()
        raw = stdscr.getstr(height - 1, min(len(label) + 1, width - 2), 120)
        return raw.decode("utf-8", "replace").strip()
    finally:
        curses.noecho()
        curses.curs_set(0)


HELP = [
    "j / k or arrows   move",
    "Enter             expand or collapse a package",
    "a                 accept — the file's presence is explained",
    "r                 reviewed — looked at, not resolved",
    "u                 undo, returning it to the queue",
    "/                 filter by package or path",
    "c                 show or hide packages with nothing open",
    "SPACE / b         scroll the detail pane",
    "q                 quit",
    "",
    "Nothing here scans or fetches. `osschain sweep` does that.",
]


def run(stdscr, app: Queue) -> None:
    curses.curs_set(0)
    stdscr.keypad(True)
    colours = _init_colours()
    showing_help = False

    while True:
        stdscr.erase()
        height, width = stdscr.getmaxyx()
        if height < 8 or width < 50:
            stdscr.addstr(0, 0, "terminal too small")
            stdscr.refresh()
            if stdscr.getch() in (ord("q"), 27):
                return
            continue

        body = height - 3
        header = (
            f" osschain · {app.suite}   {len(app.packages)} pkgs · "
            f"{app.total_open} open · {app.new_count} new"
        )
        if app.filter:
            header += f"   /{app.filter}"
        stdscr.addstr(0, 0, _clip(header, width - 1), colours.get("head", 0) | curses.A_BOLD)

        if showing_help:
            for index, line in enumerate(HELP):
                if index + 2 < height - 1:
                    stdscr.addstr(index + 2, 2, _clip(line, width - 3))
        else:
            left = stdscr.derwin(body, _LEFT_WIDTH, 1, 0)
            _draw_left(left, app, colours, body)
            for offset in range(body):
                stdscr.addch(1 + offset, _LEFT_WIDTH, curses.ACS_VLINE)
            detail_width = width - _LEFT_WIDTH - 2
            lines = _detail_lines(app.current, detail_width)
            app.detail_scroll = max(0, min(app.detail_scroll, max(0, len(lines) - body)))
            for offset in range(body):
                index = app.detail_scroll + offset
                if index >= len(lines):
                    break
                style, text = lines[index]
                stdscr.addstr(
                    1 + offset, _LEFT_WIDTH + 2, _clip(text, detail_width), colours.get(style, 0)
                )

        footer = (
            " j/k move  ↵ expand  a accept  r reviewed  u undo  / filter  c clean  ? help  q quit"
        )
        stdscr.addstr(height - 2, 0, _clip(footer, width - 1), curses.A_REVERSE)
        if app.status:
            stdscr.addstr(height - 1, 0, _clip(app.status, width - 1), colours.get("dim", 0))
        stdscr.refresh()

        key = stdscr.getch()
        app.status = ""
        if showing_help:
            showing_help = False
            continue
        if key in (ord("q"), 27):
            return
        if key in (ord("j"), curses.KEY_DOWN):
            app.move(1)
        elif key in (ord("k"), curses.KEY_UP):
            app.move(-1)
        elif key in (curses.KEY_ENTER, 10, 13):
            app.toggle_expand()
        elif key == ord(" "):
            app.detail_scroll += 5
        elif key == ord("b"):
            app.detail_scroll = max(0, app.detail_scroll - 5)
        elif key == ord("c"):
            app.show_clean = not app.show_clean
        elif key == ord("?"):
            showing_help = True
        elif key == ord("/"):
            app.filter = _prompt(stdscr, height, width, "filter:")
            app.cursor = 0
        elif key in (ord("a"), ord("r")):
            state = db.ACCEPTED if key == ord("a") else db.REVIEWED
            reason = _prompt(stdscr, height, width, f"reason for {state} (optional):")
            app.status = app.settle(state, reason)
        elif key == ord("u"):
            app.status = app.undo()


def launch(suite: str, new_count: int = 0) -> int:
    with db.connect() as conn:
        entries = db.load_population(conn, suite)
        findings = db.latest_findings(conn, [e.source for e in entries] or None)
    if not entries:
        print(f"no stored population for {suite} — run `osschain population --save` first")
        return 2
    app = Queue(build_packages(entries, findings), suite, new_count)
    curses.wrapper(run, app)
    return 0
