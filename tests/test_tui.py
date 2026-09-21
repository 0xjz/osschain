"""Triage queue state.

Drawing is not tested — the value is in the state machine, which is deliberately
separate from curses so it can be exercised without a terminal.
"""

from __future__ import annotations

from osschain.report.tui import Queue, build_packages, visible_rows
from osschain.store import db


def _entry(name, ring="ring1", basis="upstream"):
    return db.PopulationEntry(source=name, suite="noble", ring=ring, basis=basis)


def _finding(package, path, severity="high", key=None, state=db.OPEN):
    return db.StoredFinding(
        package=package,
        finding_key=key or f"{package}:{path}",
        kind="archive_only_macro_novel_content",
        severity=severity,
        path=path,
        detail="d",
        evidence={"novel_lines": 4},
        excerpt=["  gl_evil=x"],
        triage_state=state,
    )


def test_packages_are_ordered_by_how_much_is_open():
    packages = build_packages(
        [_entry("quiet"), _entry("busy"), _entry("some")],
        [
            _finding("busy", "m4/a.m4"),
            _finding("busy", "m4/b.m4"),
            _finding("some", "m4/c.m4"),
        ],
    )

    assert [p.name for p in packages] == ["busy", "some", "quiet"]
    assert packages[0].open_count == 2
    assert packages[-1].open_count == 0


def test_informational_findings_never_reach_the_queue():
    packages = build_packages(
        [_entry("pkg")],
        [_finding("pkg", "doc/x.html", severity="info"), _finding("pkg", "m4/a.m4")],
    )

    assert [f.path for f in packages[0].findings] == ["m4/a.m4"]


def test_clean_packages_are_hidden_by_default():
    """31 of 52 real packages are clean; showing them buries the queue."""
    packages = build_packages([_entry("busy"), _entry("quiet")], [_finding("busy", "m4/a.m4")])

    assert [r.package.name for r in visible_rows(packages, show_clean=False)] == ["busy"]
    assert len(visible_rows(packages, show_clean=True)) == 2


def test_expanding_a_package_reveals_its_findings():
    app = Queue(build_packages([_entry("pkg")], [_finding("pkg", "m4/a.m4")]), "noble")

    assert len(app.rows) == 1
    app.toggle_expand()
    assert [r.finding.path for r in app.rows if r.finding] == ["m4/a.m4"]


def test_filter_matches_package_or_path():
    app = Queue(
        build_packages(
            [_entry("alpha"), _entry("beta")],
            [_finding("alpha", "m4/libtool.m4"), _finding("beta", "m4/other.m4")],
        ),
        "noble",
    )

    app.filter = "libtool"
    assert [r.package.name for r in app.rows] == ["alpha"]
    app.filter = "beta"
    assert [r.package.name for r in app.rows] == ["beta"]


def test_settling_a_package_row_is_refused():
    """The cursor must be on a finding; settling a whole package is not a thing."""
    app = Queue(build_packages([_entry("pkg")], [_finding("pkg", "m4/a.m4")]), "noble")

    message = app.settle(db.ACCEPTED, "reason")

    assert "select a finding" in message
    assert app.packages[0].open_count == 1


def test_a_settled_finding_leaves_the_open_count(tmp_path, monkeypatch):
    monkeypatch.setenv("OSSCHAIN_DATA", str(tmp_path / "data"))
    app = Queue(build_packages([_entry("pkg")], [_finding("pkg", "m4/a.m4")]), "noble")
    app.toggle_expand()
    app.move(1)

    app.settle(db.ACCEPTED, "vendored by the release script")

    assert app.total_open == 0
    assert app.undo() and app.total_open == 1


def test_settling_the_last_finding_leaves_undo_reachable(tmp_path, monkeypatch):
    """Accepting the final item must not make the package vanish mid-keystroke.

    Clean packages are hidden, so without this an expanded package disappears the
    moment its last finding is settled — taking the undo target with it.
    """
    monkeypatch.setenv("OSSCHAIN_DATA", str(tmp_path / "data"))
    app = Queue(build_packages([_entry("pkg")], [_finding("pkg", "m4/a.m4")]), "noble")
    app.toggle_expand()
    app.move(1)

    app.settle(db.ACCEPTED, "explained")

    assert app.total_open == 0
    assert app.current is not None and app.current.finding is not None
    app.undo()
    assert app.total_open == 1
