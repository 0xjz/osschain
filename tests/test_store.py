"""Persistence and the retention path required by the project's GDPR posture."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from osschain.analyze.divergence import DivergenceReport, Finding, Kind, Severity
from osschain.store import db


def _report(package: str = "pkg") -> DivergenceReport:
    return DivergenceReport(
        package=package,
        ref="v1.0",
        archive="pkg-1.0.tar.gz",
        git_file_count=10,
        archive_file_count=12,
        findings=[
            Finding(
                kind=Kind.ARCHIVE_ONLY_MACRO_NOVEL_CONTENT,
                severity=Severity.CRITICAL,
                path="m4/x.m4",
                detail="d",
                evidence={"novel_lines": 3},
            )
        ],
    )


def test_record_is_idempotent(tmp_path):
    path = tmp_path / "t.sqlite3"
    for _ in range(3):
        with db.connect(path) as conn:
            db.record_divergence(conn, _report())
    with db.connect(path) as conn:
        assert conn.execute("SELECT count(*) FROM divergence_run").fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM divergence_finding").fetchone()[0] == 1


def test_purge_deletes_runs_and_cascades(tmp_path):
    path = tmp_path / "t.sqlite3"
    with db.connect(path) as conn:
        db.record_divergence(conn, _report())
        conn.execute("UPDATE divergence_run SET recorded_at = ?", ("2020-01-01T00:00:00+00:00",))

    with db.connect(path) as conn:
        assert db.purge_older_than(conn, datetime.now(UTC) - timedelta(days=90)) == 1

    with db.connect(path) as conn:
        assert conn.execute("SELECT count(*) FROM divergence_run").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM divergence_finding").fetchone()[0] == 0


def test_purge_keeps_recent_runs(tmp_path):
    path = tmp_path / "t.sqlite3"
    with db.connect(path) as conn:
        db.record_divergence(conn, _report())
    with db.connect(path) as conn:
        assert db.purge_older_than(conn, datetime.now(UTC) - timedelta(days=90)) == 0
        assert conn.execute("SELECT count(*) FROM divergence_run").fetchone()[0] == 1


# --------------------------------------------------------------------------
# triage: the watchlist has to behave as a queue
# --------------------------------------------------------------------------


def _finding(sha: str = "aaa", path: str = "m4/x.m4") -> Finding:
    return Finding(
        kind=Kind.ARCHIVE_ONLY_MACRO_UNKNOWN_NAME,
        severity=Severity.HIGH,
        path=path,
        detail="d",
        evidence={"sha256": sha, "size": 1},
    )


def test_settled_findings_leave_the_queue(tmp_path):
    path = tmp_path / "t.sqlite3"
    report = DivergenceReport("pkg", "v1", "a.tar.gz", 1, 2, [_finding()])
    key = report.findings[0].key("pkg")

    assert report.open_signal_count() == 1
    with db.connect(path) as conn:
        db.record_divergence(conn, report)
        db.set_triage(
            conn,
            key,
            package="pkg",
            path="m4/x.m4",
            kind="k",
            state=db.ACCEPTED,
            reason="vendored by the release script",
        )
    with db.connect(path) as conn:
        assert report.open_signal_count(db.settled_keys(conn)) == 0
        # The raw signal count is unchanged; only the queue shrinks.
        assert report.signal_count == 1


def test_changed_content_resurfaces_a_settled_finding(tmp_path):
    """The security property: a decision covers the bytes that were read, nothing else."""
    path = tmp_path / "t.sqlite3"
    before = DivergenceReport("pkg", "v1", "a.tar.gz", 1, 2, [_finding(sha="aaa")])
    with db.connect(path) as conn:
        db.record_divergence(conn, before)
        db.set_triage(
            conn,
            before.findings[0].key("pkg"),
            package="pkg",
            path="m4/x.m4",
            kind="k",
            state=db.ACCEPTED,
        )

    after = DivergenceReport("pkg", "v2", "b.tar.gz", 1, 2, [_finding(sha="bbb")])
    with db.connect(path) as conn:
        settled = db.settled_keys(conn)

    assert before.open_signal_count(settled) == 0
    assert after.open_signal_count(settled) == 1


def test_clearing_returns_a_finding_to_the_queue(tmp_path):
    path = tmp_path / "t.sqlite3"
    report = DivergenceReport("pkg", "v1", "a.tar.gz", 1, 2, [_finding()])
    key = report.findings[0].key("pkg")
    with db.connect(path) as conn:
        db.set_triage(conn, key, package="pkg", path="p", kind="k", state=db.ACCEPTED)
    with db.connect(path) as conn:
        assert db.clear_triage(conn, key) == 1
    with db.connect(path) as conn:
        assert report.open_signal_count(db.settled_keys(conn)) == 1


def test_triage_survives_retention_purge(tmp_path):
    """Purging runs must not silently re-present every settled finding."""
    path = tmp_path / "t.sqlite3"
    report = DivergenceReport("pkg", "v1", "a.tar.gz", 1, 2, [_finding()])
    key = report.findings[0].key("pkg")
    with db.connect(path) as conn:
        db.record_divergence(conn, report)
        db.set_triage(conn, key, package="pkg", path="p", kind="k", state=db.ACCEPTED)
        conn.execute("UPDATE divergence_run SET recorded_at = ?", ("2020-01-01T00:00:00+00:00",))

    with db.connect(path) as conn:
        assert db.purge_older_than(conn, datetime.now(UTC) - timedelta(days=90)) == 1
    with db.connect(path) as conn:
        assert db.settled_keys(conn) == {key}


def test_recorded_findings_are_resolvable_by_key(tmp_path):
    path = tmp_path / "t.sqlite3"
    report = DivergenceReport("pkg", "v1", "a.tar.gz", 1, 2, [_finding()])
    with db.connect(path) as conn:
        db.record_divergence(conn, report)
    with db.connect(path) as conn:
        assert db.resolve_finding(conn, report.findings[0].key("pkg")) == (
            "pkg",
            "m4/x.m4",
            str(Kind.ARCHIVE_ONLY_MACRO_UNKNOWN_NAME),
        )
        assert db.resolve_finding(conn, "nope") is None


def test_unknown_triage_state_is_rejected(tmp_path):
    with db.connect(tmp_path / "t.sqlite3") as conn:
        with pytest.raises(ValueError):
            db.set_triage(conn, "k", package="p", path="x", kind="k", state="malicious")


# --------------------------------------------------------------------------
# population and change detection — what a sweep needs to be a queue
# --------------------------------------------------------------------------


def _entry(source="xz-utils", suite="noble", ring="ring0"):
    return db.PopulationEntry(
        source=source,
        suite=suite,
        ring=ring,
        basis="maintainer",
        upstream_url="https://example.invalid/xz.git",
        upstream_version="5.6.1",
        commits=426,
        authors=16,
        bus_factor=1,
        top1_share=0.95,
    )


def test_population_round_trips(tmp_path):
    path = tmp_path / "t.sqlite3"
    with db.connect(path) as conn:
        assert db.save_population(conn, [_entry()], suite="noble") == 1
    with db.connect(path) as conn:
        got = db.load_population(conn, "noble")
    assert [e.source for e in got] == ["xz-utils"]
    assert got[0].bus_factor == 1 and got[0].top1_share == 0.95


def test_population_is_replaced_per_suite_not_merged(tmp_path):
    """The trust graph belongs to one suite at one time; stale members must leave."""
    path = tmp_path / "t.sqlite3"
    with db.connect(path) as conn:
        db.save_population(conn, [_entry("xz-utils"), _entry("dbus")], suite="noble")
    with db.connect(path) as conn:
        db.save_population(conn, [_entry("xz-utils")], suite="noble")
        db.save_population(conn, [_entry("bash", suite="jammy")], suite="jammy")
    with db.connect(path) as conn:
        assert [e.source for e in db.load_population(conn, "noble")] == ["xz-utils"]
        assert [e.source for e in db.load_population(conn, "jammy")] == ["bash"]


def test_previous_run_keys_drive_new_since_last_sweep(tmp_path):
    """A sweep must distinguish 'open' from 'appeared since last time'."""
    path = tmp_path / "t.sqlite3"
    first = DivergenceReport("pkg", "v1", "a.tar.gz", 1, 2, [_finding(sha="aaa")])
    with db.connect(path) as conn:
        assert db.previous_finding_keys(conn, "pkg") == set()
        db.record_divergence(conn, first)

    second = DivergenceReport(
        "pkg", "v2", "b.tar.gz", 1, 3, [_finding(sha="aaa"), _finding(sha="bbb", path="m4/y.m4")]
    )
    with db.connect(path) as conn:
        previous = db.previous_finding_keys(conn, "pkg")
        db.record_divergence(conn, second)

    fresh = [f for f in second.findings if f.key("pkg") not in previous]
    assert [f.path for f in fresh] == ["m4/y.m4"]


def test_skip_requires_both_the_archive_and_the_corpus_to_be_unchanged(tmp_path):
    """Widening the corpus reclassifies files that never moved.

    Skipping on the tarball digest alone left three coreutils macros stored as
    CRITICAL after the corpus fix that cleared them: their tarball had not
    changed, so they were never re-examined.
    """
    path = tmp_path / "t.sqlite3"
    report = DivergenceReport("pkg", "v1", "a.tar.gz", 1, 2, [_finding()], basis="corpus")
    with db.connect(path) as conn:
        db.record_divergence(conn, report, archive_sha256="aaa", corpus_version="c1")

    with db.connect(path) as conn:
        state = db.last_scan_state(conn, "pkg", "corpus")

    assert state == ("aaa", "c1")
    assert state == ("aaa", "c1")  # same archive, same corpus -> skip
    assert state != ("aaa", "c2")  # same archive, new corpus -> must re-scan
    assert state != ("bbb", "c1")  # new archive -> must re-scan


def test_unscanned_package_reports_empty_state(tmp_path):
    with db.connect(tmp_path / "t.sqlite3") as conn:
        assert db.last_scan_state(conn, "never-seen", "corpus") == ("", "")


def test_a_manual_git_run_does_not_erase_what_a_sweep_found(tmp_path):
    """The two checks answer different questions and must coexist.

    Taking only the most recent run per package let one `osschain divergence`
    delete a whole sweep's findings from the queue - and once showed a backdoor
    in a release that does not contain one, because a manual re-test of the
    backdoored tarball outranked the sweep's scan of what Ubuntu ships.
    """
    path = tmp_path / "t.sqlite3"
    corpus_run = DivergenceReport(
        "pkg",
        "1.0",
        "a.tar.gz",
        0,
        2,
        [_finding(sha="aaa", path="m4/only-t1b.m4")],
        basis="corpus",
    )
    git_run = DivergenceReport(
        "pkg",
        "v1.0",
        "a.tar.gz",
        5,
        2,
        [_finding(sha="bbb", path="only-t1a.c")],
        basis="git",
    )
    with db.connect(path) as conn:
        db.record_divergence(conn, corpus_run)
        db.record_divergence(conn, git_run)

    with db.connect(path) as conn:
        found = db.latest_findings(conn, ["pkg"])

    assert sorted(f.path for f in found) == ["m4/only-t1b.m4", "only-t1a.c"]


def test_agreement_between_the_two_checks_keeps_the_sharper_verdict(tmp_path):
    """Both flagging the same bytes is stronger evidence than either alone."""
    path = tmp_path / "t.sqlite3"
    shared = dict(sha="aaa", path="m4/build-to-host.m4")
    with db.connect(path) as conn:
        db.record_divergence(
            conn,
            DivergenceReport("pkg", "1.0", "a.tar.gz", 0, 2, [_finding(**shared)], basis="corpus"),
        )
        high = _finding(**shared)
        high.severity = Severity.CRITICAL
        db.record_divergence(
            conn, DivergenceReport("pkg", "v1.0", "a.tar.gz", 5, 2, [high], basis="git")
        )

    with db.connect(path) as conn:
        found = db.latest_findings(conn, ["pkg"])

    assert len(found) == 1
    assert found[0].severity == Severity.CRITICAL
    assert found[0].bases == ("corpus", "git")
