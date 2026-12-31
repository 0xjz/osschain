"""SQLite schema and access.

Single-user research tool: no server, no migrations framework, no ORM. The schema
is applied idempotently on every connect.

Retention is a first-class concern (see the ethical constraints in CLAUDE.md).
Every row that could ever carry an identifier is stamped with ``recorded_at`` and
is reachable by :func:`purge_older_than`.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from ..analyze.divergence import DivergenceReport
from ..paths import db_path

SCHEMA = """
CREATE TABLE IF NOT EXISTS divergence_run (
    id                 INTEGER PRIMARY KEY,
    recorded_at        TEXT NOT NULL,
    package            TEXT NOT NULL,
    ref                TEXT NOT NULL,
    archive            TEXT NOT NULL,
    archive_sha256     TEXT NOT NULL DEFAULT '',
    corpus_version     TEXT NOT NULL DEFAULT '',
    basis              TEXT NOT NULL DEFAULT 'git',
    git_file_count     INTEGER NOT NULL,
    archive_file_count INTEGER NOT NULL,
    signal_count       INTEGER NOT NULL,
    UNIQUE (package, ref, archive, basis)
);

CREATE TABLE IF NOT EXISTS divergence_finding (
    id          INTEGER PRIMARY KEY,
    run_id      INTEGER NOT NULL REFERENCES divergence_run(id) ON DELETE CASCADE,
    finding_key TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL,
    severity    TEXT NOT NULL,
    path        TEXT NOT NULL,
    detail      TEXT NOT NULL,
    evidence    TEXT NOT NULL,
    excerpt     TEXT NOT NULL DEFAULT ''
);

-- The monitored population, so a sweep has something to iterate and M2's result
-- survives a reboot. Held outside divergence_run because it is an input to
-- scanning, not a product of it.
CREATE TABLE IF NOT EXISTS population (
    source            TEXT PRIMARY KEY,
    suite             TEXT NOT NULL,
    ring              TEXT NOT NULL,
    basis             TEXT NOT NULL,
    upstream_url      TEXT NOT NULL DEFAULT '',
    upstream_version  TEXT NOT NULL DEFAULT '',
    commits           INTEGER NOT NULL DEFAULT 0,
    authors           INTEGER NOT NULL DEFAULT 0,
    bus_factor        INTEGER NOT NULL DEFAULT 0,
    top1_share        REAL NOT NULL DEFAULT 0,
    last_commit_iso   TEXT NOT NULL DEFAULT '',
    recorded_at       TEXT NOT NULL
);

-- Triage state. Keyed by Finding.key(), which includes the reviewed file's
-- content hash, so a decision is bound to the exact bytes a human read. Changed
-- content produces a different key and surfaces again.
--
-- Deliberately not a child of divergence_run: a decision outlives the run that
-- produced it, which is the entire point of keeping it.
CREATE TABLE IF NOT EXISTS finding_triage (
    finding_key TEXT PRIMARY KEY,
    package     TEXT NOT NULL,
    path        TEXT NOT NULL,
    kind        TEXT NOT NULL,
    state       TEXT NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    recorded_at TEXT NOT NULL
);

-- Model C. The last `.debian.tar.*` each package was seen with, per suite, so a
-- daily run knows what to compare a new revision against. A baseline, not a
-- product: never purged, or every package would re-baseline and go blind for a
-- revision.
CREATE TABLE IF NOT EXISTS patch_state (
    suite          TEXT NOT NULL,
    package        TEXT NOT NULL,
    version        TEXT NOT NULL,
    debian_tar     TEXT NOT NULL,
    debian_sha256  TEXT NOT NULL,
    recorded_at    TEXT NOT NULL,
    PRIMARY KEY (suite, package)
);

-- One measured revision pair. Sizes and file paths only: no patch text, no
-- changelog text, no names.
CREATE TABLE IF NOT EXISTS patch_delta (
    id               INTEGER PRIMARY KEY,
    recorded_at      TEXT NOT NULL,
    suite            TEXT NOT NULL,
    package          TEXT NOT NULL,
    prev_version     TEXT NOT NULL,
    cur_version      TEXT NOT NULL,
    prev_tar         TEXT NOT NULL,
    cur_tar          TEXT NOT NULL,
    prev_sha256      TEXT NOT NULL,
    cur_sha256       TEXT NOT NULL,
    revision_only    INTEGER NOT NULL,
    new_code_lines   INTEGER NOT NULL,
    new_code_files   TEXT NOT NULL DEFAULT '[]',
    top_paths        TEXT NOT NULL DEFAULT '[]',
    cumulative_lines INTEGER NOT NULL DEFAULT 0,
    triggers         TEXT NOT NULL DEFAULT '[]',
    reported_at      TEXT NOT NULL DEFAULT '',
    provenance       TEXT NOT NULL DEFAULT '{}',
    UNIQUE (suite, package, prev_sha256, cur_sha256)
);

-- A reviewer's conclusion about one candidate pair, keyed like patch_audit by
-- the two digests. About the artifact, never about a person. Kept separate
-- from patch_delta so a database pulled from a server can be replaced without
-- losing decisions made locally (scripts/audit-remote.zsh carries it over).
CREATE TABLE IF NOT EXISTS patch_triage (
    prev_sha256 TEXT NOT NULL,
    cur_sha256  TEXT NOT NULL,
    package     TEXT NOT NULL,
    state       TEXT NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    recorded_at TEXT NOT NULL,
    PRIMARY KEY (prev_sha256, cur_sha256)
);

-- An audit annotation on one revision pair, keyed by the two digests so the same
-- bytes are never audited twice. An annotation can only add a reason to look; no
-- code path reads it to remove a candidate. `status` is 'audited', 'over_budget'
-- (too large to audit, a human reads it) or 'failed'.
CREATE TABLE IF NOT EXISTS patch_audit (
    prev_sha256     TEXT NOT NULL,
    cur_sha256      TEXT NOT NULL,
    package         TEXT NOT NULL,
    prev_version    TEXT NOT NULL,
    cur_version     TEXT NOT NULL,
    status          TEXT NOT NULL,
    requires_review INTEGER,
    anomaly_score   INTEGER,
    model           TEXT NOT NULL DEFAULT '',
    result          TEXT NOT NULL DEFAULT '{}',
    recorded_at     TEXT NOT NULL,
    reported_at     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (prev_sha256, cur_sha256)
);

"""

# Applied after _migrate, because an index cannot be created on a column that an
# older database has not been given yet.
INDEXES = """
CREATE INDEX IF NOT EXISTS idx_finding_run ON divergence_finding(run_id);
CREATE INDEX IF NOT EXISTS idx_finding_key ON divergence_finding(finding_key);
CREATE INDEX IF NOT EXISTS idx_run_recorded ON divergence_run(recorded_at);
CREATE INDEX IF NOT EXISTS idx_triage_package ON finding_triage(package);
CREATE INDEX IF NOT EXISTS idx_delta_pkg ON patch_delta(suite, package, recorded_at);
"""

#: Triage states. These describe what a reviewer concluded about an *artifact*;
#: none of them is a statement about a person, and none is a verdict.
#:
#: ``accepted`` — a human read this file and found its presence explained.
#: ``reviewed`` — looked at, not resolved; keep it out of the queue for now.
OPEN = "open"
REVIEWED = "reviewed"
ACCEPTED = "accepted"
SETTLED_STATES = (REVIEWED, ACCEPTED)


@contextmanager
def connect(path: Path | None = None) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(path or db_path())
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        conn.executescript(SCHEMA)
        _migrate(conn)
        conn.executescript(INDEXES)
        yield conn
        conn.commit()
    finally:
        conn.close()


def _migrate(conn: sqlite3.Connection) -> None:
    """Add columns introduced after a database was first created.

    A research tool with one user does not need a migration framework, but it does
    need to not crash on a database written by an earlier version.
    """
    have = {row["name"] for row in conn.execute("PRAGMA table_info(divergence_finding)")}
    if "finding_key" not in have:
        conn.execute(
            "ALTER TABLE divergence_finding ADD COLUMN finding_key TEXT NOT NULL DEFAULT ''"
        )
    if "excerpt" not in have:
        conn.execute("ALTER TABLE divergence_finding ADD COLUMN excerpt TEXT NOT NULL DEFAULT ''")
    runs = {row["name"] for row in conn.execute("PRAGMA table_info(divergence_run)")}
    if "archive_sha256" not in runs:
        conn.execute(
            "ALTER TABLE divergence_run ADD COLUMN archive_sha256 TEXT NOT NULL DEFAULT ''"
        )
    if "corpus_version" not in runs:
        conn.execute(
            "ALTER TABLE divergence_run ADD COLUMN corpus_version TEXT NOT NULL DEFAULT ''"
        )
    if "basis" not in runs:
        conn.execute("ALTER TABLE divergence_run ADD COLUMN basis TEXT NOT NULL DEFAULT 'git'")
    _widen_run_uniqueness(conn)
    deltas = {row["name"] for row in conn.execute("PRAGMA table_info(patch_delta)")}
    if deltas and "provenance" not in deltas:
        conn.execute("ALTER TABLE patch_delta ADD COLUMN provenance TEXT NOT NULL DEFAULT '{}'")


def _widen_run_uniqueness(conn: sqlite3.Connection) -> None:
    """Rebuild divergence_run when it still carries the pre-basis UNIQUE key.

    The original key was (package, ref, archive), which let a T1a run collide
    with the T1b run of the same tarball and delete it. SQLite cannot alter a
    UNIQUE constraint in place, so the table is rebuilt - and existing rows get a
    basis inferred from `git_file_count`, which is zero exactly when the run had
    no git side.
    """
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='divergence_run'"
    ).fetchone()
    # The column may already exist from an ADD COLUMN; what matters is whether it
    # is part of the uniqueness key.
    if row is None or "archive, basis)" in (row["sql"] or "").replace("\n", " "):
        return

    conn.execute("PRAGMA foreign_keys = OFF")
    conn.executescript(
        """
        CREATE TABLE divergence_run_new (
            id                 INTEGER PRIMARY KEY,
            recorded_at        TEXT NOT NULL,
            package            TEXT NOT NULL,
            ref                TEXT NOT NULL,
            archive            TEXT NOT NULL,
            archive_sha256     TEXT NOT NULL DEFAULT '',
            corpus_version     TEXT NOT NULL DEFAULT '',
            basis              TEXT NOT NULL DEFAULT 'git',
            git_file_count     INTEGER NOT NULL,
            archive_file_count INTEGER NOT NULL,
            signal_count       INTEGER NOT NULL,
            UNIQUE (package, ref, archive, basis)
        );
        INSERT OR IGNORE INTO divergence_run_new
            (id, recorded_at, package, ref, archive, archive_sha256, corpus_version,
             basis, git_file_count, archive_file_count, signal_count)
        SELECT id, recorded_at, package, ref, archive, archive_sha256, corpus_version,
               CASE WHEN git_file_count = 0 THEN 'corpus' ELSE 'git' END,
               git_file_count, archive_file_count, signal_count
        FROM divergence_run;
        DROP TABLE divergence_run;
        ALTER TABLE divergence_run_new RENAME TO divergence_run;
        """
    )
    conn.execute("PRAGMA foreign_keys = ON")


def last_scan_state(
    conn: sqlite3.Connection, package: str, basis: str = "corpus"
) -> tuple[str, str]:
    """(archive digest, corpus version) this package was last scanned at.

    Both halves are needed to decide whether a re-scan can be skipped. A tarball
    is immutable, so an unchanged digest means unchanged *input* - but the
    *answer* also depends on the corpus, and widening the corpus reclassifies
    files that did not move. Skipping on the digest alone left three coreutils
    macros stored as CRITICAL after the fix that cleared them, because their
    tarball had not changed and so they were never re-examined.
    """
    row = conn.execute(
        """SELECT archive_sha256, corpus_version FROM divergence_run
           WHERE package=? AND basis=? AND archive_sha256<>''
           ORDER BY id DESC LIMIT 1""",
        (package, basis),
    ).fetchone()
    return (row["archive_sha256"], row["corpus_version"]) if row else ("", "")


def record_divergence(
    conn: sqlite3.Connection,
    report: DivergenceReport,
    *,
    archive_sha256: str = "",
    corpus_version: str = "",
) -> int:
    """Store a run and its findings, replacing any earlier run of the same triple."""
    now = datetime.now(UTC).isoformat()
    # Only the same basis is replaced. T1a and T1b answer different questions and
    # must coexist: neither dominates, and a file either of them flags has to
    # surface.
    conn.execute(
        "DELETE FROM divergence_run WHERE package=? AND ref=? AND archive=? AND basis=?",
        (report.package, report.ref, report.archive, report.basis),
    )
    cur = conn.execute(
        """INSERT INTO divergence_run
           (recorded_at, package, ref, archive, archive_sha256, corpus_version, basis,
            git_file_count, archive_file_count, signal_count)
           VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (
            now,
            report.package,
            report.ref,
            report.archive,
            archive_sha256,
            corpus_version,
            report.basis,
            report.git_file_count,
            report.archive_file_count,
            report.signal_count,
        ),
    )
    run_id = int(cur.lastrowid or 0)
    conn.executemany(
        """INSERT INTO divergence_finding
           (run_id, finding_key, kind, severity, path, detail, evidence, excerpt)
           VALUES (?,?,?,?,?,?,?,?)""",
        [
            (
                run_id,
                f.key(report.package),
                f.kind,
                f.severity,
                f.path,
                f.detail,
                json.dumps(f.evidence, sort_keys=True),
                json.dumps(f.excerpt),
            )
            for f in report.findings
        ],
    )
    return run_id


def resolve_finding(conn: sqlite3.Connection, finding_key: str) -> tuple[str, str, str] | None:
    """(package, path, kind) for a key seen in any recorded run.

    Lets `osschain triage` take just the key printed in the report, rather than
    making the reviewer restate what the tool already knows.
    """
    row = conn.execute(
        """SELECT r.package, f.path, f.kind
           FROM divergence_finding f JOIN divergence_run r ON r.id = f.run_id
           WHERE f.finding_key = ? ORDER BY r.recorded_at DESC LIMIT 1""",
        (finding_key,),
    ).fetchone()
    return (row["package"], row["path"], row["kind"]) if row else None


@dataclass(frozen=True)
class TriageRecord:
    finding_key: str
    package: str
    path: str
    kind: str
    state: str
    reason: str
    recorded_at: str


def set_triage(
    conn: sqlite3.Connection,
    finding_key: str,
    *,
    package: str,
    path: str,
    kind: str,
    state: str,
    reason: str = "",
) -> None:
    """Record or update a reviewer's conclusion about one finding."""
    if state not in (OPEN, *SETTLED_STATES):
        raise ValueError(f"unknown triage state: {state}")
    conn.execute(
        """INSERT INTO finding_triage
           (finding_key, package, path, kind, state, reason, recorded_at)
           VALUES (?,?,?,?,?,?,?)
           ON CONFLICT(finding_key) DO UPDATE SET
             state=excluded.state, reason=excluded.reason, recorded_at=excluded.recorded_at""",
        (finding_key, package, path, kind, state, reason, datetime.now(UTC).isoformat()),
    )


def clear_triage(conn: sqlite3.Connection, finding_key: str) -> int:
    cur = conn.execute("DELETE FROM finding_triage WHERE finding_key=?", (finding_key,))
    return cur.rowcount


def load_triage(conn: sqlite3.Connection, package: str | None = None) -> dict[str, TriageRecord]:
    sql = "SELECT * FROM finding_triage"
    args: tuple[str, ...] = ()
    if package:
        sql += " WHERE package=?"
        args = (package,)
    return {
        row["finding_key"]: TriageRecord(
            row["finding_key"],
            row["package"],
            row["path"],
            row["kind"],
            row["state"],
            row["reason"],
            row["recorded_at"],
        )
        for row in conn.execute(sql, args)
    }


def settled_keys(conn: sqlite3.Connection, package: str | None = None) -> set[str]:
    """Keys a reviewer has already dealt with, and which should stay off the queue."""
    return {key for key, rec in load_triage(conn, package).items() if rec.state in SETTLED_STATES}


@dataclass(frozen=True)
class PopulationEntry:
    source: str
    suite: str
    ring: str
    basis: str
    upstream_url: str = ""
    upstream_version: str = ""
    commits: int = 0
    authors: int = 0
    bus_factor: int = 0
    top1_share: float = 0.0
    last_commit_iso: str = ""


def save_population(
    conn: sqlite3.Connection, entries: Iterable[PopulationEntry], *, suite: str
) -> int:
    """Replace the stored population for one suite.

    Replaced wholesale rather than merged: the trust graph is a property of a
    suite at a point in time, so a package that no longer qualifies should leave.
    """
    now = datetime.now(UTC).isoformat()
    conn.execute("DELETE FROM population WHERE suite=?", (suite,))
    rows = [
        (
            e.source,
            e.suite,
            e.ring,
            e.basis,
            e.upstream_url,
            e.upstream_version,
            e.commits,
            e.authors,
            e.bus_factor,
            e.top1_share,
            e.last_commit_iso,
            now,
        )
        for e in entries
    ]
    conn.executemany(
        """INSERT INTO population
           (source, suite, ring, basis, upstream_url, upstream_version,
            commits, authors, bus_factor, top1_share, last_commit_iso, recorded_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        rows,
    )
    return len(rows)


def load_population(conn: sqlite3.Connection, suite: str | None = None) -> list[PopulationEntry]:
    sql = "SELECT * FROM population"
    args: tuple[str, ...] = ()
    if suite:
        sql += " WHERE suite=?"
        args = (suite,)
    sql += " ORDER BY ring, source"
    return [
        PopulationEntry(
            r["source"],
            r["suite"],
            r["ring"],
            r["basis"],
            r["upstream_url"],
            r["upstream_version"],
            r["commits"],
            r["authors"],
            r["bus_factor"],
            r["top1_share"],
            r["last_commit_iso"],
        )
        for r in conn.execute(sql, args)
    ]


@dataclass
class StoredFinding:
    """One finding as last recorded, enough to review it without re-scanning.

    Mutable on purpose: a reader updates ``triage_state`` in place after writing
    the decision, so the view reflects it without a reload.
    """

    package: str
    finding_key: str
    kind: str
    severity: str
    path: str
    detail: str
    evidence: dict[str, object]
    excerpt: list[str]
    triage_state: str = OPEN
    triage_reason: str = ""
    #: Which check(s) reported it. Both agreeing is stronger than either alone.
    bases: tuple[str, ...] = ()


def latest_findings(
    conn: sqlite3.Connection, packages: Iterable[str] | None = None
) -> list[StoredFinding]:
    """Findings from each package's most recent run, with triage state attached."""
    # The latest run of *each basis*, not the latest run overall. T1a sees
    # archive-only files of any kind and content mismatches; T1b reaches native
    # and unresolvable-upstream packages that T1a cannot. Taking only the most
    # recent run let a single manual `divergence` erase everything a sweep had
    # found - and once showed the queue a backdoor in a release that does not
    # contain one, because a manual re-test of the 5.6.1 tarball outranked the
    # sweep's scan of what Ubuntu actually ships.
    sql = """
        SELECT r.package, r.basis, f.finding_key, f.kind, f.severity, f.path, f.detail,
               f.evidence, f.excerpt
        FROM divergence_finding f
        JOIN divergence_run r ON r.id = f.run_id
        WHERE r.id IN (SELECT MAX(id) FROM divergence_run GROUP BY package, basis)
    """
    args: list[object] = []
    if packages is not None:
        names = list(packages)
        if not names:
            return []
        sql += f" AND r.package IN ({','.join('?' * len(names))})"
        args.extend(names)
    triage = load_triage(conn)
    merged: dict[str, StoredFinding] = {}
    for row in conn.execute(sql, args):
        key = row["finding_key"]
        record = triage.get(key)
        found = StoredFinding(
            package=row["package"],
            finding_key=key,
            kind=row["kind"],
            severity=row["severity"],
            path=row["path"],
            detail=row["detail"],
            evidence=json.loads(row["evidence"] or "{}"),
            excerpt=json.loads(row["excerpt"] or "[]"),
            triage_state=record.state if record else OPEN,
            triage_reason=record.reason if record else "",
            bases=(row["basis"],),
        )
        existing = merged.get(key)
        if existing is None:
            merged[key] = found
            continue
        # The same file flagged by both checks: keep the sharper verdict and
        # record that they agree.
        keep = max((existing, found), key=lambda f: _SEVERITY_RANK.get(f.severity, 0))
        keep.bases = tuple(sorted(set(existing.bases) | set(found.bases)))
        merged[key] = keep
    return list(merged.values())


#: Higher is more urgent, for choosing between two reports of the same file.
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def previous_finding_keys(
    conn: sqlite3.Connection, package: str, *, before_run_id: int | None = None
) -> set[str]:
    """Finding keys from the most recent earlier run of a package.

    What makes a sweep a queue rather than a report: the reviewer needs to know
    what appeared *since last time*, not merely what is open.
    """
    sql = """SELECT id FROM divergence_run WHERE package=?"""
    args: list[object] = [package]
    if before_run_id is not None:
        sql += " AND id < ?"
        args.append(before_run_id)
    sql += " ORDER BY id DESC LIMIT 1"
    row = conn.execute(sql, args).fetchone()
    if row is None:
        return set()
    return {
        r["finding_key"]
        for r in conn.execute(
            "SELECT finding_key FROM divergence_finding WHERE run_id=? AND finding_key<>''",
            (row["id"],),
        )
    }


def purge_older_than(conn: sqlite3.Connection, cutoff: datetime) -> int:
    """Delete every run recorded before ``cutoff``. Findings cascade.

    This is the retention/deletion path required by the project's GDPR posture.

    Triage records are deliberately left alone: they are the reviewer's own
    conclusions about artifacts, and purging them would re-present every settled
    finding on the next run. Use :func:`clear_triage` to drop one explicitly.
    """
    cur = conn.execute("DELETE FROM divergence_run WHERE recorded_at < ?", (cutoff.isoformat(),))
    # Audit results quote patch text; deltas are sizes, but both are products of
    # a run and age out with it. patch_state is a baseline and is kept.
    conn.execute("DELETE FROM patch_audit WHERE recorded_at < ?", (cutoff.isoformat(),))
    conn.execute("DELETE FROM patch_delta WHERE recorded_at < ?", (cutoff.isoformat(),))
    return cur.rowcount


# --------------------------------------------------------------------------
# Model C: patch-series revision delta
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class PatchState:
    suite: str
    package: str
    version: str
    debian_tar: str
    debian_sha256: str


def load_patch_state(conn: sqlite3.Connection, suite: str) -> dict[str, PatchState]:
    return {
        r["package"]: PatchState(
            r["suite"], r["package"], r["version"], r["debian_tar"], r["debian_sha256"]
        )
        for r in conn.execute("SELECT * FROM patch_state WHERE suite=?", (suite,))
    }


def save_patch_state(conn: sqlite3.Connection, state: PatchState) -> None:
    conn.execute(
        """INSERT INTO patch_state (suite, package, version, debian_tar, debian_sha256, recorded_at)
           VALUES (?,?,?,?,?,?)
           ON CONFLICT(suite, package) DO UPDATE SET
             version=excluded.version, debian_tar=excluded.debian_tar,
             debian_sha256=excluded.debian_sha256, recorded_at=excluded.recorded_at""",
        (
            state.suite,
            state.package,
            state.version,
            state.debian_tar,
            state.debian_sha256,
            datetime.now(UTC).isoformat(),
        ),
    )


@dataclass(frozen=True)
class DeltaRecord:
    id: int
    recorded_at: str
    suite: str
    package: str
    prev_version: str
    cur_version: str
    prev_tar: str
    cur_tar: str
    prev_sha256: str
    cur_sha256: str
    revision_only: bool
    new_code_lines: int
    new_code_files: tuple[str, ...]
    top_paths: tuple[tuple[str, int], ...]
    cumulative_lines: int
    triggers: tuple[str, ...]
    reported_at: str
    provenance: dict[str, object] = field(default_factory=dict)


def _delta_record(r: sqlite3.Row) -> DeltaRecord:
    return DeltaRecord(
        id=r["id"],
        recorded_at=r["recorded_at"],
        suite=r["suite"],
        package=r["package"],
        prev_version=r["prev_version"],
        cur_version=r["cur_version"],
        prev_tar=r["prev_tar"],
        cur_tar=r["cur_tar"],
        prev_sha256=r["prev_sha256"],
        cur_sha256=r["cur_sha256"],
        revision_only=bool(r["revision_only"]),
        new_code_lines=r["new_code_lines"],
        new_code_files=tuple(json.loads(r["new_code_files"])),
        top_paths=tuple((p, n) for p, n in json.loads(r["top_paths"])),
        cumulative_lines=r["cumulative_lines"],
        triggers=tuple(json.loads(r["triggers"])),
        reported_at=r["reported_at"],
        provenance=json.loads(r["provenance"] or "{}"),
    )


def record_patch_delta(
    conn: sqlite3.Connection,
    *,
    suite: str,
    package: str,
    prev: PatchState,
    cur: PatchState,
    revision_only: bool,
    new_code_lines: int,
    new_code_files: Iterable[str],
    top_paths: Iterable[tuple[str, int]],
    cumulative_lines: int,
    triggers: Iterable[str],
) -> int:
    """Store one measured pair. Re-measuring the same digests is a no-op."""
    cur_ = conn.execute(
        """INSERT OR IGNORE INTO patch_delta
           (recorded_at, suite, package, prev_version, cur_version, prev_tar, cur_tar,
            prev_sha256, cur_sha256, revision_only, new_code_lines, new_code_files,
            top_paths, cumulative_lines, triggers)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            datetime.now(UTC).isoformat(),
            suite,
            package,
            prev.version,
            cur.version,
            prev.debian_tar,
            cur.debian_tar,
            prev.debian_sha256,
            cur.debian_sha256,
            int(revision_only),
            new_code_lines,
            json.dumps(list(new_code_files)),
            json.dumps([list(t) for t in top_paths]),
            cumulative_lines,
            json.dumps(list(triggers)),
        ),
    )
    return int(cur_.lastrowid or 0)


def cumulative_lines(conn: sqlite3.Connection, suite: str, package: str, since: datetime) -> int:
    """New code lines a package's series gained in pairs recorded since ``since``."""
    row = conn.execute(
        """SELECT COALESCE(SUM(new_code_lines), 0) AS n FROM patch_delta
           WHERE suite=? AND package=? AND recorded_at >= ?""",
        (suite, package, since.isoformat()),
    ).fetchone()
    return int(row["n"])


def load_deltas(
    conn: sqlite3.Connection,
    *,
    suite: str | None = None,
    since: datetime | None = None,
    candidates_only: bool = False,
    unreported_only: bool = False,
) -> list[DeltaRecord]:
    sql = "SELECT * FROM patch_delta WHERE 1=1"
    args: list[object] = []
    if suite:
        sql += " AND suite=?"
        args.append(suite)
    if since:
        sql += " AND recorded_at >= ?"
        args.append(since.isoformat())
    if candidates_only:
        sql += " AND triggers <> '[]'"
    if unreported_only:
        sql += " AND reported_at = ''"
    sql += " ORDER BY new_code_lines DESC, id"
    return [_delta_record(r) for r in conn.execute(sql, args)]


def set_delta_provenance(conn: sqlite3.Connection, delta_id: int, value: dict[str, object]) -> None:
    conn.execute(
        "UPDATE patch_delta SET provenance=? WHERE id=?",
        (json.dumps(value, sort_keys=True), delta_id),
    )


def settle_candidate(
    conn: sqlite3.Connection,
    delta: DeltaRecord,
    *,
    state: str,
    reason: str = "",
) -> None:
    """Record what a reviewer concluded about a candidate pair; OPEN reopens it."""
    if state == OPEN:
        conn.execute(
            "DELETE FROM patch_triage WHERE prev_sha256=? AND cur_sha256=?",
            (delta.prev_sha256, delta.cur_sha256),
        )
        return
    if state not in SETTLED_STATES:
        raise ValueError(f"unknown triage state: {state}")
    conn.execute(
        """INSERT INTO patch_triage (prev_sha256, cur_sha256, package, state, reason, recorded_at)
           VALUES (?,?,?,?,?,?)
           ON CONFLICT(prev_sha256, cur_sha256) DO UPDATE SET
             state=excluded.state, reason=excluded.reason, recorded_at=excluded.recorded_at""",
        (
            delta.prev_sha256,
            delta.cur_sha256,
            delta.package,
            state,
            reason,
            datetime.now(UTC).isoformat(),
        ),
    )


def candidate_triage(conn: sqlite3.Connection) -> dict[tuple[str, str], tuple[str, str]]:
    """(prev, cur digest) -> (state, reason) for every settled candidate."""
    return {
        (r["prev_sha256"], r["cur_sha256"]): (r["state"], r["reason"])
        for r in conn.execute("SELECT * FROM patch_triage")
    }


def mark_deltas_reported(conn: sqlite3.Connection, ids: Iterable[int]) -> None:
    now = datetime.now(UTC).isoformat()
    conn.executemany("UPDATE patch_delta SET reported_at=? WHERE id=?", [(now, i) for i in ids])


@dataclass(frozen=True)
class AuditRecord:
    prev_sha256: str
    cur_sha256: str
    package: str
    prev_version: str
    cur_version: str
    status: str
    requires_review: bool | None
    anomaly_score: int | None
    model: str
    result: dict[str, object]
    recorded_at: str
    reported_at: str


AUDITED = "audited"
OVER_BUDGET = "over_budget"
AUDIT_FAILED = "failed"


def record_audit(
    conn: sqlite3.Connection,
    delta: DeltaRecord,
    *,
    status: str,
    requires_review: bool | None = None,
    anomaly_score: int | None = None,
    model: str = "",
    result: dict[str, object] | None = None,
) -> None:
    """Attach an audit annotation to a pair. A failed attempt may be retried."""
    if status not in (AUDITED, OVER_BUDGET, AUDIT_FAILED):
        raise ValueError(f"unknown audit status: {status}")
    conn.execute(
        """INSERT INTO patch_audit
           (prev_sha256, cur_sha256, package, prev_version, cur_version, status,
            requires_review, anomaly_score, model, result, recorded_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(prev_sha256, cur_sha256) DO UPDATE SET
             status=excluded.status, requires_review=excluded.requires_review,
             anomaly_score=excluded.anomaly_score, model=excluded.model,
             result=excluded.result, recorded_at=excluded.recorded_at, reported_at=''""",
        (
            delta.prev_sha256,
            delta.cur_sha256,
            delta.package,
            delta.prev_version,
            delta.cur_version,
            status,
            None if requires_review is None else int(requires_review),
            anomaly_score,
            model,
            json.dumps(result or {}, sort_keys=True),
            datetime.now(UTC).isoformat(),
        ),
    )


def load_audits(conn: sqlite3.Connection, *, unreported_only: bool = False) -> list[AuditRecord]:
    sql = "SELECT * FROM patch_audit"
    if unreported_only:
        sql += " WHERE reported_at = ''"
    sql += " ORDER BY COALESCE(anomaly_score, 99) DESC, package"
    return [
        AuditRecord(
            r["prev_sha256"],
            r["cur_sha256"],
            r["package"],
            r["prev_version"],
            r["cur_version"],
            r["status"],
            None if r["requires_review"] is None else bool(r["requires_review"]),
            r["anomaly_score"],
            r["model"],
            json.loads(r["result"] or "{}"),
            r["recorded_at"],
            r["reported_at"],
        )
        for r in conn.execute(sql)
    ]


def audit_keys(conn: sqlite3.Connection, *, include_failed: bool = False) -> set[tuple[str, str]]:
    """Digest pairs already annotated. Failed attempts are retried unless asked."""
    sql = "SELECT prev_sha256, cur_sha256, status FROM patch_audit"
    return {
        (r["prev_sha256"], r["cur_sha256"])
        for r in conn.execute(sql)
        if include_failed or r["status"] != AUDIT_FAILED
    }


def mark_audits_reported(conn: sqlite3.Connection, keys: Iterable[tuple[str, str]]) -> None:
    now = datetime.now(UTC).isoformat()
    conn.executemany(
        "UPDATE patch_audit SET reported_at=? WHERE prev_sha256=? AND cur_sha256=?",
        [(now, a, b) for a, b in keys],
    )
