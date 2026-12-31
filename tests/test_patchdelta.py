"""Model C: patch-series revision delta, the daily job, the audit, the report.

Offline throughout. The anacron revisions are the real `.debian.tar.xz` files
from the archive, shipped in a password-protected zip for the same reason as the
xz sample (see conftest). Nothing in them is built or executed - the tests read
the patch text and count lines.
"""

from __future__ import annotations

import hashlib
import io
import shutil
import tarfile
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from conftest import FIXTURES, SAMPLE_PASSWORD

from osschain import jobs
from osschain.analyze import auditdoc, patchdelta
from osschain.collect import ubuntu
from osschain.paths import cache_dir
from osschain.report import telegram
from osschain.store import db


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Provenance fetches citations over HTTP; no test may reach the network."""

    def refuse(*_a, **_k):
        raise AssertionError("network access in an offline test")

    monkeypatch.setattr(httpx, "get", refuse)
    monkeypatch.setattr(httpx, "stream", refuse)


@pytest.fixture
def anacron(tmp_path) -> dict[str, Path]:
    out: dict[str, Path] = {}
    with zipfile.ZipFile(FIXTURES / "anacron-debian.zip") as archive:
        archive.setpassword(SAMPLE_PASSWORD)
        for version in ("2.3-45", "2.3-46"):
            name = f"anacron_{version}.debian.tar.xz"
            path = tmp_path / name
            path.write_bytes(archive.read(name))
            out[version] = path
    return out


def _series(path: Path) -> patchdelta.PatchProfile:
    return patchdelta.profile(ubuntu.read_debian_patches(path))


# --------------------------------------------------------------------------
# the metric
# --------------------------------------------------------------------------


def test_anacron_backdoor_revision_is_a_candidate(anacron):
    """The regression fixture: what 2.3-46 looked like against 2.3-45."""
    measured = patchdelta.delta(_series(anacron["2.3-45"]), _series(anacron["2.3-46"]))

    assert measured.new_code_lines == 1456
    assert len(measured.new_code_files) == 4
    assert patchdelta.is_revision_only("2.3-45", "2.3-46")
    fired = patchdelta.triggers(measured, revision_only=True, cumulative_lines=1456)
    assert fired == (patchdelta.LINES, patchdelta.NEW_FILE_IN_REVISION)


def test_the_same_revision_measured_against_itself_is_empty(anacron):
    measured = patchdelta.delta(_series(anacron["2.3-46"]), _series(anacron["2.3-46"]))
    assert measured.new_code_lines == 0
    assert measured.new_code_files == ()


def _patch(path: str, lines: list[str], *, prefix: str = "a/", new: bool = False) -> bytes:
    source = "/dev/null" if new else f"{prefix}{path}"
    target = f"{'b/' if prefix == 'a/' else prefix}{path}"
    body = "\n".join(f"+{line}" for line in lines)
    return f"--- {source}\n+++ {target}\n@@ -0,0 +1,{len(lines)} @@\n{body}\n".encode()


def test_a_refresh_that_changes_the_path_prefix_adds_nothing():
    lines = [f"int x{i} = {i};" for i in range(400)]
    old = patchdelta.profile({"fix.patch": _patch("src/main.c", lines)})
    new = patchdelta.profile({"fix.patch": _patch("src/main.c", lines, prefix="anacron-2.3/")})
    assert patchdelta.delta(old, new).new_code_lines == 0


def test_moving_lines_between_patches_in_one_file_adds_nothing():
    lines = [f"call_{i}();" for i in range(400)]
    old = patchdelta.profile({"one.patch": _patch("src/main.c", lines)})
    new = patchdelta.profile(
        {
            "one.patch": _patch("src/main.c", lines[:200]),
            "two.patch": _patch("src/main.c", lines[200:]),
        }
    )
    assert patchdelta.delta(old, new).new_code_lines == 0


def test_documentation_growth_is_not_code_growth():
    old = patchdelta.profile({})
    new = patchdelta.profile({"doc.patch": _patch("doc/manual.html", ["<p>x</p>"] * 900)})
    assert patchdelta.delta(old, new).new_code_lines == 0


def test_a_new_code_file_fires_only_on_a_revision_only_pair():
    old = patchdelta.profile({})
    new = patchdelta.profile({"add.patch": _patch("src/extra.c", ["int y;"], new=True)})
    measured = patchdelta.delta(old, new)

    assert measured.new_code_files == ("src/extra.c",)
    assert patchdelta.triggers(measured, revision_only=True, cumulative_lines=1) == (
        patchdelta.NEW_FILE_IN_REVISION,
    )
    # A new upstream release legitimately brings new files with its patches.
    assert patchdelta.triggers(measured, revision_only=False, cumulative_lines=1) == ()


def test_small_uploads_that_add_up_fire_the_cumulative_trigger():
    small = patchdelta.Delta(new_code_lines=120, new_code_files=(), top_paths=())
    assert patchdelta.triggers(small, revision_only=True, cumulative_lines=120) == ()
    assert patchdelta.triggers(small, revision_only=True, cumulative_lines=360) == (
        patchdelta.CUMULATIVE,
    )
    # A pair that adds nothing does not inherit earlier growth.
    empty = patchdelta.Delta(new_code_lines=0, new_code_files=(), top_paths=())
    assert patchdelta.triggers(empty, revision_only=True, cumulative_lines=900) == ()


# --------------------------------------------------------------------------
# the daily job
# --------------------------------------------------------------------------


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _src(version: str, tar: Path) -> ubuntu.SourcePackage:
    return ubuntu.SourcePackage(
        name="anacron",
        version=version,
        format="3.0 (quilt)",
        directory="pool/main/a/anacron",
        files=((tar.name, tar.stat().st_size, _sha(tar)),),
    )


def _serve(monkeypatch, src: ubuntu.SourcePackage, tar: Path) -> None:
    """Stand in for the archive: one monitored package, its tarball in the pool."""
    monkeypatch.setattr(jobs, "monitored_sources", lambda *a, **k: [src])

    def fetch(source, **_kw):
        dest = cache_dir("debian-tar") / tar.name
        shutil.copy(tar, dest)
        return dest

    monkeypatch.setattr(ubuntu, "fetch_debian_tarball", fetch)


def test_daily_job_baselines_then_measures_the_next_revision(monkeypatch, anacron):
    _serve(monkeypatch, _src("2.3-45", anacron["2.3-45"]), anacron["2.3-45"])
    first = jobs.run_delta(suite="sid", out=lambda _s: None)
    assert (first.baselined, len(first.measured)) == (1, 0)

    again = jobs.run_delta(suite="sid", out=lambda _s: None)
    assert (again.unchanged, len(again.measured)) == (1, 0)

    _serve(monkeypatch, _src("2.3-46", anacron["2.3-46"]), anacron["2.3-46"])
    second = jobs.run_delta(suite="sid", out=lambda _s: None)
    assert len(second.measured) == 1
    record = second.measured[0]
    assert (record.prev_version, record.cur_version) == ("2.3-45", "2.3-46")
    assert record.new_code_lines == 1456
    assert record.triggers == (patchdelta.LINES, patchdelta.NEW_FILE_IN_REVISION)

    with db.connect() as conn:
        pending = db.load_deltas(conn, suite="sid", candidates_only=True, unreported_only=True)
        assert [d.id for d in pending] == [record.id]
        db.mark_deltas_reported(conn, [record.id])
        assert db.load_deltas(conn, suite="sid", candidates_only=True, unreported_only=True) == []


def test_a_cache_holding_other_bytes_is_not_measured(monkeypatch, anacron):
    src = _src("2.3-46", anacron["2.3-46"])
    _serve(monkeypatch, src, anacron["2.3-45"])  # the pool returns the wrong file
    summary = jobs.run_delta(suite="sid", out=lambda _s: None)
    assert summary.baselined == 0
    assert summary.skipped == {"digest mismatch against the index": 1}


def test_suites_are_tracked_separately(monkeypatch, anacron):
    _serve(monkeypatch, _src("2.3-45", anacron["2.3-45"]), anacron["2.3-45"])
    jobs.run_delta(suite="sid", out=lambda _s: None)
    other = jobs.run_delta(suite="forky", out=lambda _s: None)
    assert other.baselined == 1  # forky has its own baseline, not sid's


def test_purge_keeps_the_baseline(monkeypatch, anacron):
    _serve(monkeypatch, _src("2.3-45", anacron["2.3-45"]), anacron["2.3-45"])
    jobs.run_delta(suite="sid", out=lambda _s: None)
    with db.connect() as conn:
        db.purge_older_than(conn, datetime.now(UTC) + timedelta(days=1))
        assert "anacron" in db.load_patch_state(conn, "sid")


# --------------------------------------------------------------------------
# the audit
# --------------------------------------------------------------------------


def _measured_candidate(monkeypatch, anacron) -> db.DeltaRecord:
    _serve(monkeypatch, _src("2.3-45", anacron["2.3-45"]), anacron["2.3-45"])
    jobs.run_delta(suite="sid", out=lambda _s: None)
    _serve(monkeypatch, _src("2.3-46", anacron["2.3-46"]), anacron["2.3-46"])
    return jobs.run_delta(suite="sid", out=lambda _s: None).measured[0]


def test_an_audit_cannot_clear_a_candidate(monkeypatch, anacron):
    """A low score is an annotation; the candidate stays on the list."""
    record = _measured_candidate(monkeypatch, anacron)
    documents: list[str] = []

    def lenient(document: str) -> dict[str, object]:
        documents.append(document)
        return {"requires_review": False, "anomaly_score": 0, "summary": "routine"}

    summary = jobs.run_audit(ask=lenient, out=lambda _s: None)
    assert len(summary.audited) == 1

    with db.connect() as conn:
        assert [d.id for d in db.load_deltas(conn, candidates_only=True)] == [record.id]
        (audit,) = db.load_audits(conn)
        assert (audit.status, audit.anomaly_score) == (db.AUDITED, 0)

    # Audited once per digest pair: a second run asks nothing.
    assert jobs.run_audit(ask=lenient, out=lambda _s: None).audited == []
    assert len(documents) == 1
    assert "++" in documents[0] and "anacron" in documents[0]


def test_a_failed_audit_is_retried(monkeypatch, anacron):
    _measured_candidate(monkeypatch, anacron)

    def broken(_doc: str) -> dict[str, object]:
        raise jobs.AuditError("claude exited 1")

    assert len(jobs.run_audit(ask=broken, out=lambda _s: None).failed) == 1
    retried = jobs.run_audit(
        ask=lambda _d: {"requires_review": True, "anomaly_score": 9}, out=lambda _s: None
    )
    assert len(retried.audited) == 1


def test_an_oversized_document_is_left_for_a_human(monkeypatch, anacron):
    _measured_candidate(monkeypatch, anacron)
    monkeypatch.setattr(auditdoc, "LINE_BUDGET", 10)
    summary = jobs.run_audit(
        ask=lambda _d: pytest.fail("an over-budget document must not be sent"),
        out=lambda _s: None,
    )
    assert len(summary.over_budget) == 1


@pytest.mark.parametrize(
    ("stdout", "ok"),
    [
        ('{"result": "{\\"requires_review\\": true, \\"anomaly_score\\": 14}"}', True),
        ('{"result": "Here: {\\"requires_review\\": false, \\"anomaly_score\\": 2} done"}', True),
        ('{"result": "no json here"}', False),
        ('{"result": "{\\"anomaly_score\\": 3}"}', False),
        ('{"is_error": true, "result": "rate limited"}', False),
        ("not json", False),
    ],
)
def test_answer_parsing(stdout, ok):
    if ok:
        answer = jobs._parse_answer(stdout)
        assert 0 <= answer["anomaly_score"] <= 10
    else:
        with pytest.raises(jobs.AuditError):
            jobs._parse_answer(stdout)


def test_audit_document_carries_no_names_or_emails(tmp_path):
    def tar(path: Path, files: dict[str, str]) -> Path:
        with tarfile.open(path, "w:xz") as tf:
            for name, text in files.items():
                data = text.encode()
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        return path

    changelog = (
        "pkg (1.0-2) unstable; urgency=medium\n\n  [ Jane Example ]\n  * Fix.\n\n"
        " -- Jane Example <jane@example.org>  Mon, 01 Jan 2026 00:00:00 +0000\n"
    )
    patch = (
        "From: Jane Example <jane@example.org>\nSigned-off-by: Jane Example <jane@example.org>\n"
        "--- a/x.c\n+++ b/x.c\n@@ -0,0 +1 @@\n+int x; /* mail jane@example.org */\n"
    )
    old = tar(tmp_path / "old.tar.xz", {"debian/control": "Maintainer: A <a@example.org>\n"})
    new = tar(
        tmp_path / "new.tar.xz",
        {
            "debian/changelog": changelog,
            "debian/control": "Maintainer: Jane Example <jane@example.org>\n",
            "debian/patches/fix.patch": patch,
        },
    )
    document = auditdoc.build_document("pkg", "1.0-1", "1.0-2", old, new)

    assert "Jane" not in document and "example.org" not in document
    assert "+int x;" in document.replace("++int", "+int")


# --------------------------------------------------------------------------
# the report
# --------------------------------------------------------------------------


def test_report_carries_sizes_not_content_or_verdicts(monkeypatch, anacron):
    record = _measured_candidate(monkeypatch, anacron)
    summary = jobs.DeltaSummary("sid", monitored=1, measured=[record])
    text = jobs.format_delta_report(summary, [record], [record])

    assert "anacron 2.3-45 -> 2.3-46" in text and "+1456 code lines" in text
    assert "rank 1 of 1" in text
    for word in ("malicious", "attacker", "suspect", "backdoor", "bad_actor", "@"):
        assert word not in text.lower()

    audit = jobs.format_audit_report(
        jobs.AuditSummary(audited=[(record, {"requires_review": True, "anomaly_score": 10})]),
        [record],
    )
    assert "anomaly_score 10/10, requires_review" in audit
    for word in ("malicious", "attacker", "suspect", "backdoor"):
        assert word not in audit.lower()


def test_a_telegram_failure_never_quotes_the_token(monkeypatch):
    token = "123456:SECRET-token-value"
    monkeypatch.setenv("TELEGRAM_TOKEN", token)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "1")

    def down(url, **_kw):
        raise httpx.ConnectError(f"cannot reach {url}")

    monkeypatch.setattr(httpx, "post", down)
    with pytest.raises(telegram.NotifyError) as caught:
        telegram.send("x")
    assert token not in str(caught.value)
    assert caught.value.__cause__ is None and caught.value.__suppress_context__


def test_a_refusal_never_quotes_the_token(monkeypatch):
    token = "123456:SECRET-token-value"
    monkeypatch.setenv("TELEGRAM_TOKEN", token)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "1")

    class Refused:
        status_code = 401

        def json(self):
            return {"ok": False, "description": f"Unauthorized bot{token}"}

    monkeypatch.setattr(httpx, "post", lambda *a, **k: Refused())
    with pytest.raises(telegram.NotifyError) as caught:
        telegram.send("x")
    assert token not in str(caught.value)


def test_unconfigured_telegram_is_refused_up_front(monkeypatch):
    monkeypatch.delenv("TELEGRAM_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)
    assert not telegram.configured()
    with pytest.raises(telegram.NotifyError):
        telegram.send("x")


# --------------------------------------------------------------------------
# cited-upstream provenance
# --------------------------------------------------------------------------

from osschain.collect import commits  # noqa: E402

GH = "https://github.com/example/proj/commit/" + "a" * 40


def _cited_patch(url: str, path: str, lines: list[str]) -> bytes:
    body = "\n".join(f"+{line}" for line in lines)
    return (
        f"Description: fix\nOrigin: upstream, {url}\n---\n"
        f"--- a/{path}\n+++ b/{path}\n@@ -0,0 +1,{len(lines)} @@\n{body}\n"
    ).encode()


def _upstream(path: str, lines: list[str]) -> str:
    body = "\n".join(f"+{line}" for line in lines)
    return f"From x\n---\n--- a/{path}\n+++ b/{path}\n@@ -0,0 +1,{len(lines)} @@\n{body}\n"


def test_citations_are_read_from_the_header_only():
    patch = (
        "Origin: upstream, " + GH + "\n"
        "Bug: https://gitlab.gnome.org/GNOME/glib/-/commit/" + "b" * 12 + "\n"
        "Applied-Upstream: https://git.savannah.gnu.org/cgit/grep.git/commit/?id=" + "c" * 40 + "\n"
        "--- a/x.c\n+++ b/x.c\n@@ -0,0 +1 @@\n"
        "+/* see https://github.com/other/repo/commit/" + "d" * 40 + " */\n"
    ).encode()
    found = {c.repo: c.patch_url for c in commits.cited_commits(patch)}
    assert found == {
        "github.com/example/proj": GH + ".patch",
        "gitlab.gnome.org/GNOME/glib": "https://gitlab.gnome.org/GNOME/glib/-/commit/"
        + "b" * 12
        + ".patch",
        "git.savannah.gnu.org/cgit/grep.git": "https://git.savannah.gnu.org/cgit/grep.git/patch/?id="
        + "c" * 40,
    }


def test_every_new_line_lands_in_exactly_one_bucket():
    old = patchdelta.profile({"keep.patch": _patch("src/a.c", ["int carried;"])})
    patches = {
        "keep.patch": _patch("src/a.c", ["int carried;"]),
        "backport.patch": _cited_patch(GH, "src/b.c", ["int up1;", "int up2;", "int extra;"]),
        "local.patch": _patch("src/c.c", ["int mine;"]),
        "dead.patch": _cited_patch(GH.replace("a", "e"), "src/d.c", ["int gone;"]),
    }
    cited = {
        "backport.patch": [("github.com/example/proj", _upstream("b.c", ["int up1;", "int up2;"]))],
        "dead.patch": [("github.com/example/proj", None)],
    }
    result = patchdelta.provenance(patches, old, cited)

    assert (result.found, result.not_found, result.uncited, result.unfetched) == (2, 1, 1, 1)
    assert result.new_lines == 5
    assert result.new_lines == patchdelta.delta(old, patchdelta.profile(patches)).new_code_lines
    assert result.repos == ("github.com/example/proj",)


def test_the_anacron_backdoor_cites_no_upstream(anacron):
    old = _series(anacron["2.3-45"])
    result = patchdelta.provenance(ubuntu.read_debian_patches(anacron["2.3-46"]), old, {})
    assert (result.new_lines, result.uncited, result.found) == (1456, 1456, 0)


def test_a_dead_citation_is_remembered(monkeypatch):
    calls = []

    class Gone:
        status_code = 404
        content = b""
        text = ""

    def get(url, **_kw):
        calls.append(url)
        return Gone()

    monkeypatch.setattr(httpx, "get", get)
    (commit,) = commits.cited_commits(_cited_patch(GH, "x.c", ["int x;"]))
    assert commits.fetch_commit_patch(commit) is None
    assert commits.fetch_commit_patch(commit) is None
    assert len(calls) == 1


def test_an_html_page_is_not_a_patch(monkeypatch):
    class Page:
        status_code = 200
        content = b"<html>sign in</html>"
        text = "<html>sign in</html>"

    monkeypatch.setattr(httpx, "get", lambda *_a, **_k: Page())
    (commit,) = commits.cited_commits(_cited_patch(GH, "x.c", ["int x;"]))
    assert commits.fetch_commit_patch(commit) is None


def test_telegram_line_leaves_out_repository_names():
    value = {"new_lines": 10, "found": 10, "repos": ["github.com/someone/tool"]}
    assert "someone" not in jobs.format_provenance(value, with_repos=False)
    assert "github.com/someone/tool" in jobs.format_provenance(value)


# --------------------------------------------------------------------------
# candidate triage
# --------------------------------------------------------------------------


def test_a_settled_candidate_leaves_the_list_and_can_return(monkeypatch, anacron, capsys):
    from osschain import cli

    record = _measured_candidate(monkeypatch, anacron)
    assert cli.main(["candidates", "--accept", str(record.id), "--reason", "upstream"]) == 0
    capsys.readouterr()

    cli.main(["candidates"])
    assert "anacron" not in capsys.readouterr().out
    cli.main(["candidates", "--all"])
    assert "triage: accepted - upstream" in capsys.readouterr().out

    cli.main(["candidates", "--reopen", str(record.id)])
    capsys.readouterr()
    cli.main(["candidates"])
    assert "anacron 2.3-45 -> 2.3-46" in capsys.readouterr().out


def test_an_older_database_gains_the_provenance_column(isolated_data):
    import sqlite3

    path = isolated_data / "db" / "osschain.sqlite3"
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute(
        """CREATE TABLE patch_delta (id INTEGER PRIMARY KEY, recorded_at TEXT, suite TEXT,
           package TEXT, prev_version TEXT, cur_version TEXT, prev_tar TEXT, cur_tar TEXT,
           prev_sha256 TEXT, cur_sha256 TEXT, revision_only INTEGER, new_code_lines INTEGER,
           new_code_files TEXT, top_paths TEXT, cumulative_lines INTEGER, triggers TEXT,
           reported_at TEXT, UNIQUE (suite, package, prev_sha256, cur_sha256))"""
    )
    conn.commit()
    conn.close()
    with db.connect() as conn:
        columns = {r["name"] for r in conn.execute("PRAGMA table_info(patch_delta)")}
    assert "provenance" in columns
