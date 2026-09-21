"""Command line entry point.

Output is CLI text plus local markdown / JSON / self-contained HTML reports.
No server, and no path that sends findings anywhere.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .analyze import divergence
from .collect import corpus as corpus_collector
from .collect.upstream import fetch_archive, mirror_repo
from .paths import db_path
from .report import watchlist
from .store import db


class UsageError(Exception):
    """A problem with what the caller asked for, not with the analysis."""


_RENDERERS = {
    "json": watchlist.render_json,
    "markdown": watchlist.render_markdown,
    "html": watchlist.render_html,
    "terminal": watchlist.render_terminal,
}
_FORMATS = list(_RENDERERS)


def _local_path(value: str, what: str) -> Path:
    """Check a caller-supplied path up front.

    Otherwise a mistyped filename surfaces as a traceback from inside gzip, which
    says nothing useful about which argument was wrong.
    """
    path = Path(value)
    if not path.exists():
        raise UsageError(f"{what} not found: {value}")
    return path


def _from_population(package: str, suite: str):
    """What the stored population knows about a package, if anything.

    Lets `osschain divergence <package>` work with no other arguments once M2 has
    run: the upstream URL, the version and the archive are all already recorded.
    """
    from .collect import ubuntu

    with db.connect() as conn:
        entries = {e.source: e for e in db.load_population(conn, suite)}
    return entries.get(package), ubuntu


def _resolve_targets(args: argparse.Namespace) -> tuple[Path, Path, str]:
    """(repo, archive, ref), taking whatever the caller did not supply from M2."""
    entry, ubuntu = _from_population(args.package, args.suite)

    ref = args.ref
    archive_path = args.archive_path
    repo_path = args.repo_path

    if entry is None and not (repo_path or args.repo):
        raise UsageError(
            f"{args.package} is not in the stored {args.suite} population; "
            "pass --repo/--repo-path and --archive/--archive-path, "
            "or run `osschain population --save`"
        )

    if archive_path:
        archive = _local_path(archive_path, "--archive-path")
    elif args.archive:
        archive = fetch_archive(args.archive, offline=args.offline)
    else:
        sources = ubuntu.load_sources(
            ubuntu.fetch_index(args.suite, args.component, "Sources", offline=args.offline)
        )
        source = sources.get(args.package)
        if source is None:
            raise UsageError(f"{args.package} is not in {args.suite}/{args.component} Sources")
        found = ubuntu.fetch_orig_tarball(source, offline=args.offline)
        if found is None:
            raise UsageError(f"{args.package} is a native package — it has no upstream tarball")
        archive = found
        ref = ref or source.upstream_version

    if repo_path:
        repo = _local_path(repo_path, "--repo-path")
    else:
        url = args.repo or (entry.upstream_url if entry else "")
        if not url:
            raise UsageError(f"no upstream repository known for {args.package}")
        repo = mirror_repo(url, args.package, offline=args.offline)

    if not ref:
        raise UsageError("--ref is required (no version could be inferred)")

    # A version is not a tag. M2 found no naming convention at all across the
    # population — v3.7.2, libssh2-1.11.0, VER-2-13-2 and bare 4.9 all occur — so
    # an inferred version has to be resolved against what the mirror actually has.
    if not args.ref:
        from .analyze import population

        effective = population.effective_upstream_version(ref)
        resolved = population.resolve_tag(repo, effective, _run_git)
        if resolved is None and effective != ref:
            resolved = population.resolve_tag(repo, ref, _run_git)
        if resolved is None:
            raise UsageError(
                f"no tag in {repo.name} matches version {ref!r}; pass --ref explicitly "
                f"(list them with: git -C {repo} tag -l)"
            )
        ref = resolved
    return repo, archive, ref


def _run_git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, timeout=300, check=False
    ).stdout.decode("utf-8", "replace")


def _cmd_divergence(args: argparse.Namespace) -> int:
    repo, archive, ref = _resolve_targets(args)
    report = divergence.analyze(repo, ref, archive, package=args.package)

    with db.connect() as conn:
        db.record_divergence(conn, report)
        settled = set() if args.all else db.settled_keys(conn, args.package)

    out = _RENDERERS[args.format]([report], settled, show_all=args.all)

    if args.output:
        Path(args.output).write_text(out)
        print(f"wrote {args.output}", file=sys.stderr)
    else:
        print(out)
    # Exit status reflects the queue, not the history: already-triaged findings
    # must not keep a scheduled run red forever.
    return 1 if report.open_signal_count(settled) else 0


def _cmd_scan(args: argparse.Namespace) -> int:
    """T1b: attribute a release archive's macros with no git tree."""
    if args.archive_path:
        archive, ref = _local_path(args.archive_path, "--archive-path"), args.ref
    elif args.archive:
        archive, ref = fetch_archive(args.archive, offline=args.offline), args.ref
    else:
        from .collect import ubuntu

        sources = ubuntu.load_sources(
            ubuntu.fetch_index(args.suite, args.component, "Sources", offline=args.offline)
        )
        source = sources.get(args.package)
        if source is None:
            raise UsageError(f"{args.package} is not in {args.suite}/{args.component} Sources")
        found = ubuntu.fetch_orig_tarball(source, offline=args.offline)
        if found is None:
            raise UsageError(f"{args.package} is a native package — it has no upstream tarball")
        archive, ref = found, args.ref or source.upstream_version
    report = divergence.scan_archive(archive, package=args.package, ref=ref or "")

    with db.connect() as conn:
        db.record_divergence(conn, report)
        settled = set() if args.all else db.settled_keys(conn, args.package)

    out = _RENDERERS[args.format]([report], settled, show_all=args.all)
    if args.output:
        Path(args.output).write_text(out)
        print(f"wrote {args.output}", file=sys.stderr)
    else:
        print(out)
    return 1 if report.open_signal_count(settled) else 0


def _sweep_targets(args, ubuntu, sources) -> list[tuple[str, str]]:
    """(source package, ring) pairs to scan, per --scope.

    `population` is the curated watchlist. The wider scopes exist because T1b
    needs no clone, which is what dominates cost - widening the corpus-only check
    is cheap in a way that widening the watchlist is not.
    """
    if args.scope == "population":
        with db.connect() as conn:
            entries = db.load_population(conn, args.suite)
        if not entries:
            raise UsageError(
                f"no stored population for {args.suite} - run `osschain population --save` first"
            )
        return [(e.source, e.ring) for e in entries]

    if args.scope == "all":
        # Deliberately before loading Packages: the binary index is 30 MB and
        # 64k stanzas for universe, and scope "all" does not consult it.
        return [(name, "") for name in sorted(sources)]

    if args.scope == "popcon":
        from .collect import popcon

        entries = popcon.load_ranking(popcon.fetch_ranking(offline=args.offline))
        binary_to_source: dict[str, str] = {}
        for component in ("main", "universe"):
            try:
                index = ubuntu.fetch_index(args.suite, component, "Packages", offline=args.offline)
            except (FileNotFoundError, OSError):
                continue
            for name, binary in ubuntu.load_binaries(index).items():
                binary_to_source.setdefault(name, binary.source)
        ranked = popcon.top_source_packages(entries, binary_to_source, args.top)
        return [(name, "") for name in ranked if name in sources]

    binaries = ubuntu.load_binaries(
        ubuntu.fetch_index(args.suite, args.component, "Packages", offline=args.offline)
    )
    from .analyze import population as pop

    cache: dict[str, ubuntu.DebContents] = {}

    def scan(pkg):
        if pkg.name not in cache:
            cache[pkg.name] = ubuntu.read_deb_elf(ubuntu.fetch_deb(pkg, offline=args.offline))
        return cache[pkg.name]

    ring0, _graph = pop.build_link_closure(pop.RING0_SEEDS, binaries, scan)
    rings = pop.Rings(ring0=ring0, ring1=pop.ring1_members(binaries))
    return sorted(rings.source_packages(binaries).items())


def _cmd_sweep(args: argparse.Namespace) -> int:
    """Run T1b across a scope and report what changed since last time."""
    from .collect import ubuntu

    sources = ubuntu.load_sources(
        ubuntu.fetch_index(args.suite, args.component, "Sources", offline=args.offline)
    )
    targets = _sweep_targets(args, ubuntu, sources)
    print(f"{args.suite}/{args.component}: {len(targets)} packages in scope '{args.scope}'\n")

    corpus_version = divergence.default_corpus().version
    reports, new_total, skipped, unchanged = [], 0, Counter(), 0
    for name, _ring in targets:
        src = sources.get(name)
        if src is None:
            skipped["not in Sources"] += 1
            continue
        digest = _orig_digest(src)

        with db.connect() as conn:
            if digest and db.last_scan_state(conn, name, "corpus") == (digest, corpus_version):
                unchanged += 1
                continue

        try:
            archive = ubuntu.fetch_orig_tarball(src, offline=args.offline)
        except (FileNotFoundError, OSError):
            skipped["fetch failed"] += 1
            continue
        if archive is None:
            skipped["native, no orig tarball"] += 1
            continue

        report = divergence.scan_archive(archive, package=name, ref=src.upstream_version)
        with db.connect() as conn:
            previous = db.previous_finding_keys(conn, name)
            db.record_divergence(conn, report, archive_sha256=digest, corpus_version=corpus_version)
            settled = db.settled_keys(conn, name)

        if args.discard_archives:
            archive.unlink(missing_ok=True)

        open_findings = report.open_findings(settled)
        fresh = [f for f in open_findings if f.key(name) not in previous]
        new_total += len(fresh)
        reports.append((report, settled))
        if open_findings:
            mark = f"  {len(fresh)} new" if fresh else ""
            print(f"  {name:24} {len(open_findings):3} open{mark}")
            for finding in fresh:
                print(f"      NEW  {finding.severity:<8} {finding.path}")

    total_open = sum(len(r.open_findings(s)) for r, s in reports)
    clean = sum(1 for r, s in reports if not r.open_findings(s))
    print(
        f"\n{len(reports)} scanned ({unchanged} unchanged since last run), "
        f"{clean} clean, {total_open} open, {new_total} new"
    )
    for reason, count in skipped.most_common():
        print(f"  skipped {count}: {reason}")

    if args.output and reports:
        rendered = _RENDERERS[args.format](
            [r for r, _s in reports], {k for _r, s in reports for k in s}
        )
        Path(args.output).write_text(rendered)
        print(f"wrote {args.output}", file=sys.stderr)
    return 1 if new_total else 0


def _orig_digest(src) -> str:
    """sha256 the archive index records for this package's upstream tarball."""
    name = src.orig_tarball
    if name is None:
        return ""
    for filename, _size, digest in src.files:
        if filename == name:
            return digest
    return ""


def _cmd_refdata(args: argparse.Namespace) -> int:
    print("building m4 reference corpus")
    hashes, lines = corpus_collector.build_corpus(offline=args.offline)
    print(f"wrote {hashes}\nwrote {lines}")
    return 0


def _cmd_population(args: argparse.Namespace) -> int:
    """M2: derive the monitored population from the archive's own trust graph."""
    from .analyze import population
    from .collect import ubuntu

    binaries = ubuntu.load_binaries(
        ubuntu.fetch_index(args.suite, args.component, "Packages", offline=args.offline)
    )
    sources = ubuntu.load_sources(
        ubuntu.fetch_index(args.suite, args.component, "Sources", offline=args.offline)
    )
    print(f"{args.suite}/{args.component}: {len(sources)} source, {len(binaries)} binary packages")

    cache: dict[str, ubuntu.DebContents] = {}

    def scan(pkg: ubuntu.BinaryPackage) -> ubuntu.DebContents:
        if pkg.name not in cache:
            cache[pkg.name] = ubuntu.read_deb_elf(ubuntu.fetch_deb(pkg, offline=args.offline))
        return cache[pkg.name]

    ring0, graph = population.build_link_closure(population.RING0_SEEDS, binaries, scan)
    rings = population.Rings(ring0=ring0, ring1=population.ring1_members(binaries))
    by_source = rings.source_packages(binaries)
    print(f"ring0: {len(ring0)} binaries ({len(graph.unresolved)} unresolved sonames)")
    print(f"candidates: {len(by_source)} source packages")

    verdicts = {
        name: population.classify_coverage(sources[name])
        for name in sorted(by_source)
        if name in sources
    }
    counts: dict[str, int] = {}
    for v in verdicts.values():
        counts[v.basis] = counts.get(v.basis, 0) + 1
    print("\nStep 0 — comparison basis available:")
    for basis, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        print(f"  {basis:12} {n:4}  {100 * n / len(verdicts):5.1f}%")

    if not args.save:
        print("\n(run with --save to resolve upstreams, measure bus factor, and store)")
        return 0

    print("\nresolving upstream repositories and measuring contributor activity")
    candidates = _measure_candidates(args, verdicts, by_source, sources)
    selected = population.select_population(candidates, log=lambda m: print(f"  {m}"))

    with db.connect() as conn:
        n = db.save_population(
            conn,
            [
                db.PopulationEntry(
                    source=c.source,
                    suite=args.suite,
                    ring=c.ring,
                    basis=c.basis,
                    upstream_url=c.upstream_url,
                    upstream_version=c.upstream_version,
                    commits=c.stats.commits if c.stats else 0,
                    authors=c.stats.authors if c.stats else 0,
                    bus_factor=c.stats.bus_factor if c.stats else 0,
                    top1_share=c.stats.top1_share if c.stats else 0.0,
                    last_commit_iso=c.stats.last_commit_iso if c.stats else "",
                )
                for c in selected
            ],
            suite=args.suite,
        )
    print(f"stored {n} packages as the {args.suite} population")
    return 0


def _measure_candidates(args, verdicts, by_source, sources):
    """Resolve each candidate's upstream and summarise its commit activity.

    Blobless and shallow: the precondition layer needs commit metadata only, and
    that is what keeps this affordable over a hundred repositories.
    """
    import subprocess
    from datetime import timedelta

    from .analyze import population
    from .collect import ubuntu
    from .paths import cache_dir

    since = (datetime.now(UTC) - timedelta(days=730)).date().isoformat()
    env = {"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin", "HOME": "/tmp"}
    out = []
    for name, verdict in verdicts.items():
        if verdict.basis == "none":
            continue
        src = sources[name]
        try:
            tarball = ubuntu.fetch_debian_tarball(src, offline=args.offline)
            files = ubuntu.read_debian_metadata(tarball) if tarball else {}
        except Exception:
            files = {}
        repo = population.resolve_upstream_repo(src, files)
        if repo is None:
            continue
        mirror = cache_dir("git") / f"up-{name}.git"
        if not mirror.exists() and not args.offline:
            proc = subprocess.run(
                [
                    "git",
                    "clone",
                    "--bare",
                    "--quiet",
                    "--filter=blob:none",
                    f"--shallow-since={since}",
                    repo.url,
                    str(mirror),
                ],
                capture_output=True,
                timeout=1200,
                env=env,
            )
            if proc.returncode != 0 or not mirror.exists():
                continue
        if not mirror.exists():
            continue
        log = subprocess.run(
            [
                "git",
                "-C",
                str(mirror),
                "log",
                "--all",
                "--no-merges",
                f"--since={since}",
                "--format=%aE\t%aI",
            ],
            capture_output=True,
            timeout=600,
            env=env,
        ).stdout.decode("utf-8", "replace")
        out.append(
            population.Candidate(
                source=name,
                ring=by_source[name],
                basis=verdict.basis,
                upstream_version=verdict.upstream_version,
                upstream_url=repo.url,
                stats=population.contributor_stats(name, log.splitlines()),
            )
        )
    return out


# The subcommand reads as an instruction; the stored value reads as a state.
_TRIAGE_STATE = {"accept": db.ACCEPTED, "reviewed": db.REVIEWED}


def _cmd_triage(args: argparse.Namespace) -> int:
    """Record what a reviewer concluded, so the queue shrinks instead of repeating."""
    with db.connect() as conn:
        if args.action == "list":
            records = sorted(
                db.load_triage(conn, args.package).values(), key=lambda r: (r.package, r.path)
            )
            if not records:
                print("no triage records")
                return 0
            for r in records:
                print(f"{r.finding_key}  {r.state:<8} {r.package}:{r.path}")
                if r.reason:
                    print(f"{'':34}{r.reason}")
            return 0

        if args.action == "clear":
            n = db.clear_triage(conn, args.key)
            print(f"cleared {n} record(s); the finding returns to the queue on the next run")
            return 0

        # accept / reviewed — the key identifies the exact bytes that were read.
        context = db.resolve_finding(conn, args.key)
        if context is None:
            existing = db.load_triage(conn).get(args.key)
            if existing is None:
                print(
                    f"error: no recorded finding with key {args.key}. Run the divergence "
                    "check that produced it first.",
                    file=sys.stderr,
                )
                return 2
            context = (existing.package, existing.path, existing.kind)

        package, path, kind = context
        state = _TRIAGE_STATE[args.action]
        db.set_triage(
            conn,
            args.key,
            package=package,
            path=path,
            kind=kind,
            state=state,
            reason=args.reason,
        )
        print(f"{args.key} -> {state}  {package}:{path}")
    return 0


def _cmd_queue(args: argparse.Namespace) -> int:
    """Interactive triage over what the last sweep stored."""
    from .report import tui

    return tui.launch(args.suite)


def _cmd_purge(args: argparse.Namespace) -> int:
    cutoff = datetime.now(UTC) - timedelta(days=args.days)
    with db.connect() as conn:
        n = db.purge_older_than(conn, cutoff)
    print(f"purged {n} runs recorded before {cutoff.date()} from {db_path()}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="osschain", description=__doc__)
    p.add_argument("--offline", action="store_true", help="use only cached data")
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("divergence", help="T1: diff a git tag against a release archive")
    d.add_argument("package")
    d.add_argument("--repo", help="upstream git URL")
    d.add_argument("--repo-path", help="path to an existing local mirror")
    d.add_argument("--ref", help="git tag or commit (inferred from the archive version)")
    d.add_argument("--suite", default="noble")
    d.add_argument("--component", default="main")
    d.add_argument("--archive", help="release archive URL")
    d.add_argument("--archive-path", help="path to an existing local archive")
    d.add_argument("--format", choices=_FORMATS, default="terminal")
    d.add_argument("--output", help="write the report to this file instead of stdout")
    d.add_argument(
        "--all",
        action="store_true",
        help="include findings already triaged (default shows only the open queue)",
    )
    d.set_defaults(func=_cmd_divergence)

    sc = sub.add_parser(
        "scan", help="T1b: attribute an archive's macros against the corpus, without git"
    )
    sc.add_argument("package")
    sc.add_argument("--archive", help="release archive URL")
    sc.add_argument("--archive-path", help="path to an existing local archive")
    sc.add_argument("--ref", default="", help="version label for the report, if known")
    sc.add_argument("--suite", default="noble")
    sc.add_argument("--component", default="main")
    sc.add_argument("--format", choices=_FORMATS, default="terminal")
    sc.add_argument("--output", help="write the report to this file instead of stdout")
    sc.add_argument("--all", action="store_true", help="include findings already triaged")
    sc.set_defaults(func=_cmd_scan)

    sw = sub.add_parser("sweep", help="run T1 across the stored population")
    sw.add_argument("--suite", default="noble")
    sw.add_argument("--component", default="main")
    sw.add_argument(
        "--scope",
        choices=["population", "candidates", "popcon", "all"],
        default="population",
        help=(
            "population: the curated watchlist; candidates: Ring 0+1; "
            "popcon: the most-installed packages; all: every source package"
        ),
    )
    sw.add_argument(
        "--top", type=int, default=2000, help="with --scope popcon: how many source packages"
    )
    sw.add_argument(
        "--discard-archives",
        action="store_true",
        help="delete each tarball after scanning (main is ~10 GB, universe ~81 GB)",
    )
    sw.add_argument("--format", choices=_FORMATS, default="html")
    sw.add_argument("--output", help="write a full report to this file")
    sw.set_defaults(func=_cmd_sweep)

    r = sub.add_parser("refdata", help="build the m4 macro reference corpus")
    r.set_defaults(func=_cmd_refdata)

    p2 = sub.add_parser("population", help="M2: derive the monitored population")
    p2.add_argument("--suite", default="noble")
    p2.add_argument("--component", default="main")
    p2.add_argument(
        "--save",
        action="store_true",
        help="resolve upstreams, measure bus factor, and store the population in SQLite",
    )
    p2.set_defaults(func=_cmd_population)

    t = sub.add_parser("triage", help="record what a reviewer concluded about a finding")
    tsub = t.add_subparsers(dest="action", required=True)
    for action, helptext in (
        ("accept", "the file's presence is explained; keep it off the queue"),
        ("reviewed", "looked at but unresolved; keep it off the queue for now"),
    ):
        a = tsub.add_parser(action, help=helptext)
        a.add_argument("key", help="finding key printed in the report")
        a.add_argument("--reason", default="", help="why, for the next reviewer")
    c = tsub.add_parser("clear", help="return a finding to the queue")
    c.add_argument("key")
    lst = tsub.add_parser("list", help="show recorded triage state")
    lst.add_argument("--package", help="limit to one package")
    t.set_defaults(func=_cmd_triage)

    q = sub.add_parser("queue", help="interactive triage of the stored findings")
    q.add_argument("--suite", default="noble")
    q.set_defaults(func=_cmd_queue)

    g = sub.add_parser("purge", help="delete stored runs older than N days (retention path)")
    g.add_argument("--days", type=int, default=90)
    g.set_defaults(func=_cmd_purge)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        return int(args.func(args))
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as exc:
        # Almost always a ref that does not exist in the mirror.
        detail = (exc.stderr or b"").decode("utf-8", "replace").strip().splitlines()
        print(f"error: git failed: {' '.join(exc.cmd[:6])}", file=sys.stderr)
        if detail:
            print(f"       {detail[0]}", file=sys.stderr)
        if args.command == "divergence":
            print(
                f"       check that {args.ref!r} is a tag in the mirror: git -C <mirror> tag -l",
                file=sys.stderr,
            )
        return 2
    except FileNotFoundError as exc:
        # Chiefly a cold cache under --offline, where the fix is to drop the flag.
        target = getattr(exc, "filename", None) or exc
        print(f"error: not available locally: {target}", file=sys.stderr)
        if args.offline:
            print("       (running with --offline; re-run without it to fetch)", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
