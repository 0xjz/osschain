"""Command line entry point.

Output is CLI text plus local markdown / JSON / self-contained HTML reports.
No server. The one path that sends anything off the machine is `--notify` on
`delta` and `audit`: sizes, versions and scores to a private Telegram chat
(see `report/telegram.py`). Findings themselves stay local.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import traceback
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .analyze import divergence
from .collect import corpus as corpus_collector
from .collect.upstream import fetch_archive, mirror_repo
from .paths import cache_dir, db_path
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
        sources = ubuntu.load_suite_sources(
            args.suite, args.component, offline=args.offline, dist=args.distro
        )
        source = sources.get(args.package)
        if source is None:
            raise UsageError(f"{args.package} is not in {args.suite}/{args.component} Sources")
        found = ubuntu.fetch_orig_tarball(source, offline=args.offline, dist=args.distro)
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

        sources = ubuntu.load_suite_sources(
            args.suite, args.component, offline=args.offline, dist=args.distro
        )
        source = sources.get(args.package)
        if source is None:
            raise UsageError(f"{args.package} is not in {args.suite}/{args.component} Sources")
        found = ubuntu.fetch_orig_tarball(source, offline=args.offline, dist=args.distro)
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
                pocketed = ubuntu.load_suite_binaries(
                    args.suite, component, offline=args.offline, dist=args.distro
                )
            except (FileNotFoundError, OSError):
                continue
            for name, binary in pocketed.items():
                binary_to_source.setdefault(name, binary.source)
        ranked = popcon.top_source_packages(entries, binary_to_source, args.top)
        return [(name, "") for name in ranked if name in sources]

    binaries = ubuntu.load_suite_binaries(
        args.suite, args.component, offline=args.offline, dist=args.distro
    )
    from .analyze import population as pop

    cache: dict[str, ubuntu.DebContents] = {}

    def scan(pkg):
        if pkg.name not in cache:
            cache[pkg.name] = ubuntu.read_deb_elf(
                ubuntu.fetch_deb(pkg, offline=args.offline, dist=args.distro)
            )
        return cache[pkg.name]

    ring0, _graph = pop.build_link_closure(pop.RING0_SEEDS, binaries, scan)
    rings = pop.Rings(ring0=ring0, ring1=pop.ring1_members(binaries))
    return sorted(rings.source_packages(binaries).items())


def _cmd_sweep_rocky(args: argparse.Namespace) -> int:
    """T1b and the patch basis over Rocky source RPMs.

    A source RPM carries the pristine upstream tarball, so T1b attributes exactly
    the bytes it would attribute in a Debian orig tarball - no porting needed. The
    patch series is cheaper here than in the Debian family: RPM exposes it as plain
    files instead of hiding it inside a second tarball.

    What this deliberately is *not*: the reference case's own detection improved.
    Debian and Fedora both shipped the poisoned xz 5.6.1 and agreed with each other,
    because the tampering happened upstream of both. A second packaging family adds
    corroboration against *distribution*-level tampering, which is a threat the
    pipeline previously could not see at all, and adds corpus breadth. It does not
    make the XZ pattern easier to catch.
    """
    from .collect import rocky

    sources = rocky.source_packages(args.release, offline=args.offline)
    names = (
        sorted(sources)
        if args.scope == "all"
        else sorted(rocky.core_group_packages(args.release, offline=args.offline) & set(sources))
    )
    print(f"rocky {args.release}: {len(names)} source packages in scope '{args.scope}'\n")

    corpus_version = divergence.default_corpus().version
    suite = f"rocky{args.release}"
    reports, new_total, skipped = [], 0, Counter()

    for name in names:
        pkg = sources[name]
        stamp = f"{pkg.version}-{pkg.release}"
        with db.connect() as conn:
            if db.last_scan_state(conn, name, "corpus") == (stamp, corpus_version):
                continue

        path = rocky.fetch_package(pkg, offline=args.offline)
        if path is None:
            skipped["fetch failed"] += 1
            continue
        archive, patches, spec = rocky.read_srpm(path)
        if archive is None:
            skipped["no upstream archive in the source RPM"] += 1
            continue

        # `scan_archive` opens a file, and the tarball only exists inside the cpio.
        extracted = cache_dir("rocky-tarball") / archive[0]
        extracted.parent.mkdir(parents=True, exist_ok=True)
        extracted.write_bytes(archive[1])

        ordered = rocky.spec_patch_order(spec)
        series = {n: patches[n] for n in ordered if n in patches} or patches

        for report, digest in (
            (divergence.scan_archive(extracted, package=name, ref=pkg.version), stamp),
            (
                divergence.scan_patch_series(
                    series, package=name, ref=stamp, source=f"{name}.spec"
                ),
                stamp,
            ),
        ):
            with db.connect() as conn:
                previous = db.previous_finding_keys(conn, name)
                db.record_divergence(
                    conn, report, archive_sha256=digest, corpus_version=corpus_version
                )
                settled = db.settled_keys(conn, name)
            open_findings = report.open_findings(settled)
            fresh = [f for f in open_findings if f.key(name) not in previous]
            new_total += len(fresh)
            reports.append((report, settled))
            if open_findings:
                label = "" if report.basis == "corpus" else " (patch)"
                mark = f"  {len(fresh)} new" if fresh else ""
                print(f"  {name:24} {len(open_findings):3} open{label}{mark}")

        if args.discard_archives:
            extracted.unlink(missing_ok=True)

    total_open = sum(len(r.open_findings(s)) for r, s in reports)
    clean = sum(1 for r, s in reports if not r.open_findings(s))
    print(f"\n{suite}: {len(reports)} reports, {clean} clean, {total_open} open, {new_total} new")
    for reason, count in skipped.most_common():
        print(f"  skipped {count}: {reason}")
    return 1 if new_total else 0


def _cmd_sweep(args: argparse.Namespace) -> int:
    """Run T1b across a scope and report what changed since last time."""
    if args.distro == "rocky":
        return _cmd_sweep_rocky(args)

    from .collect import ubuntu

    sources = ubuntu.load_suite_sources(
        args.suite, args.component, offline=args.offline, dist=args.distro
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
            archive = ubuntu.fetch_orig_tarball(src, offline=args.offline, dist=args.distro)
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

    if not args.skip_patches:
        patched, new_total = _sweep_patch_basis(
            args, ubuntu, sources, targets, corpus_version, reports, new_total
        )
        print(f"  patch basis: {patched} package(s) examined")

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


def _sweep_patch_basis(args, ubuntu, sources, targets, corpus_version, reports, new_total):
    """Run the patch basis over the same targets, gated on its own digest.

    Separate from the tarball loop because the two bases skip on different inputs:
    a Debian-revision-only update moves this digest and not the orig one, and those
    are precisely the 29 of 75 monitored packages a tarball sweep cannot see.
    """
    examined = 0
    for name, _ring in targets:
        src = sources.get(name)
        if src is None:
            continue
        digest = _debian_digest(src)
        if not digest:
            continue  # native package: the whole tree is the distribution's

        with db.connect() as conn:
            if db.last_scan_state(conn, name, "patch") == (digest, corpus_version):
                continue

        try:
            tarball = ubuntu.fetch_debian_tarball(src, offline=args.offline, dist=args.distro)
        except (FileNotFoundError, OSError):
            continue
        if tarball is None:
            continue

        patches = ubuntu.read_debian_patches(tarball)
        report = divergence.scan_patch_series(
            patches, package=name, ref=src.version, source="debian/patches"
        )
        examined += 1
        with db.connect() as conn:
            previous = db.previous_finding_keys(conn, name)
            db.record_divergence(conn, report, archive_sha256=digest, corpus_version=corpus_version)
            settled = db.settled_keys(conn, name)

        open_findings = report.open_findings(settled)
        fresh = [f for f in open_findings if f.key(name) not in previous]
        new_total += len(fresh)
        reports.append((report, settled))
        if open_findings:
            mark = f"  {len(fresh)} new" if fresh else ""
            print(f"  {name:24} {len(open_findings):3} open (patch){mark}")
            for finding in fresh:
                print(f"      NEW  {finding.severity:<8} {finding.path}")
    return examined, new_total


def _debian_digest(src) -> str:
    """sha256 of the `.debian.tar.*` component, which gates the patch basis.

    A different digest from `_orig_digest` on purpose. A Debian-revision-only
    update leaves the orig tarball byte-identical - which is why the corpus basis
    correctly skips it - and changes only this component. Gating the patch basis on
    the orig digest would reproduce the blind spot it exists to close.
    """
    for filename, _size, digest in src.files:
        if ".debian.tar" in filename:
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

    binaries = ubuntu.load_suite_binaries(
        args.suite, args.component, offline=args.offline, dist=args.distro
    )
    sources = ubuntu.load_suite_sources(
        args.suite, args.component, offline=args.offline, dist=args.distro
    )
    print(f"{args.suite}/{args.component}: {len(sources)} source, {len(binaries)} binary packages")

    cache: dict[str, ubuntu.DebContents] = {}

    def scan(pkg: ubuntu.BinaryPackage) -> ubuntu.DebContents:
        if pkg.name not in cache:
            cache[pkg.name] = ubuntu.read_deb_elf(
                ubuntu.fetch_deb(pkg, offline=args.offline, dist=args.distro)
            )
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
            tarball = ubuntu.fetch_debian_tarball(src, offline=args.offline, dist=args.distro)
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


def _notify_failure(args: argparse.Namespace, job: str, exc: BaseException) -> None:
    from . import jobs
    from .report import telegram

    if getattr(args, "notify", False) and telegram.configured():
        try:
            telegram.send(jobs.format_failure(job, f"{type(exc).__name__}: {exc}"))
        except telegram.NotifyError as err:
            print(f"error: could not report the failure: {err}", file=sys.stderr)


def _cmd_delta(args: argparse.Namespace) -> int:
    """Daily: measure patch-series growth since the last run; report new candidates."""
    from . import jobs
    from .report import telegram

    if args.notify and not telegram.configured():
        raise UsageError("--notify needs TELEGRAM_TOKEN and TELEGRAM_CHAT_ID in the environment")
    try:
        summary = jobs.run_delta(
            suite=args.suite,
            component=args.component,
            dist=args.distro,
            top=args.top,
            offline=args.offline,
        )
    except Exception as exc:
        _notify_failure(args, f"delta ({args.suite})", exc)
        traceback.print_exc()
        return 2  # not 1: delta uses 1 for "candidates found"

    print(
        f"\n{args.suite}: {summary.monitored} monitored, {len(summary.measured)} measured, "
        f"{summary.unchanged} unchanged, {summary.baselined} baselined"
    )
    for reason, count in sorted(summary.skipped.items(), key=lambda x: -x[1]):
        print(f"  skipped {count}: {reason}")

    since = datetime.now(UTC) - timedelta(days=7)
    with db.connect() as conn:
        candidates = db.load_deltas(
            conn, suite=args.suite, candidates_only=True, unreported_only=True
        )
        week = db.load_deltas(conn, suite=args.suite, since=since)
    if not candidates:
        print("no new candidates")
        return 0

    text = jobs.format_delta_report(summary, candidates, week)
    print("\n" + text)
    if args.notify:
        try:
            telegram.send(text)
        except telegram.NotifyError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        with db.connect() as conn:
            db.mark_deltas_reported(conn, [d.id for d in candidates])
    return 1


def _cmd_audit(args: argparse.Namespace) -> int:
    """Weekly: annotate un-audited candidates with a tool-less `claude -p` read."""
    from . import jobs
    from .report import telegram

    if args.notify and not telegram.configured():
        raise UsageError("--notify needs TELEGRAM_TOKEN and TELEGRAM_CHAT_ID in the environment")
    try:
        summary = jobs.run_audit(max_items=args.max, model=args.model, offline=args.offline)
    except Exception as exc:
        _notify_failure(args, "audit", exc)
        traceback.print_exc()
        return 2  # not 1: delta uses 1 for "candidates found"

    since = datetime.now(UTC) - timedelta(days=7)
    with db.connect() as conn:
        week = db.load_deltas(conn, since=since)
    text = jobs.format_audit_report(summary, week)
    print("\n" + text)
    if args.notify:
        try:
            telegram.send(text)
        except telegram.NotifyError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        with db.connect() as conn:
            db.mark_audits_reported(
                conn,
                [(d.prev_sha256, d.cur_sha256) for d, _a in summary.audited]
                + [(d.prev_sha256, d.cur_sha256) for d in summary.over_budget],
            )
    return 0


def _settle_candidate(args: argparse.Namespace) -> int:
    action = next(
        (state, ident)
        for state, ident in (
            (db.ACCEPTED, args.accept),
            (db.REVIEWED, args.reviewed),
            (db.OPEN, args.reopen),
        )
        if ident is not None
    )
    state, ident = action
    with db.connect() as conn:
        delta = next((d for d in db.load_deltas(conn) if d.id == ident), None)
        if delta is None:
            raise UsageError(f"no candidate with id {ident}")
        db.settle_candidate(conn, delta, state=state, reason=args.reason)
    label = "reopened" if state == db.OPEN else state
    print(f"{label}: {delta.package} {delta.prev_version} -> {delta.cur_version}")
    return 0


def _cmd_candidates(args: argparse.Namespace) -> int:
    """Candidates and their annotations; also records a reviewer's conclusion.

    Listing is read-only. `--accept/--reviewed/--reopen ID` writes triage state
    only - the same separation as `osschain queue`: nothing here scans or fetches.
    """
    if args.accept is not None or args.reviewed is not None or args.reopen is not None:
        return _settle_candidate(args)
    from . import jobs

    since = datetime.now(UTC) - timedelta(days=args.days)
    with db.connect() as conn:
        rows = db.load_deltas(conn, suite=args.suite or None, since=since, candidates_only=True)
        audits = {(a.prev_sha256, a.cur_sha256): a for a in db.load_audits(conn)}
        settled = db.candidate_triage(conn)
    hidden = 0
    shown = []
    for d in rows:
        if (d.prev_sha256, d.cur_sha256) in settled and not args.all:
            hidden += 1
        else:
            shown.append(d)
    if not shown:
        print(f"no open candidates in the last {args.days} days ({hidden} settled, --all shows)")
        return 0
    for d in shown:
        kind = " revision-only" if d.revision_only else ""
        print(
            f"[{d.id}] {d.recorded_at[:10]}  {d.suite} {d.package} "
            f"{d.prev_version} -> {d.cur_version}{kind}\n"
            f"    +{d.new_code_lines} code lines, cumulative {d.cumulative_lines}, "
            f"triggers: {', '.join(d.triggers)}"
        )
        decision = settled.get((d.prev_sha256, d.cur_sha256))
        if decision:
            print(f"    triage: {decision[0]}" + (f" - {decision[1]}" if decision[1] else ""))
        for path in d.new_code_files[:10]:
            print(f"    new file   {path}")
        for path, n in d.top_paths:
            print(f"    +{n:<6}    {path}")
        if d.provenance:
            print(f"    {jobs.format_provenance(d.provenance)}")
        audit = audits.get((d.prev_sha256, d.cur_sha256))
        if audit is None:
            print("    audit: not yet")
        elif audit.status != db.AUDITED:
            print(f"    audit: {audit.status}")
        else:
            print(
                f"    audit: anomaly_score {audit.anomaly_score}/10, "
                f"requires_review={audit.requires_review} ({audit.recorded_at[:10]})"
            )
            if args.detail:
                print(f"      {audit.result.get('summary', '')}")
                for obs in audit.result.get("observations", []) or []:  # type: ignore[union-attr]
                    print(f"      [{obs.get('question')}] {obs.get('location')}: {obs.get('note')}")
        print()
    if hidden:
        print(f"({hidden} settled candidate(s) hidden; --all shows them)")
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
    d.add_argument("--suite", default="")
    d.add_argument(
        "--distro",
        choices=("ubuntu", "debian"),
        default="ubuntu",
        help="which Debian-family archive to read",
    )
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
    sc.add_argument("--suite", default="")
    sc.add_argument(
        "--distro",
        choices=("ubuntu", "debian"),
        default="ubuntu",
        help="which Debian-family archive to read",
    )
    sc.add_argument("--component", default="main")
    sc.add_argument("--format", choices=_FORMATS, default="terminal")
    sc.add_argument("--output", help="write the report to this file instead of stdout")
    sc.add_argument("--all", action="store_true", help="include findings already triaged")
    sc.set_defaults(func=_cmd_scan)

    sw = sub.add_parser("sweep", help="run T1 across the stored population")
    sw.add_argument("--suite", default="")
    sw.add_argument(
        "--distro",
        choices=("ubuntu", "debian", "rocky"),
        default="ubuntu",
        help="which archive to read; rocky reads source RPMs instead of orig tarballs",
    )
    sw.add_argument("--release", default="9", help="with --distro rocky: which release")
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
    sw.add_argument(
        "--skip-patches",
        action="store_true",
        help="do not examine debian/patches (the patch basis)",
    )
    sw.add_argument("--format", choices=_FORMATS, default="html")
    sw.add_argument("--output", help="write a full report to this file")
    sw.set_defaults(func=_cmd_sweep)

    r = sub.add_parser("refdata", help="build the m4 macro reference corpus")
    r.set_defaults(func=_cmd_refdata)

    p2 = sub.add_parser("population", help="M2: derive the monitored population")
    p2.add_argument("--suite", default="")
    p2.add_argument(
        "--distro",
        choices=("ubuntu", "debian"),
        default="ubuntu",
        help="which Debian-family archive to read",
    )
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
    q.add_argument("--suite", default="")
    q.add_argument(
        "--distro",
        choices=("ubuntu", "debian"),
        default="ubuntu",
        help="which Debian-family archive to read",
    )
    q.set_defaults(func=_cmd_queue)

    de = sub.add_parser(
        "delta", help="daily: measure patch-series growth per revision and report candidates"
    )
    de.add_argument("--suite", default="sid")
    de.add_argument("--distro", choices=("debian", "ubuntu"), default="debian")
    de.add_argument("--component", default="main")
    de.add_argument("--top", type=int, default=1000, help="most-installed source packages")
    de.add_argument("--notify", action="store_true", help="send new candidates to Telegram")
    de.set_defaults(func=_cmd_delta)

    au = sub.add_parser("audit", help="weekly: annotate un-audited candidates via claude -p")
    au.add_argument("--max", type=int, default=10, help="most candidates per run")
    au.add_argument("--model", default="", help="model for claude -p (default: its default)")
    au.add_argument("--notify", action="store_true", help="send the summary to Telegram")
    au.set_defaults(func=_cmd_audit)

    ca = sub.add_parser("candidates", help="list patch-series candidates and audit notes")
    ca.add_argument("--suite", default=None, help="limit to one suite (default: all)")
    ca.add_argument("--days", type=int, default=90)
    ca.add_argument("--detail", action="store_true", help="include audit observations")
    ca.add_argument("--all", action="store_true", help="include settled candidates")
    settle = ca.add_mutually_exclusive_group()
    settle.add_argument("--accept", type=int, metavar="ID", help="the update is explained")
    settle.add_argument("--reviewed", type=int, metavar="ID", help="looked at, not resolved")
    settle.add_argument("--reopen", type=int, metavar="ID", help="return to the open list")
    ca.add_argument("--reason", default="", help="why, for the next reviewer")
    ca.set_defaults(func=_cmd_candidates)

    g = sub.add_parser("purge", help="delete stored runs older than N days (retention path)")
    g.add_argument("--days", type=int, default=90)
    g.set_defaults(func=_cmd_purge)

    return p


#: The suite to read when the caller names a distribution but not a release. Both
#: are the current stable: a population is a property of one suite at one moment,
#: so there is no sensible distro-independent default.
DEFAULT_SUITE = {"ubuntu": "noble", "debian": "trixie", "rocky": "rocky9"}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "suite", None) == "":
        args.suite = DEFAULT_SUITE.get(args.distro, args.distro)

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
