# osschain

Open source software supply chain threat intelligence pipeline.

Given a release tarball and the upstream git tag it claims to correspond to, it
finds content that reaches the build but exists in no published upstream version -
the asymmetry the XZ backdoor relied on, where the payload shipped in the tarball
and never appeared in git.

It produces a **watchlist for human triage, not verdicts**. Every finding describes
an artifact, and the ranking exists so a person reads the right file first. See
[`docs/overview.md`](docs/overview.md) for the threat models and the ethical
constraints that bound what this tool is allowed to do.

It reproduces the detection of the XZ backdoor (CVE-2024-3094) with one shared
autotools corpus and no per-package tuning.

## The M1 result

Against the real artifacts, with one autotools corpus and no per-package tuning:

| Release | Signals | Finding |
|---|---|---|
| xz 5.6.1 | 1 | `m4/build-to-host.m4` - 24 novel lines, quoted in the report |
| xz 5.6.0 | 1 | `m4/build-to-host.m4` - same |
| xz 5.4.5 (clean control) | 0 | - |

Across 11 unrelated control packages run end to end, total signals are 144 -
down from 4,580 before vendored-dependency provenance was added.

`docs/m1-backtest.md` records how those numbers came down, and which of the
approaches that look reasonable on paper do not survive contact with real
tarballs.

## What T1 checks

Given a git tag and the release archive published for it, T1 reports:

| Finding | Meaning |
|---|---|
| `archive_only_macro_novel_content` | an m4 macro in the archive but not git, containing lines with no published precedent |
| `archive_only_macro_unknown_name` | an m4 macro no known provider publishes under that name |
| `archive_only_binary` / `archive_only_executable` | binary or executable content absent from git |
| `archive_only_unexplained` | archive-only file matching no release-artifact rule |
| `content_mismatch` | present in both, content differs |
| `patch_modifies_build_input` | the *distribution's* patch series changes a build input |
| `patch_adds_executing_lines` | such a patch adds content that can run at build time |

Archive-only files are accounted for - and dropped below the review threshold -
when they are mechanically generated release artifacts, or when their content
matches something a vendored dependency actually publishes. The latter is what
makes projects that bootstrap gnulib tractable at all; see `docs/m1-backtest.md`.

Severity tracks **build reachability** - how close the file sits to something
that executes - because T1 is a payload-delivery detector. See
`src/osschain/analyze/reachability.py`.

## Status

A research prototype, and an intelligence-gathering aid rather than an accusation
engine. Coverage limits are stated rather than smoothed over: see
[`docs/ecosystem-coverage.md`](docs/ecosystem-coverage.md) for how much of a
distribution can be verified against upstream at all.

**M1 (XZ back-test) passes** - T1 integrity checking.
**M2 (population selection) complete** - 75 monitored source packages from Ubuntu
noble/main, derived from the archive's own DT_NEEDED link graph.
**M3 in progress** - T1b (corpus-only attribution) done; see
[`docs/m3-t1b.md`](docs/m3-t1b.md) for the derivation and the remaining queue.

Reads Ubuntu, Debian and Rocky Linux. A suite is read as all of its pockets, not
just the frozen release index, and the distribution's own patch series is examined
separately from upstream's tarball.

## Setup

```sh
python3 -m venv .venv
./.venv/bin/pip install -e '.[dev]'
./.venv/bin/osschain refdata          # ~1.5 GB of mirrors, ~10 min, once
```

`refdata` clones the projects that publish autotools macros (gnulib, libtool,
gettext, automake, autoconf, autoconf-archive) and builds the provenance corpus
used by T1. Everything is cached under `data/cache/` and is idempotent; add
`--offline` to any command to work from the cache alone.

## Usage

```sh
osschain divergence xz-utils \
    --repo https://github.com/tukaani-project/xz.git --ref v5.6.1 \
    --archive https://example/xz-5.6.1.tar.xz \
    --format markdown --output watchlist.md
```

`--format` is `terminal` (default), `markdown`, `json`, or `html` - the last being
one self-contained file with no scripts and no external requests.

Exit status is 1 when anything is **open**, 0 otherwise. Findings a reviewer has
already settled do not keep a scheduled run red.

## T1b - attribution without git

```sh
osschain scan xz-utils --ref 5.6.1 --archive-path <tarball>
```

Attributes every `.m4` in a release archive against the corpus with no repository
involved, so it reaches the native packages and unresolvable-upstream packages
T1a cannot. It catches the reference case unaided, and costs no clone: 17 control
packages in 13 seconds, offline.

It is a *wider* net, not a sharper one - without git it cannot separate a macro
the project customised from one an attacker modified. See `docs/m3-t1b.md`.

## Continuous operation

```sh
osschain population --save        # M2: derive and store the monitored population
osschain sweep                    # scan the population, report what is new
osschain sweep --output ~/w.html  # ... and write a self-contained report
osschain queue                    # interactive triage of what the sweep stored
```

`sweep` prints only what is **open**, marks what appeared **since the last run**,
and exits 1 when anything is new - so a cron entry stays quiet until something
changes:

```
75 scanned, 57 clean, 34 open, 0 new
```

`queue` is a terminal reader over SQLite. It never scans or fetches; the sweep
does that on its own schedule. The only thing it writes is a triage decision.

```
┌─ osschain · noble ─────────────┬─ m4/pkg.m4 ───────────────────────────────┐
│ 75 pkgs · 34 open · 0 new      │ HIGH · archive_only_macro_novel_content    │
│ ▸ !  example-a         7       │ example-d 2.3.7 · ring1 · upstream         │
│   !  example-b         5       │ ────────────────────────────────────────── │
│   !  example-c   ring0 3       │ 79 of 118 lines appear in no published     │
│   !  example-d         2       │ version of a macro by this name.           │
│      m4/libtool.m4    n=5      │                                            │
│   ▸  m4/pkg.m4       n=79      │   PKG_CHECK_MODULES_STATIC([$1], [$2],     │
│   !  example-e    *mnt 2       │   ... 74 more novel lines                  │
│   !  example-f   ring0 1       │ key 8c41d0be2f7a9e15c3b0847da6e91f2b       │
├────────────────────────────────┴────────────────────────────────────────────┤
│ j/k move  ↵ expand  a accept  r reviewed  u undo  / filter  ? help  q quit  │
└─────────────────────────────────────────────────────────────────────────────┘
```

Package names above are placeholders. Findings this tool produces are **unresolved
signals awaiting human review, not allegations against any project**, so real scan
output is not published here - only the methodology and aggregate counts are.

## Triage

The watchlist is a queue. Without recorded triage state every run re-presents the
same unattributed files and the genuinely new ones are buried among them.

```sh
osschain triage accept <key> --reason "libarchive doc makefiles, from its release script"
osschain triage reviewed <key> --reason "still checking with upstream"
osschain triage list [--package NAME]
osschain triage clear <key>          # return it to the queue
```

Each report prints a `key` per finding. **The key includes the reviewed file's
content hash**, so a decision covers the exact bytes that were read: if the file
changes in a later release the key changes and the finding surfaces again. Use
`--all` on `divergence` to see settled findings too.

```sh
osschain population            # M2: ring model + Step 0 coverage measurement
osschain purge --days 90       # delete stored runs past the retention window
```

`population` reads the Ubuntu archive indices, computes the Ring 0 link closure by
reading `DT_NEEDED` out of shipped .debs with `readelf` (never `ldd`, which would
invoke the loader on a package under suspicion), and reports how much of the
resulting candidate set T1 can actually compare against upstream.

## The M2 result

75 source packages, with `xz-utils` recovered (Ring 0, bus factor 1, top-1 share
0.95). The first run produced 52; adding `Priority: standard` to Ring 1 raised it,
the original definition having undershot a default install by 99 source packages.

Coverage is capped at 74.4%: 17.5% of candidates are native packages with no
upstream artifact to diff, and 8.1% ship an orig tarball built by the maintainer -
including `xz-utils 5.6.1+really5.4.5`, the distribution's response to the very CVE
this project models.

A suite is read as all of its pockets. The release pocket is frozen at release day,
so `-updates` and `-security` are overlaid onto it and the highest version wins -
otherwise the scan examines bytes that are no longer installed anywhere. Seventeen
months into noble, 865 source packages in `main` have moved on and 480 of those to
a different orig tarball.

`docs/m2-population.md` covers why upstream-repository resolution, not the
selection criteria, turned out to be the binding constraint, and what reading the
pockets revealed about where the population's remaining blind spot actually is.
