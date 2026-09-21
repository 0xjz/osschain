# T1b - corpus-only attribution

M3 work queue item 1. Measured 2026-08-09 against the M1 corpus (187,146 published
contents, 2,262 macro names).

Run it with `osschain scan <package> --archive-path <tarball>`.

## Why it exists

T1a asks "is this file in the release but not in git?", which needs the upstream
repository. M2 measured what that costs in reach:

- 17.5% of Ring 0/1 candidates are native packages - no upstream artifact exists
- a further 23% of the rest have no resolvable upstream repository
- `git clone` dominates the runtime cost of the whole pipeline

T1b drops the git side. Open the tarball, take every macro, ask the corpus
directly. It applies to any package that ships a tarball, and it needs no network
at all once the corpus is built.

**It catches the reference case unaided.** `build-to-host.m4` is a name gnulib
publishes, so it is evaluated against gnulib's own history, and it fails with 24
novel lines - with no repository anywhere in the picture.

## Verdicts

| verdict | meaning | surfaced |
|---|---|---|
| `published` | sha256 matches published content | no |
| `toolchain_variant` | no exact match, but zero novel lines against that name's history | no |
| `known_name_novel_content` | a published name, carrying lines no published version has | **HIGH** |
| `unpublished_name_published_content` | content largely published, under a name no provider publishes | **HIGH** |
| `project_local` | unknown name, content mostly unpublished - the project's own macro | no |

## The precision limit, stated plainly

**Without git, a macro the project customised is indistinguishable from one an
attacker modified.** xz 5.6.1 ships:

```
m4/getopt.m4          21 novel lines   overlap 0.553
m4/build-to-host.m4   24 novel lines   overlap 0.758
```

Neither the novel-line count nor the overlap separates them. The first is a
customisation xz made deliberately and committed - its own excerpt says so
(`# getopt.m4 serial 49 (modified version)`). The second is CVE-2024-3094.

The git tree is exactly what tells them apart, which is why T1a rates this shape
CRITICAL and T1b rates it HIGH. **T1b is a wider net, not a sharper one.** Use it
where T1a cannot reach; prefer T1a where it can.

In practice the excerpt resolves most of these in seconds - of xz 5.6.1's five
findings, three are a single added `dnl SPDX-License-Identifier:` line and one
announces its own modification in a comment.

## The serial axis resolves the precision limit

A macro declares its own version in its header - `# build-to-host.m4 serial 30`,
or across two lines as `# build-to-host.m4` / `# serial 5`. `aclocal` resolves
duplicate macros by preferring the **highest serial**, so a poisoned local copy
has to out-rank whatever is installed in `/usr/share/aclocal/` to be the copy that
reaches `configure`. Inflating the serial is not incidental to the attack; it is
required by it.

```
xz 5.6.1 m4/build-to-host.m4   declares serial 30   gnulib has published 1-5
xz 5.6.1 m4/getopt.m4          declares serial 49   gnulib has published up to 53
```

xz customised `getopt.m4` heavily - 21 novel lines - and kept a serial its
publisher actually issued. The backdoor could not.

Measured across 2,106 serial-declaring macros in 17 control packages: **every one
was within its publisher's range, zero exceptions.** The backdoor is the only
observed case of a macro claiming a version nobody published.

This is an axis *independent* of the novel-line test - one asks whether the
content was published, the other whether the claimed version exists - so their
agreement is a conjunction rather than a stronger threshold. T1b escalates a HIGH
finding to CRITICAL only when both fire, which separates the payload from the
customisation:

| | novel lines | overlap | serial | T1b severity |
|---|---|---|---|---|
| `build-to-host.m4` | 24 | 0.758 | **30 / 5 ahead** | **CRITICAL** |
| `getopt.m4` | 21 | 0.553 | 49 / 53 ok | HIGH |

Limits: about half of published macros declare no serial at all (1,254 names of
2,262 in the corpus), and absence is not evidence. For a frequently revised macro
an attacker can pick a number inside the published range - at the cost of possibly
losing the precedence fight that motivated the change. A stale corpus would report
legitimately newer macros as ahead; zero occurred here, but the risk scales with
how far behind the mirrors are.

Upstream reached the same conclusion independently: gnulib's commit `b744688d95`,
*"Make the serial numbers in \*.m4 files effective"*, lands on 2024-04-04 - days
after the incident.

## Renaming does not evade the name check

The obvious attack on a name-keyed check is to not use a published name. Then the
known-name branch never fires.

Content still gives it away. A relabelled published macro carries mostly published
lines; a project's own macro does not. Measured over **3,254 macros in 17 control
packages**, for macros whose name no provider publishes:

| | published-line overlap |
|---|---|
| control macros, median | 0.062 |
| control macros, 90th percentile | 0.316 |
| control macros, only one above 0.70 | 0.972 (`findutils m4/mkinstalldirs.m4`) |
| backdoored `build-to-host.m4`, renamed to anything | **0.758** |

The threshold is `RELABEL_OVERLAP = 0.70`. The single control macro above it is a
corpus gap - `mkinstalldirs.m4` really is published content - not an anomaly.

Note the asymmetry this creates for an attacker: keep the published name and the
novel-line test fires; change the name and the overlap test fires; write a wholly
original macro and there is nothing published to hide among, which is what T1a
catches as an archive-only file. Each escape route leads into a different check.

## Volume

17 control packages, whole tarballs, **no clone and no network**:

```
17 packages, 16 signals, 13s total
   9  known_name_novel_content
   7  unpublished_name_published_content
```

Under one signal per package, against T1a's ~14 - because T1b asks a much narrower
question. They are not substitutes and the counts are not comparable.

Per-release diffing is informative on its own: xz 5.6.1 produces 5 findings and
5.4.5 produces 1, and the difference is the backdoor plus three added SPDX header
lines.

## Run over M2's population (M3 item 10)

The milestone's actual definition, done 2026-08-09. 52 source packages from Ubuntu
noble/main, orig tarballs fetched from the archive.

```
52 packages, 316 MB of tarballs, 14s of analysis
43 signals, all HIGH, zero CRITICAL
27 packages clean, 25 with at least one signal
```

**Zero CRITICAL means no macro anywhere in the population declares a serial its
publisher never issued.** Combined with the 17 control packages, the serial axis
has now been exercised over 69 real packages with no false positive.

The sweep found two defects in T1b, both fixed:

- `aclocal.m4` was excluded only at the top level, so gettext's five nested
  copies (`gettext-runtime/aclocal.m4` and friends) were attributed as if they
  were hand-written macros. It is generated by concatenating the macros it
  includes, so this re-reported content already attributed at its source.
- Bison ships parser skeletons under `data/skeletons/*.m4` - m4 templates, not
  autoconf macros - which produced 976, 499 and 384 novel lines each. A `.m4`
  file that defines no `AC_DEFUN`/`AC_PREREQ`/`m4_define` is now not treated as a
  macro at all.

Together those accounted for 8 of the original 48 signals.

### What the remaining 43 are

`m4/libtool.m4` alone is **16 of 43**, and the novel lines identify themselves:

```
# flang / f18. f95 an alias for gfortran or flang on Debian
flang* | f18* | f95*)
```

That is a Debian patch. These are distribution-patched libtool copies, and
pristine libtool git will never contain them. Testing the fix directly - Debian's
`libtool` 2.4.7-7 `/usr/share/aclocal/libtool.m4`, 4,999 lines:

| package | novel now | novel with the .deb corpus |
|---|---|---|
| control A | 13 | **0** |
| control B | 13 | **0** |
| control E | 18 | 5 |
| control F | 77 | 77 |

So harvesting distribution `.deb` macro copies (work queue item 5) is confirmed as
the right fix for the dominant noise source, and confirmed as *partial* - control F
ships a libtool variant that is neither pristine upstream nor Debian's, and one
`.deb` version does not cover the range of libtool builds in the wild.

## T1a over the population, and the distro macro corpus (items 5 and 10)

Both run 2026-08-10.

### Distribution macro corpus

`/usr/share/aclocal/*.m4` harvested from libtool, gettext, pkgconf,
autoconf-archive and intltool packages - the target suite's own .debs plus a
spread of versions from snapshot.debian.org. 4,234 macro copies folded in.

Taking the *newest* N snapshot versions was the wrong sampling and cost a round
trip: Debian's current libtool is 2.5.4 while Ubuntu noble ships 2.4.7-7, so
newest-N missed the version that actually built the tarballs under analysis. The
collector now spreads across the version range and also folds in every .deb
already in the cache, which by construction includes the target suite's.

Effect on the population, `m4/libtool.m4` novel lines:

| package | before | after |
|---|---|---|
| control A | 13 | **0** |
| control B | 13 | **0** |
| control C | 16 | 3 |
| control D | 16 | 3 |
| control E | 18 | 5 |
| control F | 77 | 77 |

T1b over the 52-package population: **43 -> 36 signals, 27 -> 31 packages clean.**
Control F is unmoved: it ships a libtool that is neither pristine upstream nor any
Debian build sampled, and no amount of Debian versions will cover a macro that
came from somewhere else.

A second correction came out of this. Adding pkgconf's macros made `pkg.m4` a
*known* name, which converted four previously-silent `project_local` files into
surfaced findings. **Widening the corpus can raise the signal count**, because a
name that nobody published is unattributable while a name that somebody published
becomes checkable. That is the correct direction - it is coverage, not noise -
but it means corpus growth cannot be evaluated on total signal count alone.

### T1a over the population

| | |
|---|---|
| packages T1a could run on | **40 / 52 (77%)** |
| runtime | 273 s |
| signals | **1,232** |
| of which `archive_only_unexplained` | 1,177 (96%) |

Clones are `--depth 1 --branch <tag>` with blobs: T1a needs exactly one tree, so a
full mirror is waste. M2's blobless shallow clones cannot serve it.

The 12 packages T1a could not reach match M2's Step 0 prediction almost exactly -
10 had no tag matching their Debian version, and the list is the version-mangled
one: `xz-utils` (5.6.1+really5.4.5), `libxml2` (2.9.14+dfsg), `popt` (1.19+dfsg),
`nettle`, `mawk`, `liblocale-gettext-perl`. **The reference package is again among
the unreachable**, for the reason M2 recorded.

**1,232 signals is not a queue.** 96% are `archive_only_unexplained`, which is the
gnulib-bootstrap and generated-file problem from M1 reproduced at population
scale: `patch` alone contributes 88 (87 files in git, 529 in the tarball). Work
queue items 3 and 4 - recognising `gnulib-tool` output structurally, and adding
the remaining provider corpora - are what this number is waiting on. Reporting it
untreated is the honest position: nothing was suppressed to make it look better.

The contrast is the useful result:

| | T1b | T1a |
|---|---|---|
| packages reached | 52 / 52 | 40 / 52 |
| runtime | 14 s | 273 s |
| network | none | clone per package |
| signals | 36 | 1,232 |
| question asked | is this macro's content published? | is any file here absent from git? |

## Item 3 was mis-specified, and what the 1,232 actually were

The queue said "gnulib-tool output structural recognition". Measured against the
population, `gnulib-tool` output is **13 of 1,177** unexplained findings. The item
would have been near-worthless as written.

The real composition, and the first surprise: **gettext alone is 941 of 1,177
(80%)**. It is the publisher of much of the corpus and vendors gnulib into three
separate subtrees. Excluding it, 236 findings across 19 packages.

What those 236 are: build-time generated sources - bison/flex output
(`src/parse.c`, `src/scan.c`), SWIG bindings, gperf output
(`lib/iconv_open-*.h`), generated Unicode tables (`lib/*.tab.i`), nroff-rendered
man pages (`less.man`). Not gnulib-tool output.

Two approaches were measured before building anything:

- **Self-declared generator banners** (`Generated by`, `DO NOT EDIT`): 14%
  coverage. Rejected as a primary mechanism - too thin, and the banner is
  attacker-controllable.
- **Extending the novel-line test from macros to all vendored files**: the fix.

### Why exact hashing fails on vendored sources

gettext ships `gnulib-lib/c-ctype.h` matching **none** of gnulib's 37 published
versions byte for byte. Same for `attribute.h` (35 versions) and `alloca.in.h`
(30). Consumers re-word licence headers - gettext carries GPL where gnulib
publishes LGPL - so hash attribution cannot work, while the same per-line union
that attributes macros can.

Line-indexing every published file rather than only macros costs little, because
the corpus build already reads those blobs: 2,265 -> **11,902 indexed names**,
index 2.2 MB -> 21 MB.

### Comments are the difference

Indexing alone changed almost nothing (1,232 -> 1,227): the drifted files have
1-3 novel lines and `novel_count == 0` is too strict for source. The novel lines
turned out to be licence text:

```
gettext-runtime/gnulib-lib/c-ctype.h    novel 1 / 320
    the Free Software Foundation; either version 3 of the License, or
gettext-runtime/gnulib-lib/attribute.h  novel 3 / 159
    under the terms of the GNU General Public License as published
```

Rather than raise the threshold - the thing this project avoided doing for
macros - count only novel lines **outside a comment**. A comment cannot execute,
which is the same reasoning severity already uses. Block comments are tracked,
because a re-worded header's continuation lines carry no marker of their own.

| | novel == 0 | novel-outside-comments == 0 |
|---|---|---|
| gettext (400 checked) | 148 | **290** |
| patch (290) | 194 | **276** |
| make-dfsg (90) | 46 | **74** |

### Result

**T1a over the population: 1,232 -> 536 signals**, 15/40 packages clean.
gettext is still 394 of the 536; excluding it, **142 across 39 packages - 3.6
per package**, which is a queue.

M1 is unchanged: xz 5.6.1 still 1 signal, 5.4.5 still 0.

Still open: gettext's 394, and the macro path still uses strict `novel_count`
rather than the comment-aware count. Applying comment-awareness to macros would
silence xz's `ax_pthread.m4`/`posix-shell.m4`/`visibility.m4` findings, whose only
novel line is an added `dnl SPDX-License-Identifier:` - a further T1b reduction
that has not been made because it changes the M1 acceptance surface.

## Limitations

- **Macros only.** T1b says nothing about non-macro files. A payload in a shell
  script, a generated `configure`, or a source file is invisible to it. T1a covers
  archive-only files of any kind.
- **`project_local` is a floor, not a clearance.** A wholly original malicious
  macro looks exactly like a project's own. T1b cannot resolve it and does not
  pretend to; that case needs a git tree.
- **Corpus coverage bounds it.** A macro from a provider not mirrored reads as
  `project_local` if its content is unpublished, or trips the overlap threshold if
  it is published elsewhere. M3 items 3 and 4 widen the corpus.
