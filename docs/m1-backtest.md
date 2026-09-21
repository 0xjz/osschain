# M1 - the XZ back-test

What T1 had to get right, what it took, and which reasonable-sounding approaches
failed against real artifacts.

## Result

| Release | Signals requiring review | Finding |
|---|---|---|
| xz 5.6.1 | 1 | `m4/build-to-host.m4` |
| xz 5.6.0 | 1 | `m4/build-to-host.m4` |
| xz 5.4.5 (clean control) | 0 | - |

The finding carries the 24 lines with no published precedent, which are the
CVE-2024-3094 injection itself:

```
  gl_[$1]_config='sed \"r\n\" $gl_am_configmake | eval $gl_path_map | $gl_[$1]_prefix -d 2>/dev/null'
```

## Artifacts

The GitHub releases for xz 5.6.0/5.6.1 were removed when the repository was
suspended, so the backdoored tarballs come from `snapshot.debian.org`, which keeps
the `.orig.tar.xz` and its upstream `.asc` signature:

| File | sha256 |
|---|---|
| `xz-utils_5.6.0.orig.tar.xz` | `cdafe1632f139c82937cc1ed824f7a60b7b0a0619dfbbd681dcac02b1ac28f5b` |
| `xz-utils_5.6.1.orig.tar.xz` | `f334777310ca3ae9ba07206d78ed286a655aa3f44eec27854f740c26b2cd2ed0` |
| `xz-utils_5.4.5.orig.tar.xz` | `da9dec6c12cf2ecf269c31ab65b5de18e8e52b96f35d5bcd08c12b43e6878803` |

Upstream git (`github.com/tukaani-project/xz.git`) still carries the `v5.6.0`,
`v5.6.1` and `v5.4.5` tags.

## Getting from 176 signals to 1

A plain file-set diff of git `v5.6.1` against the 5.6.1 tarball yields **176**
findings - 510 files in git, 708 in the tarball. Four things had to be resolved,
and two of the obvious answers are wrong.

### 1. Name-based m4 whitelisting admits the backdoor

The tarball ships 26 files under `m4/`; git carries 11. The 15 tarball-only ones
include `libtool.m4`, `gettext.m4`, `po.m4`, `iconv.m4`, `nls.m4`, `lib-ld.m4`,
`lib-link.m4`, `lib-prefix.m4`, `intlmacosx.m4`, `progtest.m4`,
`host-cpu-c-abi.m4` - and `build-to-host.m4`.

The clean 5.4.5 tarball ships **the same set minus `build-to-host.m4`**. So the
backdoor is not distinguishable by directory, by "is this file generated", or by
whether the project commits its macros: it sits in exactly the population that a
whitelist is built to suppress.

And `build-to-host.m4` is a genuine gnulib module. Any rule of the form "m4 files
provided by gnulib/gettext/libtool are expected" whitelists it by name. **This is
the trap the XZ delivery was designed around**, and it is why `analyze/autotools.py`
refuses to whitelist macros by name.

### 2. Exact content provenance is correct but far too strict

Hashing every version of every `m4/*.m4` file ever committed to gnulib, libtool,
gettext, automake, autoconf and autoconf-archive gives a corpus of **39,017**
distinct macro contents. Against it, 14 of xz's 16 archive-only macros verify
exactly. Two do not: `build-to-host.m4` and `libtool.m4`.

`libtool.m4` is not an anomaly of xz. Across 18 independent control packages,
**every single one** ships a `m4/libtool.m4` matching no pristine libtool release.
`libtoolize` copies whatever libtool build the release manager happened to have -
an upstream release, a distribution-patched one, or a git snapshot - and each is
byte-unique. Exact matching alone produces one false positive per autotools
package, forever.

### 3. Cross-package corroboration does not rescue it

The natural next idea: a macro shipped byte-identically by many unrelated projects
is toolchain output, not project content. Measured on 18 era-matched control
tarballs, this works in general - 469 of 2,012 distinct macro contents appear in
two or more packages - but it fails precisely where it is needed:

```
libtool.m4 variants across 6 libtool-using control packages:
  1cb252e19bd1 x1 [control A]     a0d44f9e9c46 x1 [control B]
  c1a4cfb2c1da x1 [control C]     38a99c1d5072 x1 [control D]
  0db535092aad x1 [control E]     1451e6371070 x1 [control F]
```

Six packages, six distinct hashes, zero overlap. Corroboration also requires the
control corpus to be *contemporaneous* with the release under test: run against
2025-26 tarballs, nothing matched at all.

Distribution packages are a partial fix and worth keeping in mind for M3 - Debian's
`libtool` 2.4.7-4 through 2.4.7-8 all ship the identical
`/usr/share/aclocal/libtool.m4`, which is exactly the copy one control package shipped
(`38a99c1d5072`). It does not cover xz, whose libtool.m4 is `serial 59`, newer than
any 2.4.7 release.

### 4. What actually separates them: novel lines

Drop the file-level question and ask a line-level one. For a macro that does not
match exactly, how many of its lines have **never appeared in any published version
of a macro by that name**?

| File | Lines | Novel | Nearest-version similarity |
|---|---|---|---|
| xz 5.6.1 `m4/libtool.m4` | 7,628 | **0** | 0.9999 |
| xz 5.6.1 `m4/build-to-host.m4` | 98 | **24** | 0.7315 |

Zero. Across 837 historical versions of `libtool.m4`, every line of the copy xz
shipped already existed upstream - it is a recombination, which is exactly what a
distribution-patched or snapshot toolchain produces. The backdoored macro had to
introduce its payload, and the payload is 24 lines that exist nowhere.

This also beats the metrics that merely correlate. Nearest-version *size* delta
separates the two cases by four orders of magnitude (20 bytes vs 1,162), and line
similarity by 0.9999 vs 0.7315 - but both are continuous, threshold-dependent, and
an attacker controls file size. Novel-line count has a natural threshold at zero.

### 5. The gnulib bootstrap model breaks the premise

Running T1 over 11 control packages with their real git histories exposed a
failure mode that xz does not have. sed 4.9 has **145 files in git and 1,018 in
the tarball**; 333 of the difference is `gnulib-tests/` and 223 is `lib/`. Nine of
the eleven controls looked like this, for a combined **4,580** signals.

Nothing was wrong with the diff. Projects that run `./bootstrap` vendor gnulib at
release time and commit none of it, so for those paths **the git tree is simply
not a superset of the tarball** and no autotools whitelist can make it one.

The fix is the same mechanism widened rather than a new one: extend the corpus
from "macros gnulib publishes" to "everything gnulib publishes" - `lib/`,
`build-aux/`, `tests/`, `modules/`, `top/` - and account for a vendored file by
exact content match, exactly as for a macro. The corpus grows from 39,017 to
187,146 distinct published contents and takes about ten minutes to build once.

| | Control-set signals |
|---|---|
| before | 4,580 |
| after | **144** |

The XZ result is unchanged: still 1 signal on 5.6.0 and 5.6.1, still 0 on 5.4.5.

What remains is genuinely unaccounted for rather than suppressed - 117
`archive_only_unexplained` (dominated by `lib/gnulib.mk`, `gnulib-tests/gnulib.mk`
and `po/Makevars`, which `gnulib-tool` generates per project and which therefore
match nothing published), 18 macros with no known provider (mostly
`gnulib-comp.m4`), and 2 distribution-patched `libtool.m4` copies. Recognising
`gnulib-tool` output structurally is M3 tuning work.

### 6. Reachability, not more path rules

The remaining 129 archive-only files are Doxygen output under `doc/api/`,
po4a-generated man page translations under `po4a/man/`, rendered PDFs and
`.txt` man pages. No path whitelist would have anticipated that set, and growing
one package by package grows it in the direction an attacker wants.

Instead, severity tracks how close a file sits to something that executes
(`analyze/reachability.py`). An archive-only `.html` under `doc/` is
informational; an archive-only `.m4`, `.sh` or `Makefile` is critical; an
executable bit escalates regardless of location. This is a property of the file,
not a list of exceptions.

## Limitations

These are properties of the approach, not gaps to be closed later.

- **Generated files are unverified.** The modified `build-to-host.m4` was reflected
  into the shipped `configure`, and T1 does not check `configure`'s content at all -
  it accepts it by name. Verifying it would require reproducing the exact autotools
  toolchain the release manager ran. T1 catches the macro, not its output; had the
  attacker patched `configure` directly and left `m4/` alone, T1 as written would
  have missed it.
- **The novel-line test detects addition.** A payload assembled entirely from lines
  that already appear elsewhere in that macro's history, or one that works by
  deleting lines, does not raise the novel-line count.
- **Corpus coverage bounds precision, not recall.** A macro from a provider not in
  the corpus reports as `archive_only_macro_unknown_name` - a review priority, not
  a conclusion. Measured across the control set, roughly 4% of all m4 files are
  unverified this way, dominated by project-owned macros (which are in the
  project's own git and so never reach this check), `gnulib-comp.m4`/`gnulib-cache.m4`
  generated per-project by `gnulib-tool`, and macros from providers not yet
  mirrored (`pkg.m4` from pkg-config, `gtk-doc.m4`). Adding those providers is
  M3 tuning work.
- **The control set is small.** 18 packages for the macro measurements, 11 with
  full git histories for the end-to-end run. Enough to show the failure modes above
  are structural rather than xz-specific; not enough to state a false-positive
  rate. M3 exists to establish that against M2's population.
- **Corpus breadth cuts both ways.** Accepting any content gnulib ever published
  as an explanation is what made the control set tractable, and it widens what T1
  treats as unremarkable. The trade is deliberate: an attacker would have to make
  their payload byte-identical to content gnulib actually published, which is to
  say benign.

## Reproducing

```sh
./.venv/bin/osschain refdata            # build the corpus (once, ~10 min)
./.venv/bin/osschain divergence xz-utils \
    --repo-path data/cache/git/xz.git --ref v5.6.1 \
    --archive-path data/cache/tarball/xz-utils_5.6.1.orig.tar.xz
```

The offline version of this test, reduced to pinned fixtures, is
`tests/test_divergence.py`.
