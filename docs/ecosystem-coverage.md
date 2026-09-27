# How much of a distribution can be checked against upstream?

A measurement, not a tool description. The question is narrow and answerable:

> For the source packages in Ubuntu 24.04 (noble) `main`, what share can have their
> release artifact compared against what upstream actually published?

This matters because comparing the two is the check that would have caught the XZ
backdoor (CVE-2024-3094). The payload shipped in the release tarball and never
appeared in the project's git tree, so the detection is an asymmetry between two
artifacts - and it is only available for packages where both artifacts exist and can
be located. Establishing what fraction that is turned out to be a larger piece of
work than performing the comparison.

Every figure below comes from a dated run recorded in
[`m2-population.md`](m2-population.md) or [`m3-t1b.md`](m3-t1b.md). Where a number
would help and no measurement exists, that is said rather than estimated.

---

## Method

Ubuntu noble `main`, amd64: **2,390 source packages, 6,099 binary packages**
(measured 2026-08-06).

For each source package the archive states enough to classify what a comparison
would even mean. A Debian-family source package is either *native* - the whole tree
is the distribution's, with no upstream/downstream split - or it carries an
`.orig.tar.*` component. When it carries one, that component is either the archive
upstream published, or an archive assembled downstream by the package maintainer.
Those three cases support different checks, and conflating them would make a
comparison mean different things for different packages without saying so.

The classification is called Step 0 because it runs before any scoring: there is no
point ranking packages by risk before knowing which of them can be examined.

## Result: three bases, and only one of them is the straightforward case

Of the 160 Ring 0 and Ring 1 candidates, 132 are comparable at all:

| basis | n | share | what a comparison means |
|---|---|---|---|
| `upstream` | 119 | **74.4%** | the orig tarball is what upstream published; the check applies as designed |
| `none` | 28 | 17.5% | native package; no upstream/downstream split exists to diff |
| `maintainer` | 13 | 8.1% | the orig tarball was constructed downstream |

**74.4% is the ceiling for "upstream tarball against upstream git", and it is a
ceiling rather than a current score.** It is not reduced by any shortcoming in the
comparison; it is the share of packages for which the two artifacts the comparison
needs both exist.

The 17.5% is not a gap to be closed. A native package has no upstream artifact,
because the distribution is upstream. Asking for one is asking the wrong question.
A different question remains answerable for those packages - the archive tarball can
be compared against the *packaging* project's own git history, which verifies the
distribution's release process rather than upstream's - and that is a separate check
against a separate baseline.

The 8.1% is the interesting case. Ten of those thirteen are `+dfsg` repacks, where
material that cannot be distributed is removed from the upstream archive. That is
routine practice, and because the edit is *subtractive* by construction, an
*addition* found in such a tarball has no generation-process explanation available
to it. The basis is therefore kept and labelled separately rather than merged into
the primary one: the producer of the artifact differs, and so does what a finding
means. A finding here says an artifact is unexplained. It says nothing about the
person who assembled it.

## The reference package is in the 8.1%

```
xz-utils  5.6.1+really5.4.5-1
```

Ubuntu's response to CVE-2024-3094 was to ship an older upstream release under a
higher version number, so that package managers would treat the fix as an upgrade.
A consequence is that its orig tarball corresponds to no upstream tag named for its
version.

The package that motivates this entire exercise is therefore not verifiable by the
primary basis. Reading that as a defect in the tool would be the wrong conclusion:
version-mangling is a legitimate and sometimes necessary response to an incident,
and the measurement is reporting a true property of the artifact. But it does mean
that a coverage figure and a *usefulness* figure are not the same number, and that
incident response is disproportionately likely to land outside the easy case.

## The binding constraint was not the basis - it was locating upstream at all

The comparison needs the upstream git history. Finding where that history lives was
assumed to be plumbing. It was the largest gap in the exercise.

| method | resolved | of 132 comparable |
|---|---|---|
| archive metadata (`Homepage`, `Vcs-*`) pointing at a forge | 26 | 20% |
| + `debian/upstream/metadata` (DEP-12 `Repository:`) and `debian/watch` | 77 | 58% |
| verified live with `git ls-remote` | 66 | 50% |
| + a curated table for packages with no machine-readable pointer | **102** | **77%** |

Two things in this table are worth separating out.

**`Vcs-Git` does not name upstream.** It names the packaging repository - salsa
.debian.org for 7 of the candidates. Comparing a release tarball against it would
verify Debian's packaging history while appearing to verify upstream's source
history. It is rejected outright rather than used as a fallback, because the failure
would be silent: the comparison would succeed, produce plausible output, and answer
a different question than the one asked.

**Automated resolution is weakest where the packages matter most.** Ring 0 - the
dynamic link closure of `sshd`, `systemd` and `dbus`, the pre-authentication surface
running as root - resolves at 44%, against Ring 1's 52%. The packages with no
machine-readable upstream pointer are:

```
openssh  openssl  glibc  pam  krb5  zlib  pcre2  expat  xz-utils
libcap2  audit  apparmor  e2fsprogs  lvm2  keyutils  libgpg-error  libzstd
```

These are long-established projects that predate the DEP-12 convention and do not
live on a forge whose URL can be guessed from a package name. A further five have no
public git history at all, which is itself a recorded property rather than a
resolution failure.

Without curation, `xz-utils` drops out of its own population - not for failing any
risk criterion, but because its source location is recorded nowhere in the archive
in machine-readable form.

## The DEP-12 field, as a matter of fact

`debian/upstream/metadata` is a per-package YAML file, standardised as DEP-12, whose
`Repository:` field names the upstream version control repository. Two properties of
it are relevant to the measurement and both are verifiable:

- The file is **optional**, and so is the field within it. Nothing in the archive's
  acceptance process requires either.
- lintian, Debian's package checker, emits
  `upstream-metadata-missing-repository` at severity **info** - its lowest
  classification, below both `warning` and `error`, and not surfaced by default in
  many workflows.

So the 58% figure above is not a compliance shortfall against a requirement. It is
the observed adoption rate of an optional field, which is a different thing, and the
measurement does not imply that any package is out of order for lacking it.

What the measurement does establish is narrower and does not depend on anyone's
obligations: for a substantial share of the most security-relevant packages in the
archive, the location of upstream's source cannot be determined from archive
metadata alone. Any verification effort built on that metadata inherits the gap,
whoever runs it.

## A suite is not one index

A second coverage question is temporal rather than structural, and it is easy to get
silently wrong.

`dists/noble/main` is the *release* pocket: a snapshot of release day, frozen and
never updated. Fixes published afterwards land in `-updates` and `-security`, and
apt merges all of them and installs the highest version available. Reading the
release pocket alone therefore examines bytes that are no longer installed anywhere.

Measured on noble/main, seventeen months after release:

| | count |
|---|---|
| source packages, release pocket alone | 2,390 |
| with `-updates` and `-security` overlaid | 2,612 |
| version has moved on since release | 865 |
| ... to a different upstream version, so a different orig tarball | 480 |
| ... to a Debian revision only, so the same orig tarball | 385 |

The reference package appears here too. The release pocket carries
`xz-utils 5.6.1+really5.4.5-1`; what is actually installed is `-1ubuntu0.3`. The
pocket that necessarily collects incident response is the one a release-pocket-only
reading does not see.

The 385 revision-only updates are the more interesting half. Their orig tarball is
byte-identical, so a check that reads the upstream artifact correctly finds nothing
new - while the change itself sits entirely in the `.debian.tar.xz` patch series.
Restricted to the 75 monitored packages, **29 of 75** were updated this way. For
core system packages, backporting a fix as a patch rather than moving upstream is
the normal stable-release practice, which means that for exactly the packages with
the highest criticality, the modified content is the part an upstream-artifact check
does not read.

## The ceiling is a property of the ecosystem, not of Ubuntu

Running the same Step 0 classification against Debian trixie `main` (measured
2026-09-28) gives:

| basis | Ubuntu noble | Debian trixie |
|---|---|---|
| `upstream` | 74.4% | 72.6% |
| `none` (native) | 17.5% | 22.1% |
| `maintainer` | 8.1% | 5.3% |

The two archives are related but not identical - Debian `main` carries 37,591 source
packages against Ubuntu `main`'s 2,390, because the two projects draw the
main/universe line differently - and the candidate sets differ in size accordingly.
The proportions nonetheless land within two percentage points of each other.

That is worth stating precisely because the obvious reading of a single-distribution
figure is that it describes that distribution. It does not appear to. The share of
packages whose release artifact can be compared against upstream looks like a
property of how the Debian-family source-package format relates to upstream release
practice, and it reproduces across two independently maintained archives.

## What this does not measure

Stating the boundaries, since a coverage figure invites over-reading:

- **It is not a defect rate.** Nothing here counts compromised packages. It counts
  how many packages a particular comparison is *available* for.
- **It says nothing about upstream integrity.** The comparison verifies that a
  distribution's artifact matches what upstream published. If upstream's own
  published artifact carries a payload - which is what happened in the reference
  case - then every distribution that faithfully repackages it agrees with upstream
  and with each other. Debian and Fedora both shipped the poisoned xz 5.6.1.
- **Ring membership is a property of one suite at one moment.** The measured link
  closure of noble's `sshd` contains no `libsystemd.so.0` and therefore no
  `liblzma.so.5`: the specific path the reference attack travelled does not exist in
  the suite measured. Populations have to be recomputed per suite.
- **The wide-scan clean rate is not reported here.** A sweep across all of noble
  `main` has been run, but its result is recorded only in a working file that is not
  published, so there is no citable figure. TODO: publish that run or re-measure it
  for this document.

## Reproducing it

The classification is one command and needs no credentials:

```sh
osschain population --component main                  # Ubuntu noble
osschain population --distro debian --component main  # Debian trixie
```

It reads the archive indices, computes the Ring 0 closure by reading `DT_NEEDED` out
of shipped `.deb` files with `readelf` - never `ldd`, which would invoke the dynamic
loader on a package under examination - and prints the Step 0 basis breakdown
directly. Adding `--save` additionally resolves upstream repositories and records
the population; that step makes network requests to forges and takes a few minutes.

Archive indices are about 3.5 MB and cached; the Ring 0 closure downloads roughly
21 MB of `.deb` files. Nothing in this document requires a GitHub token, and the
underlying data is public, so the figures are checkable independently of this tool.
