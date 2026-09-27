# M2 - Population selection

Target: Ubuntu 24.04 LTS (noble), `main`, amd64 - 2,390 source packages,
6,099 binary packages. Measured 2026-08-06.

The deliverable is the reasoning, not the list. The list regenerates; what follows
is what the run revealed about the criteria and about the data they depend on.

## Result

**52 source packages.** The count is an output. No criterion was chosen to reach
it. Every figure below is from this run; the population was later widened to 75 by
adding `Priority: standard` to Ring 1, which is recorded at the end of this page.

| stage | count | |
|---|---|---|
| noble main source packages | 2,390 | |
| Ring 0 + Ring 1 candidates | 160 | 32 selected by Ring 0, 128 by Ring 1 |
| comparable (Step 0) | 132 | 28 native packages have no basis at all |
| upstream repository usable | 102 | 77% of comparable |
| passing `bus_factor <= 2 OR top1_share > 0.7` | 47 | |
| plus dormant upstreams (0 commits / 24 months) | 5 | |
| **final population** | **52** | Ring 0: 10, Ring 1: 42 |

The reference case is recovered:

```
ring0  maintainer  xz-utils  commits=426  authors=16  bus_factor=1  top1_share=0.95
```

liblzma was critical *and* concentrated, and both halves of the intersection show
up in the measurement.

## Step 0 - the coverage ceiling

Run before anything else, because it bounds what T1 can ever check.

| basis | n | share | meaning |
|---|---|---|---|
| `upstream` | 119 | 74.4% | orig tarball is what upstream published - M1's check applies as built |
| `none` | 28 | 17.5% | native package; no upstream/downstream split exists to diff |
| `maintainer` | 13 | 8.1% | orig tarball was constructed downstream |

**74.4% is the hard ceiling for "upstream tarball vs upstream git".** Adding a
second comparison basis for the `maintainer` class raises it to 82.5%. The
remaining 17.5% is not a gap to close: a native package has no upstream artifact,
so there is nothing to compare and no amount of engineering changes that.

### The second basis expands the threat model

For the 13 `maintainer` packages the orig tarball was built by the Debian/Ubuntu
maintainer - `+dfsg` repacks (10), `+ds` (1), `.dfsg` (1), and one `+really`.
T1 can still diff those against upstream git, but the artifact under verification
was produced by the maintainer, so **the maintainer is inside the verification
scope**. That is a deliberate expansion, stated here rather than discovered later.

The `+really` case is `xz-utils` itself:

```
xz-utils  5.6.1+really5.4.5-1
```

Ubuntu's response to CVE-2024-3094 was to ship an older upstream under a higher
version number. The reference package is therefore *not* verifiable by the primary
basis - its orig tarball corresponds to no upstream tag named for its version. The
one package this project exists to catch sits in the 8%.

## The real bottleneck is upstream resolution, not the criteria

Procedure step 3 - "resolve each source package to its upstream repository" - was
assumed to be plumbing. It is the largest gap in M2.

| method | resolved | of 132 comparable |
|---|---|---|
| archive metadata (`Homepage`, `Vcs-*`) pointing at a forge | 26 | 20% |
| + `debian/upstream/metadata` (DEP-12 `Repository:`) and `debian/watch` | 77 | 58% |
| verified live with `git ls-remote` | 66 | 50% |
| + curated table for packages with no machine-readable pointer | **102** | **77%** |

Two things this measurement says:

**`Vcs-Git` is not upstream.** It points at the packaging repository -
salsa.debian.org for 7 candidates. Comparing a release against it would verify
Debian's packaging history, not upstream's source history, so it is rejected
outright rather than used as a fallback.

**Automated resolution is worst where it matters most.** Ring 0 resolves at 44%
against Ring 1's 52% - no better, and the misses are:

```
openssh  openssl  glibc  pam  krb5  zlib  pcre2  expat  xz-utils
libcap2  audit  apparmor  e2fsprogs  lvm2  keyutils  libgpg-error  libzstd
```

These are old, established projects that predate DEP-12 and do not live on a forge
whose URL can be guessed. **Without curation the reference case drops out of its
own population** - not because it failed a criterion, but because nothing in the
archive says where its source lives.

`CURATED_UPSTREAM` in `analyze/population.py` therefore carries 39 manually
established, remote-verified repository URLs. Curating *where upstream lives* is
data acquisition; it changes which packages can be examined, never which ones
qualify. Five packages are recorded in `NO_PUBLIC_UPSTREAM_GIT` instead - db5.3,
tcp-wrappers, netcat-openbsd, linux-atm, gmp - because no public git history
exists to compare against. "Upstream publishes no history" is itself a
precondition worth carrying forward.

17 further repositories resolved but failed to clone (dead URLs, moved projects,
hosts requiring authentication), which is why 102 is usable rather than 119.

## Ring 0 is worth its cost, but not for the reason expected

Ring 0 - the DT_NEEDED link closure of sshd, systemd and dbus - cost 83 .deb
downloads (21 MB, 110 s) and produced 42 binary packages across 32 source
packages, with **no unresolved sonames**.

It adds exactly **two source packages Ring 1 misses: `openssh` and
`tcp-wrappers`.** As a count that is a poor return on the machinery. But
`openssh-server` carries `Priority: optional` in noble, so priority metadata
ranks the pre-auth network entry point of the reference attack below `liblzma5`,
which it marks `required`. Ring 0's value is not volume; it is that the one
package priority metadata gets wrong is the one the attack came through.

### The reference attack path no longer exists

Measured, not assumed. `usr/sbin/sshd` in noble declares:

```
libcrypt.so.1  libwrap.so.0  libaudit.so.1  libpam.so.0  libselinux.so.1
libgssapi_krb5.so.2  libkrb5.so.3  libcom_err.so.2  libcrypto.so.3  libz.so.1  libc.so.6
```

No `libsystemd.so.0`, therefore no `liblzma.so.5`. The sd_notify linkage that
carried CVE-2024-3094 was severed after the incident. liblzma still enters Ring 0,
but through `systemd`'s own `usr/bin/systemctl` and `libsystemd-shared-255.so`.

The trust graph is a property of a specific archive at a specific time. It has to
be recomputed per suite, and a population derived from a 2024 graph would be wrong
about 2026.

## `bus_factor <= 2 OR top1_share > 0.7` conflates three conditions

The filter works - a 799-author project with bus factor 127 and top1 0.22 is
excluded; a 6-author project with bus factor 1 and top1 0.99 is included. But `bus_factor <= 2`
fires for three materially different situations, and only the first is the target:

1. **Genuine single maintainer** - 764 commits/top1 0.99; 43 commits/1 author;
   and `xz-utils` at 426 commits/top1 0.95. The liblzma shape.
2. **Low activity** - 9 commits/6 authors, 6/3, 6/4. Nobody clears the 5-commit
   bar, so the bus factor is 0. This is dormancy, which is a real precondition but
   a different one.
3. **Many drive-by contributors, no core** - 85 authors, top1 0.28, bus factor 1,
   almost all translation commits. Neither concentrated nor at risk in the way the
   criterion intends.

Recommendation for M3: report these as three separate preconditions rather than
one boolean. The single flag makes a 85-author project and a 1-author project look
identical, which defeats the purpose of prioritising.

Dormant upstreams (0 commits in 24 months) are already kept separate - five of
them, two of which also sit in Ring 0/1. That conjunction is exactly the
precondition pattern the project is looking for.

## PII

Author identities never leave `contributor_stats` as email addresses. Bus factor
and concentration need only to tell authors apart, so emails are reduced to a
truncated SHA-256 before they reach any stored structure. Nothing biographical is
fetched.

## Cost

| stage | cost |
|---|---|
| archive indices (Sources + Packages, noble main) | 3.5 MB, 6 s |
| Ring 0 link closure | 83 .debs, 21 MB, 110 s |
| `debian/upstream/metadata` for 132 candidates | ~7 MB |
| upstream resolution + verification (`ls-remote` x 132) | ~4 min |
| 102 upstream clones (`--bare --filter=blob:none --shallow-since`) | 907 MB, 430 s |
| contributor stats over 102 repos | seconds |

Blobless shallow clones are what make this cheap: commit metadata is all the
precondition layer needs, and it is a fraction of a full mirror. T1 needs blobs,
so M3 will re-fetch them for the 52 selected packages only.

## Carried into M3

- Coverage is capped at 74.4% (`upstream` basis) / 82.5% (with `maintainer`).
- The `maintainer` basis puts the Debian/Ubuntu maintainer inside the verification
  scope. Decide explicitly whether that is in scope before using it.
- Upstream resolution needs curation and periodic re-verification; 17 resolved URLs
  already fail to clone.
- Split the bus-factor filter into three named preconditions.
- Recompute the link graph per suite. The 2024 attack path is not the 2026 graph.

## Revisions after the run

### Ring 1 widened to `Priority: standard` - 52 to 75

Ring 1 was originally `required` + `important` plus the toolchain and packaging
chain. That definition undershot a default install by 99 source packages: noble
marks a large part of what `debootstrap` actually lays down as `standard`, and a
package that is on every machine by default is inside the trust boundary whether
or not the archive calls it important. Adding the priority brought the candidate
set to 241 and the population to 75.

The direction of the correction is worth noting. The ring model is supposed to
measure what a compromise reaches, and it was being limited by a metadata field
that measures something else - the same defect already recorded above, where
`openssh-server` is `Priority: optional`.

### A suite is four pockets, not one index

The pipeline read `dists/noble/main` - the *release* pocket, frozen at release day
and never updated. Everything published since lands in `-updates` and `-security`,
and apt merges all of them and installs the highest version. Reading the release
pocket alone examines bytes that are no longer installed anywhere.

Measured on noble/main, seventeen months after release:

| | count |
|---|---|
| source packages, release pocket alone | 2,390 |
| with `-updates` and `-security` overlaid | 2,612 |
| version moved on since release | 865 |
| ... to a different upstream version, so a different orig tarball | 480 |
| ... to a Debian revision only, so the same orig tarball | 385 |

The reference package is among them: the release pocket has
`xz-utils 5.6.1+really5.4.5-1`, while what is installed is `-1ubuntu0.3`. **The
pocket that collects incident response was the one not being read.**

Overlay, never replace - `-updates` carries only what changed (1,087 of 2,390), so
using it alone drops the rest of the suite. Order is not enough either: 47 source
packages carry different versions in `-updates` and `-security`, with epochs
(`2:24.2.0-0ubuntu2.1`) and tildes (`26.1-0ubuntu1~24.04.1`) that a string
comparison gets wrong in both directions, so the merge compares versions the way
dpkg does.

### What that revealed about the population

Applying the fix to the 75-package population changes almost nothing for T1b, and
the reason is the useful part:

| | count |
|---|---|
| unchanged since release | 45 |
| Debian revision only - same orig tarball | **29** |
| new upstream version - new orig tarball | 1 |

Stable-release policy is to backport a fix as a patch rather than to move
upstream, so for core system packages the change lands entirely in
`.debian.tar.xz`. **29 of 75 monitored packages have been modified since release in
a way T1b cannot see**, because T1b reads the orig tarball and the modification is
not in it.

That is the surface principle 4 points at - the distribution's own patches are
exactly what put liblzma in the sshd closure - and it is currently unexamined. The
pocket fix did not close the gap so much as locate it.

### The same measurement against Debian, and against Rocky Linux

Run 2026-09-28. Debian trixie `main`: **37,591 source packages, 68,869 binary** -
much larger than Ubuntu `main` because the two projects draw the main/universe line
differently, so Debian `main` is closer in scope to Ubuntu `main` plus `universe`.

Ring 0 resolves to 32 binaries with 0 unresolved sonames, as in Ubuntu, giving 113
candidates. Step 0 over those:

| basis | Ubuntu noble | Debian trixie |
|---|---|---|
| `upstream` | 74.4% | **72.6%** |
| `none` (native) | 17.5% | **22.1%** |
| `maintainer` | 8.1% | **5.3%** |

Within two points on every basis, across two independently maintained archives.
**The coverage ceiling is a property of how the Debian-family source format relates
to upstream release practice, not a property of Ubuntu** - which is the claim
[`ecosystem-coverage.md`](ecosystem-coverage.md) rests on and the reason it is worth
stating separately.

Rocky 9 (measured the same day) reaches **2,206 source packages** across BaseOS and
AppStream, with the `core` comps group naming 79 binary packages. Its Step 0 has no
equivalent: a source RPM always carries the upstream archive, so there is no
`none`/`maintainer`/`upstream` split to make. The interesting cross-family result is
elsewhere - Rocky 9's `openssh-server` links libaudit, libcrypto, libgssapi_krb5,
libpam, libselinux and libz, and **neither libsystemd nor liblzma**. The reference
attack path does not exist in that family and never did, because the `sd_notify`
patch that drew libsystemd into sshd was Debian's. Design principle 4, observed from
the other side.
