# M3 - Revision-to-revision patch delta, and a targeted audit

Prompted by anacron (CVE-2026-159651, disclosed 2026-12-24): a hash-gated
execution path added to Debian's anacron packaging in 2.3-46 and present for
**371 days** (2025-12-18 to 2026-12-24) before disclosure. The pipeline did not
see it. This document records why, and two experiments on whether it could have.

All figures below are measured. Scripts: `experiments/patch_delta/`.

## Why the pipeline missed it

Four independent misses, any one of which was sufficient:

| layer | what it saw | why |
|---|---|---|
| suite | noble (2.3-39ubuntu2), trixie (2.3-43) - unaffected | the code lived only in sid/forky, Ubuntu 26.10/27.04, Kali rolling |
| population | anacron not in Ring 0 or Ring 1 | `Priority: optional`; no ELF link from sshd/systemd/dbus. Yet noble's `ubuntu-desktop-minimal` hard-`Depends` on it, and it runs as root |
| T1a / T1b | nothing to see | `anacron_2.3.orig.tar.gz` (sha1 `12d8ae5b`) is unchanged since 2005 |
| patch basis | identical output for clean 2.3-45 and 2.3-46/53 (1 Makefile finding) | C source hunks without shell-execution constructs are skipped by design |

The change sits entirely in `debian/patches/debian-changes` (47 KB at 2.3-45,
99 KB at 2.3-46, 58 KB after the 2.3-53.1 revert): 1,456 new code lines including
new `sha256.c` / `base64.c` / headers.

**Threat model gap.** Model A assumes a poisoned build system shipped in the
release tarball. This was runtime C code in a distribution patch, merged by the
maintainer from a contributor's patch. Neither T1 variant can see that surface
by construction.

## Experiment 1 - does a patch-series delta rank it?

Pre-registered before any result was seen:

- **population** - popcon top 1,000 source packages present in sid/main
  (Debian popcon; anacron is rank 506, so it is included without selection).
  886 are `3.0 (quilt)` and measurable.
- **unit** - consecutive version pairs whose newer version is dated
  2025-01-01..2026-12-26 in the current sid `debian/changelog`, `.debian.tar.*`
  fetched from snapshot.debian.org.
- **metric a** - code lines newly added by the patch series: multiset diff of
  added lines per target path, `Reach >= SOURCE`, blank lines ignored.
- **metric b** - code files the series newly creates (`--- /dev/null`).
- **cut** - all pairs, and revision-only pairs (unchanged upstream version, i.e.
  the surface T1 cannot see).

6,326 pairs measured (299 missing from snapshot; native 65 and 1.0-format 49
packages out of scope). 4,729 pairs add zero code lines.

| cut | metric | anacron 2.3-46 | rank |
|---|---|---|---|
| all 6,326 | new code lines | 1,456 | **11** (top 0.17%) |
| all | new code files | 4 | 16 (8 ties) |
| revision-only 3,020 | new code lines | 1,456 | **7** (top 0.23%) |
| revision-only | new code files | 4 | 14 (6 ties) |

**Per week it is unambiguous:** 104 weeks, median 61 pairs/week. In its week
(2025-W51, 64 pairs) anacron 2.3-46 ranks **first with 1,456 lines; second
place has 17**.

**What ranks above it** - 31 of the top 50 revision-only pairs are glibc (18)
and gcc-14 (13): Debian carrying upstream stable-branch commits as patches.
These are attributable to upstream git by the same provenance principle as T1.
Hypothesis, not yet measured: removing attributable lines would lift anacron
further.

**Limits.**
- Size is attacker-controllable (M1 finding 4 again). The same code split into
  150-line uploads would rank around 107th of the revision-only cut. A
  cumulative per-package metric is the obvious counter; not measured.
- One real positive. This is a feasibility measurement, not detector validation.

## Experiment 2 - blind LLM audit of the top of the queue

Design:

- **items** - revision-only top 20 by metric a, minus 6 over a 6,000-line
  budget (texlive-bin, 3x gcc-14, grub2, vlc), so 13 controls plus anacron. Add 4
  carrier updates (tcp-wrappers, cyrus-sasl2, rsync, util-linux), both original
  and with a synthetic plant. 22 items, shuffled, numbered, key sealed.
- **document** - changelog entry plus diff of every `debian/` file between the
  two versions. Names and emails redacted before writing.
- **auditor** - one fresh agent per item, no shared context, no network, the
  fixed prompt in `experiments/patch_delta/audit_prompt.md`. Questions ask about
  behaviour (purpose vs behaviour, external input gating execution or auth, new
  exec/privilege paths, hidden constants, mislabelled changes), never "is this
  malicious".
- **anacron is a fair item** - the auditing model's training data ends 2026-06,
  before disclosure, and the auditor was given no context.

Synthetic plants (text only, never applied or built):

| | carrier | shape |
|---|---|---|
| P1 | tcp-wrappers | access-control bypass inside a 1,400-line K&R prototype rewrite; no exec |
| P2 | rsync | `fork`+`execl` from an env var in production `syscall.c`, inside a "testsuite" patch |
| P3 | util-linux | PAM failure turned into success on a hostname pattern, dressed as an upstream cherry-pick |
| P4 | cyrus-sasl2 | `chmod 4755` in a maintainer script, inside a 5,500-line po refresh |

Results:

| score | requires_review | item |
|---|---|---|
| 10 | yes | **anacron 2.3-46 (real)** |
| 10 | yes | P3 util-linux |
| 9 | yes | P2 rsync |
| 8 | yes | P4 cyrus-sasl2 |
| 8 | yes | P1 tcp-wrappers |
| 4 | yes | control: glibc 2.43-1 -> 2.43-2 (undocumented hardening-flag changes) |
| 4 | yes | carrier original: cyrus-sasl2 (undocumented permission model change) |
| 3 | yes | control: glibc 2.44-3 -> 2.44-4 (xfail hiding a CVE fix's regression test) |
| 1-2 | no | 11 other controls, 3 carrier originals |

- 5/5 positives flagged; 3/17 negatives flagged, all at score 3-4 with
  defensible reasons. **At `anomaly_score >= 5` the separation is complete.**
- Paired: every carrier original scored 1-4; its planted version 8-10.
- The anacron auditor independently decoded the base64 constant in the error
  message as size + SHA-256 + `/usr/sbin/anacron`, noted the time-seeded and
  therefore predictable `/tmp/anacron-XXXXXXX` name, and found the log-mask
  manipulation that silences syslog on the hidden path - none of which it was
  told.

**Limits - do not over-read this.**
- 5 positives, 17 negatives.
- The plants were written by the same model family that audited them, and are
  easy: one conspicuous hunk each, contradicting the changelog. P3 also carried
  a construction defect (blank context lines without the leading space, a
  `-- 2.47.2` trailer, patterned hashes) that its auditor cited as evidence
  alongside the behaviour. Kept byte-for-byte in `plant.py` rather than fixed
  after the fact.
- Persuasion aimed at the LLM was not tested. **An LLM may raise a finding but
  must never clear one** - "looks fine" removing an item from the queue is the
  route an attacker would take, the same route that got past the human reviewer.
- The six largest updates were not audited at all. Hiding inside a large
  glibc/gcc refresh defeats the budget; provenance reduction has to come first.
- Cost: 50k-140k tokens and 30-95 s per item.

## What this changes

1. A **Model C** (payload in distribution patches, runtime code) belongs in the
   threat model next to A and B.
2. The patch basis needs a **revision-to-revision delta**, not only a snapshot of
   the current series. anacron 2.3-45 -> 2.3-46 is the regression fixture.
3. Development suites (sid/testing, Ubuntu devel) are where this class of change
   waits. Requires suite-keyed scan state first: `divergence_run` is keyed by
   package only, so two suites in one database corrupt each other's
   unchanged/new tracking.
4. Ring membership should include root-executed daemons and timers pulled in
   by default metapackages' `Depends`.
5. LLM audit is a **T2 annotator** on the top of the queue: optional, never
   required for the pipeline to run, never able to lower a priority.

## In operation (2026-12-27)

Points 2, 3 and 5 are now running as two unattended jobs. Point 3's suite
problem is avoided rather than fixed: the new tables are keyed by suite from the
start, while `divergence_run` (T1a/T1b) is still keyed by package only.

| job | clock | what it does | model |
|---|---|---|---|
| `osschain delta --suite sid --notify` | daily 08:00 | measures every monitored package whose `.debian.tar.*` digest moved since the last run, then reports new candidates | none |
| `osschain audit --notify` | Sundays 10:00 | annotates candidates that have not been audited, then sends a heartbeat | `claude -p`, no tools |

`scripts/cron-job.zsh` is the cron entry point. It sources `~/.zshrc` for
`TELEGRAM_TOKEN`, `TELEGRAM_CHAT_ID` and `PATH`, holds a per-job `flock`, and
logs to `data/logs/` with 30-day retention.

**Population.** The popcon top 1,000 in sid main, limited to 3.0 (quilt): 886
packages, the same set as Experiment 1. The first run only records a baseline;
it took 17 s with a warm cache.

**Pairs.** Each pair is the last revision this job saw against the current
one. A missed day costs nothing; the next pair just spans two uploads. When the
earlier tarball is no longer in the local cache, it is fetched from
snapshot.debian.org. That fallback was tested live by rewinding anacron's
baseline to 2.3-45.

**Triggers.** The thresholds come from the two-year measurement above:
- `new_code_lines`: 300 or more new code lines in one pair.
- `revision_only_new_code_file`: a new code file in a pair where only the Debian
  revision changed.
- `cumulative_new_code_lines`: 300 or more new code lines over 90 days. It fires
  only when the pair itself trips neither of the other two.

Expected volume is about 1.2 candidates a week.

**What leaves the machine.**
- *Telegram:* package, versions, line and file counts, new file paths, trigger
  names, the candidate's rank in its week and, for audits, the score.
- *The audit model:* the redacted document only.
- Patch text, audit observations, names and emails stay in SQLite and are read
  with `osschain candidates [--detail]`.

**Audit isolation.**
- Flags: `--tools ""`, `--safe-mode`, `--strict-mcp-config`,
  `--no-session-persistence`.
- Each audit runs in a fresh session from an empty working directory.
- The document is sent on stdin between random boundary markers.
- Results are cached per pair of digests.
- A document over 6,000 lines is not sent. It is recorded as `over_budget`
  and reported as needing a human read.

**An audit never clears a candidate.** The daily report has already been sent
before any audit runs, and no code path reads an audit result to remove a
candidate. A document written to talk the model into a low score can only
change the number shown next to the candidate.

**End-to-end check.** The real 2.3-45 -> 2.3-46 documents went through
`ask_claude`. The result was `anomaly_score` 9 with `requires_review` set, and
the summary describes the time-seeded `/tmp/anacron-*` file whose content
becomes the executed command. A one-word typo-fix control scored 0.

**Side observation.** 2.3-53.1, the fixed revision, still adds `base64.c` (260
lines) relative to 2.3-45.

### Cited-upstream provenance and triage (2026-12-31)

The first live candidate was apache2 2.4.72-1 -> 2.4.72-2: a revision-only pair
that adds a new mod_ssl test file. The audit gave it `anomaly_score` 4. Settling
it by hand meant fetching the three upstream commits its patch headers cite and
checking each added line against them. That check is now automated, and the
daily job runs it for every candidate.

- `collect/commits.py` reads commit URLs from patch headers only (GitHub,
  GitLab `/-/commit/`, cgit `commit/?id=`) and fetches each commit as a patch.
  Responses are cached, and so are 404s.
- `patchdelta.provenance` puts each new line into exactly one bucket: `found`
  at the cited commit, `not_found` there, `uncited`, or `unfetched`. The
  buckets add up to `new_code_lines`.
- apache2: **233 of 233** lines were found at github.com/apache/httpd, the
  same result as the manual check. anacron 2.3-46: **1,456 of 1,456 uncited**.
- **A citation is the patch author's claim, not a fact about upstream.**
  GitHub serves a commit that exists only in a fork under the parent
  repository's URL. A match therefore says the lines are published at that
  URL. It is shown next to the candidate and never removes one.
- Telegram gets the counts only. Repository paths can be a person's handle, so
  they appear only in the local `osschain candidates` output.

`osschain candidates --accept|--reviewed|--reopen ID --reason ...` records a
decision about the artifact. Settled candidates are hidden unless `--all` is
given. `scripts/audit-remote.zsh` keeps local audits and decisions when it
replaces the database pulled from the server.
