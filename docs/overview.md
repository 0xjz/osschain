# osschain: Open Source Supply Chain Threat Intelligence

A threat intelligence pipeline for detecting open-source supply chain injections, modeled on the **XZ Utils backdoor (CVE-2024-3094)**.

It monitors the blind spot between **upstream Git repositories** and **distributed release tarballs**, generating a **prioritized review queue for human analysts**. It produces evidence-backed findings on files, never automated verdicts on people.

> **Audience**: This document is written for security engineers, system architects, and developers encountering `osschain` for the first time. No prior knowledge of autotools internals is required.
>
> 🌐 **Language**: English | [한국어 문서 (Korean)](./overview.ko.md)

---

## Table of Contents

1. [Executive Summary: What is osschain?](#1-executive-summary-what-is-osschain)
2. [The Core Problem: The Release Tarball Blind Spot](#2-the-core-problem-the-release-tarball-blind-spot)
3. [Threat Models & Scope](#3-threat-models--scope)
4. [How It Works: The 5-Stage Detection Pipeline](#4-how-it-works-the-5-stage-detection-pipeline)
5. [Two Analysis Modes: T1a vs. T1b](#5-two-analysis-modes-t1a-vs-t1b)
6. [Target Selection: High Criticality × Low Bus Factor](#6-target-selection-high-criticality--low-bus-factor)
7. [Engineering Insights: Why Naive Approaches Fail](#7-engineering-insights-why-naive-approaches-fail)
8. [CLI Quick Start & Daily Workflow](#8-cli-quick-start--daily-workflow)
9. [Verification & Benchmark Results](#9-verification--benchmark-results)
10. [Limitations & Ethical Guardrails](#10-limitations--ethical-guardrails)

---

## 1. Executive Summary: What is osschain?

```mermaid
flowchart LR
    subgraph Publisher["Upstream Publisher (e.g. GNU)"]
        Gnulib["Canonical Source (e.g. gnulib)\nCommitted in git"]
    end

    subgraph Consumer["Consumer Project (e.g. xz-utils)"]
        Repo["Git Repository\nm4/.gitignore"]
        Tarball["Release Tarball (*.tar.xz)\n207 files not in git!"]
    end

    subgraph Pipeline["osschain Engine"]
        Corpus[("Provenance Corpus\n187k macro & tree blobs")]
        Diff["Divergence & Line Attribution"]
        Queue["Human Review Queue\n(SQLite + TUI)"]
    end

    Repo -.->|"make dist\n(copies macros)"| Tarball
    Gnulib -->|"Indexed into"| Corpus
    Tarball --> Diff
    Repo --> Diff
    Corpus --> Diff
    Diff --> Queue

    classDef alert fill:#ffebee,stroke:#c62828,stroke-width:2px;
    class Tarball alert;
```

### The 30-Second Summary

- **The Problem**: In Linux C/C++ projects using autotools, release tarballs routinely contain hundreds of build files and macros (such as `m4/` macros) that are **never committed to Git**. Attackers exploit this gap to inject malicious build logic exclusively into release tarballs without leaving traces in Git (the XZ backdoor technique).
- **The Core Solution**: While uncommitted build macros are invisible in the *consumer's* repository, they are published, versioned code in the *upstream provider's* repository (e.g., GNU gnulib, libtool, gettext). `osschain` cross-references tarball contents against an indexed **provenance corpus** of 187,000+ published toolchain files.
- **The Discriminator**: Legitimate release managers copy or combine known toolchain versions. Attackers must inject new logic. The **novel-line test** isolates never-before-published code lines with a strict **0-threshold**, while the **serial-inflation check** detects forged macro version numbers required to override system macros.
- **The Operational Model**: Rather than trying to scan 36,000+ packages and drowning in false positives, `osschain` filters the distribution to a high-risk population: **High Criticality** (via ELF binary `DT_NEEDED` link closures) **× Low Bus Factor** (exhausted or solo maintainers).

---

## 2. The Core Problem: The Release Tarball Blind Spot

Almost no user or Linux distribution installs software directly from a `git checkout`. Distributions download a **release tarball** (`.tar.gz`, `.tar.xz`) published by the maintainer and build binaries from it.

In projects built with **autotools** (GNU Autoconf, Automake, Libtool)—which powers the core of Linux userland:

1. A maintainer runs `autoreconf`, `libtoolize`, and `gettextize` on their local machine.
2. These utilities copy helper scripts and `m4/` macro templates from local installations into the project tree. An `m4` macro is executable template logic that generates the final `./configure` shell script.
3. Because these macros belong to upstream libraries (like GNU gnulib or libtool), the project adds them to `.gitignore` so they are not tracked in the project's repository.
4. `make dist` bundles the source tree plus all copied build files into the release tarball.

> [!IMPORTANT]
> **A release tarball routinely contains hundreds of files that do not exist in Git.**
> Traditional CI/CD security checks scan the Git repository and are completely blind to files injected during release packaging.

### Where the XZ Backdoor Lived (CVE-2024-3094)

| Metric | Git Tag `v5.6.1` | Release Tarball `xz-5.6.1.tar.xz` | Discrepancy |
|:---|:---:|:---:|:---|
| Total Files | 510 | 708 | **+198 files** in tarball |
| Macros under `m4/` | 11 | 26 | **+15 uncommitted macros** |
| `m4/build-to-host.m4` | **Absent** | **Present** | **Injection point** |

In the xz repository, `build-to-host.m4` was listed on line 1 of `m4/.gitignore`. It was supposed to be copied by `gettextize`. Because it was ignored, maintainers and automated repo scanners never reviewed it. The attacker modified this file inside the tarball to inject payload extraction logic into `./configure`.

**The core asymmetry:** Although invisible in xz's repository, `build-to-host.m4` is a versioned, publicly tracked file in **GNU gnulib's repository**—which the attacker did not control.

```
Consumer Repository (xz)      --> Invisible (in .gitignore)
Release Tarball               --> Contains modified build-to-host.m4
Publisher Repository (gnulib) --> Canonical history (Truth source)
```

---

## 3. Threat Models & Scope

Supply chain attacks on open source follow two distinct models requiring fundamentally different defenses:

```
[Model A: Takeover] (Current Focus of osschain)
Solo/Burned-out Maintainer ──> Helpful Contributor ──> Pressure from Sockpuppets
  ──> Co-maintainer Access ──> Poisoned Build Logic in Release Tarball (not in git)

[Model B: Manufactured Trust] (Future Scope)
Attacker creates new tool ──> Inflates stars/hype ──> Wait for adoption
  ──> Becomes transitive dependency ──> Injects payload at zero-criticality entry
```

### Model A: Takeover (Addressed by osschain)
- **Mechanism**: Capturing an established, critical, but under-maintained package (e.g., XZ Utils).
- **Detection Surface**: **Change and Divergence**. New contributor identities, sudden privilege grants, and discrepancy between Git tags and published tarballs.

### Model B: Manufactured Trust (Deferred)
- **Mechanism**: Creating a seemingly legitimate new utility, artificially boosting popularity, waiting for inclusion in distributions, and adding malware later.
- **Detection Surface**: **Absence of Change**. There is no clean "before" state to diff against. Requires monitoring newly introduced dependencies crossing trust boundaries rather than established packages.

### Two Tiers of Intelligence

| Tier | Nature | Precision | Output | Status |
|:---|:---|:---:|:---|:---:|
| **T1 (Integrity)** | Deterministic file checks: macro provenance, line diffs, tarball vs. git divergence. | Very High | Direct Alert | **Implemented** |
| **T2 (Behavioral)** | Maintainer relationships, commit timing anomalies, contributor patterns. | Heuristic (Fuzzy) | Triage Prioritization | Designed (M4) |

> [!NOTE]
> **T1 must never depend on T2.** Deterministic evidence (e.g., "this file contains code never published upstream") must never be diluted or inflated by subjective behavioral scores.

---

## 4. How It Works: The 5-Stage Detection Pipeline

```mermaid
flowchart TD
    Tarball["Release Tarball (*.tar.xz)"] --> S1
    Git["Git Tag Checkout"] -.->|Optional in T1a| S1

    subgraph S1["Stage 1: Narrow"]
        Filt["Archive-Only Filter\n(Tarball files minus Git files)"]
    end

    subgraph S2["Stage 2: Attribute"]
        Corpus[("Provenance Corpus\n187k upstream versions\nDebian/Ubuntu/Rocky")]
        Exact{"Exact SHA-256\nin Corpus?"}
        Novel["Novel-Line Test\n(0-threshold line provenance)"]
        Defun["AC_DEFUN Name Match\n(Identity verification)"]
    end

    subgraph S3["Stage 3: Corroborate"]
        Serial["Serial-Inflation Test\n(e.g., claimed serial 30 vs upstream max 5)"]
    end

    subgraph S4["Stage 4: Rank"]
        Reach["Build Reachability\n(.m4 / .sh = CRITICAL, doc = INFO)"]
    end

    subgraph S5["Stage 5: Remember"]
        HashStore[("SQLite Triage DB\nContent-hash keyed state")]
        TUI["Interactive Review Queue\n(osschain queue)"]
    end

    S1 --> S2
    Corpus --> S2
    Exact -->|Miss| Defun
    Defun --> Novel
    Novel --> S3
    S3 --> S4
    S4 --> S5
    HashStore <--> TUI
```

### Stage 1: Narrow (Filter Archive-Only Files)
Subtracts files in the Git tag from the release tarball.
- In xz-5.6.1: 708 tarball files minus 510 git files = **198 archive-only files** (including 15 `m4` macros).
- *Crucial note*: Stage 1 alone does not alert. Uncommitted files are routine in autotools. Stage 1 simply filters the search space for Stage 2.

### Stage 2: Attribute (Verify Upstream Provenance)
Compares every archive-only file against the **Provenance Corpus** (comprising all historical releases of GNU gnulib, libtool, gettext, automake, autoconf, autoconf-archive, and patches from Debian/Ubuntu/Rocky Linux—~187,000 unique blobs).

1. **Exact Hash Matching**: If the file's SHA-256 matches any published version, it is immediately cleared.
2. **Novel-Line Test (The Core Discriminator)**: If not an exact match, the file is split into lines. How many lines appear in *no published version* of this macro?
   - xz's unmatched `libtool.m4`: **0 novel lines** across 837 upstream versions (clean recombination).
   - xz's `build-to-host.m4`: **24 novel lines** out of 98 lines.
   - **Threshold = 0**. Any novel line introduced into a vendored macro is flagged. The 24 novel lines in xz were the exact payload extraction code.
3. **Identity Verification (`AC_DEFUN`)**: Compares files only if they share defined macro names, preventing false flags on accidental filename collisions (e.g., one control package's `visibility.m4` vs gnulib's `visibility.m4`).

### Stage 3: Corroborate (Serial Inflation Test)
Autotools macros declare a serial version in their header:
```m4
# build-to-host.m4 serial 5    <-- Upstream GNU gnulib (highest ever issued)
# build-to-host.m4 serial 30   <-- Shipped in xz-5.6.1 tarball
```
When multiple macro copies exist on a build system, `aclocal` picks the file with the **highest serial number**. An attacker *must* inflate the serial number to ensure their backdoored macro overrides system copies.
- Gnulib published serials 1 through 5. Serial 30 never existed.
- In testing across 2,106 macros in control packages: **zero legitimate macros exceeded their publisher's serial range**. Only the backdoor did.

### Stage 4: Rank (Build Reachability)
Determines triage priority based on how close a file is to execution:
- Documentation files (`doc/*.html`, PDFs, translations): **Informational / Low**.
- Executable files, shell scripts, Makefiles, and build macros (`.m4`): **CRITICAL**.

### Stage 5: Remember (Persistent Triage State)
Decisions made by a human reviewer ("Reviewed; benign distro patch") are stored in SQLite keyed by the file's **SHA-256 content hash**.
- If a future release ships the exact same file bytes, it remains suppressed.
- If the file changes by even 1 byte, its key changes and it automatically resurfaces for re-review.

---

## 5. Two Analysis Modes: T1a vs. T1b

`osschain` provides two complementary inspection modes:

| Dimension | Mode T1a (`divergence`) | Mode T1b (`scan`) |
|:---|:---|:---|
| **Primary Requirement** | Upstream Git Repo + Release Tarball | **Release Tarball Only** |
| **Network Access** | Requires `git clone` (cached locally) | **Zero network requests** (100% offline) |
| **Execution Time** | ~273s across 52 packages (clone-dominated) | **~14s** across 52 packages |
| **Coverage Scope** | Packages with resolved upstream Git (74.4%) | **All packages with tarballs (100%)** |
| **Native Packages** | Cannot inspect (no upstream Git repo) | **Fully inspected** |
| **Detection Power** | Detects arbitrary uncommitted additions | Detects macro provenance violations |
| **XZ Backdoor Result** | **CRITICAL** (1 signal) | **CRITICAL** (5 signals) |

### Why T1b is Essential
In an ideal world, every package would have a clean upstream Git repository to compare against. In real Linux distributions (such as Ubuntu noble):
- **17.5%** are "native" packages (the distribution itself is upstream; no second tarball exists).
- **23.0%** have upstream Git repositories that cannot be automatically resolved from package metadata.
- **8.1%** have maintainer-repacked tarballs (`+dfsg`, `+really`).

T1a is bounded by a **74.4% coverage ceiling**. T1b runs directly against tarballs using the corpus, reaching 100% of packages with zero network dependency.

---

## 6. Target Selection: High Criticality × Low Bus Factor

### The Base Rate Problem
Ubuntu 24.04 `main` has 2,390 source packages; `universe` adds another 34,387. Running deep checks on all 36,000+ packages guarantees alert fatigue: even a 1% false positive rate produces hundreds of warnings daily.

`osschain` filters the candidate population *before* running checks to the intersection of **High Criticality** and **Low Bus Factor**.

```
[All Ubuntu Packages: 36,000+]
       │
       ▼
[Criticality Filter: Link Closure (160 pkgs)]
  DT_NEEDED analysis of sshd, systemd, dbus (Ring 0/1)
       │
       ▼
[Bus Factor Filter: Maintainer Concentration (75 pkgs)]
  Distinct authors <= 2 OR Top-1 commit share > 70%
       │
       ▼
[High-Priority Watchlist: 75 Monitored Packages] (Includes xz-utils!)
```

### 1. Criticality: The Binary Link Graph (`DT_NEEDED`)
Traditional tools inspect package manifests (`control`, `Depends:`) or upstream language metadata. **This would have completely missed the XZ backdoor**:
- Upstream OpenSSH has no dependency on `liblzma`.
- Debian/Ubuntu patched `libsystemd` into `sshd` for systemd notification support.
- `libsystemd` dynamically links `liblzma.so.5`.
- **The attack path was created by the distribution, not declared upstream.**

`osschain` resolves true runtime criticality by running `readelf -d` on ELF binaries inside `.deb` packages to extract `DT_NEEDED` dynamic loader tags:
- **Ring 0**: Pre-authentication network exposure on root execution paths (the dynamic link closure of `sshd`, `systemd`, `dbus`).
- **Ring 1**: Base packages marked `Priority: required` or `important`, plus the build toolchain (`gcc`, `binutils`, `autotools`, `make`).

> [!NOTE]
> `osschain` strictly uses `readelf -d` or `objdump -p` on static binary files and **never uses `ldd`**. `ldd` invokes the dynamic linker and partially executes the binary, which is dangerous when analyzing suspect packages.

### 2. Bus Factor & Contributor Concentration
- **Bus Factor**: Number of distinct contributors with $\ge 5$ commits in the last 24 months.
- **Top-1 Share**: Percentage of total commits authored by the lead contributor.

The sweet spot for Model A attacks is not massive, well-staffed projects like `glibc` (dozens of reviewers), but critical libraries maintained by an exhausted solo developer:
- `xz-utils`: Ring 0, Bus Factor **1**, Top-1 Share **0.95**.

---

## 7. Engineering Insights: Why Naive Approaches Fail

During the development of `osschain`, three seemingly intuitive detection methods were tested and proven completely ineffective:

```
❌ Approach 1: Allowlist m4 files by filename
   "If the file is named build-to-host.m4, it's a known gnulib module, so allow it."
   Result: FAILED. The backdoor used an authentic gnulib filename. The allowlist passed the backdoor!

❌ Approach 2: Exact SHA-256 hash matching
   "If the macro hash does not match pristine upstream gnulib releases, flag it."
   Result: FAILED. All 18 measured control packages ship a libtool.m4 that matches no pristine release
   due to local distro patches and toolchain snapshots. Produced 100% false positives.

❌ Approach 3: Cross-package consensus
   "If multiple independent packages ship identical files, it must be valid toolchain output."
   Result: FAILED. 6 contemporaneous control packages produced 6 distinct libtool.m4 hashes with 0 overlap.

✅ The osschain Solution: Novel-Line Test + Serial Check
   Line-level set union against historical corpora tolerates legitimate toolchain recombination
   while isolating injected lines (threshold = 0).
```

---

## 8. CLI Quick Start & Daily Workflow

### Initial Setup (One-time)

```sh
# 1. Create environment and install dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'

# 2. Build the macro provenance corpus (~187k entries, takes ~10 min once)
osschain refdata
```

### Daily Pipeline Workflow

```mermaid
flowchart LR
    A["1. osschain population --save\n(Derive 75 target pkgs)"] --> B["2. osschain sweep\n(Fast scan, detects new diffs)"]
    B --> C["3. osschain queue\n(Interactive TUI review)"]
    C --> D["4. osschain triage accept\n(Keyed by content hash)"]
```

```sh
# 1. Derive and persist the monitored population (Ring 0/1 x Bus Factor)
osschain population --save

# 2. Run automated sweep across monitored packages (Ideal for cron jobs)
# Exits with status 1 only if NEW un-triaged findings appear
osschain sweep --output ~/report.html

# 3. Open the interactive terminal queue for triage
osschain queue
```

### Interactive Terminal Triage (`osschain queue`)

```text
┌─ osschain · noble ─────────────┬─ m4/build-to-host.m4 ──────────────────────┐
│ 75 pkgs · 19 open · 1 critical │ CRITICAL · archive_only_macro_novel_content │
│ ▸ !  xz-utils    ring0 1       │ xz-utils 5.6.1 · ring0 · upstream           │
│   !  example-a         5       │ ─────────────────────────────────────────── │
│   !  example-b         7       │ 24 of 98 lines appear in no published       │
│      m4/build-to-host.m4 n=24  │ version of a macro by this name.            │
│                                │ Declared serial: 30 (Publisher max: 5)      │
│                                │                                             │
│                                │   gl_[$1]_config='sed "r\n" ... | eval ...' │
│                                │                                             │
│                                │ key: e9a41b2f8c01d4...                      │
├────────────────────────────────┴─────────────────────────────────────────────┤
│ [j/k] Navigate  [Enter] Expand  [a] Accept  [r] Mark Reviewed  [q] Quit     │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Single Package On-Demand Scans

```sh
# T1b: Offline scan of a release tarball against the corpus (Fast, no git clone)
osschain scan xz-utils --archive-path /path/to/xz-5.6.1.tar.xz

# T1a: Full divergence check comparing git tag to release archive
osschain divergence xz-utils --format markdown --output xz_report.md
```

---

## 9. Verification & Benchmark Results

### The Reference Backdoor Test (CVE-2024-3094)

| Target Release | Git Files | Tarball Files | Signals Detected | Classification |
|:---|:---:|:---:|:---:|:---|
| **xz-utils 5.6.1** (Backdoored) | 510 | 708 | **1 signal** | `CRITICAL: m4/build-to-host.m4` (24 novel lines, serial 30) |
| **xz-utils 5.6.0** (Backdoored) | 510 | 708 | **1 signal** | `CRITICAL: m4/build-to-host.m4` (Identical payload) |
| **xz-utils 5.4.5** (Clean control) | 488 | 686 | **0 signals** | Clean |

### Population Benchmark (measured 2026-08-09, when the population was 52)

Running `osschain sweep` across all 52 high-risk packages in Ubuntu 24.04 noble:
- **42 packages clean (0 findings)**.
- **19 open non-critical findings across 10 packages** (all verified toolchain drift, e.g., Debian-specific `libtool.m4` patches).
- **0 false CRITICAL alerts**.
- **Execution time**: 14 seconds for all 52 packages (0.3 seconds on repeat runs via immutable digest caching).

---

## 10. Limitations & Ethical Guardrails

### Known Engineering Boundaries

- **Directly Modified Generated Files**: If an attacker patches `./configure` directly without touching any `m4` macro, Stage 2 will not flag it (verifying generated shell scripts requires exact reproduction of the build environment, which is not reliably possible).
- **Novel Deletions**: The novel-line test detects additions. Deleting lines from an upstream macro does not introduce novel lines (though T1a will flag it as a content mismatch if Git is available).
- **Committed Malicious Code**: If an attacker commits the backdoor directly into the Git repository, T1a reports zero divergence. This falls under developer behavioral analysis (T2).
- **Model B Attacks**: Newly created malicious packages have zero criticality upon entry and will not appear in Ring 0/1 until adopted.

### Ethical Principles (Hard Requirements)

1. **Artifacts, Not People**: Findings describe file provenance discrepancies, never maintainer integrity. No field in `osschain` is ever named `malicious`, `suspect`, or `attacker`.
2. **Private Watchlist Only**: `osschain` is designed strictly as an internal decision-support tool. It contains no mechanisms to post public alerts or damage open-source maintainers' reputations.
3. **PII Anonymization**: Contributor email addresses are reduced to truncated SHA-256 hashes during bus factor analysis and are never stored raw.
4. **Data Retention & GDPR**: Historical run data older than retention policies can be purged cleanly using `osschain purge --days 90`.

---

## Further Reading

- [M1 Back-test Details](./m1-backtest.md): How 176 raw diffs were reduced to 1 true positive.
- [M2 Population Selection](./m2-population.md): Why upstream repository resolution was the primary bottleneck.
- [M3 T1b Corpus Attribution](./m3-t1b.md): Deep-dive into offline novel-line matching and the serial axis.
