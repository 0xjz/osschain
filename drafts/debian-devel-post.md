# DRAFT - not sent

Target: debian-devel or debian-qa. A question, not an announcement.
Body below is 33 lines including the subject and sign-off. Reviewed by: (pending)

---

Subject: Measuring DEP-12 Repository: coverage - does this match what others see?

Hi,

I have been measuring how often a source package's upstream VCS location can be
determined from archive metadata alone, and would like a sanity check from people who
know the data better than I do.

Method: take the dynamic link closure of sshd/systemd/dbus plus the
required/important/standard priorities, then resolve each source package to its
upstream git repository using only what the archive publishes. For noble, and
near-identically for trixie (132 comparable packages):

  Homepage / Vcs-* pointing at a forge       26   20%
  + debian/upstream/metadata Repository:     77   58%
  verified live with git ls-remote           66   50%

The part I did not expect: resolution is worse for the higher-criticality set - 44%
for the link-closure packages against 52% for the rest. The ones with no
machine-readable pointer are the long-established projects (openssh, openssl, glibc,
pam, krb5, zlib, xz-utils, ...), which makes sense as they predate DEP-12.

I know Repository: is optional and that upstream-metadata-missing-repository is
info-severity, so this is an optional field's adoption rate rather than a compliance
gap - I am not suggesting anyone is doing anything wrong. Two questions: is there a
source I have missed (I avoid Vcs-Git deliberately - it names the packaging repo and
would silently verify the wrong history), and has anyone measured this already? I
would rather compare against existing numbers than add a second estimate.

Happy to share the code and full per-package output - it needs no credentials and
reads only public indices.

Thanks,
