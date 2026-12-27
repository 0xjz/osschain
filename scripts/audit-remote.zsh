#!/usr/bin/env zsh
# Pull the server's database and audit its candidates here, with local claude.
#
#   scripts/audit-remote.zsh [host]      host defaults to $OSSCHAIN_SERVER
#
# The server runs only `delta` (no claude). This copies its database into
# data-server/ - kept apart from this machine's own data/ - runs the audit, and
# prints the candidates with the audit's observations. Tarballs the audit needs
# are fetched from snapshot.debian.org.
set -eu
host=${1:-${OSSCHAIN_SERVER:-}}
[[ -n $host ]] || { print -u2 "usage: $0 host   (or set OSSCHAIN_SERVER in ~/.zshrc)"; exit 2; }
remote_dir=${OSSCHAIN_REMOTE_DIR:-osschain}

root=${0:A:h:h}
export OSSCHAIN_DATA=$root/data-server
mkdir -p $OSSCHAIN_DATA/db
db=$OSSCHAIN_DATA/db/osschain.sqlite3
scp -q "$host:$remote_dir/data/db/osschain.sqlite3" $db.new
# Keep audits already done here: the server never has them, and without this
# every pull would re-audit the same candidates.
if [[ -f $db ]]; then
  $root/.venv/bin/python -I - $db.new $db <<'PY'
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.execute("ATTACH ? AS old", (sys.argv[2],))
if conn.execute("SELECT 1 FROM old.sqlite_master WHERE name='patch_audit'").fetchone():
    conn.execute("INSERT OR IGNORE INTO patch_audit SELECT * FROM old.patch_audit")
conn.commit()
PY
fi
mv $db.new $db

$root/.venv/bin/osschain audit
print
$root/.venv/bin/osschain candidates --detail
