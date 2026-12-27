#!/usr/bin/env zsh
# Run one unattended osschain job from cron: `cron-job.zsh delta` or `cron-job.zsh audit`.
#
# cron starts with an almost empty environment and does not read ~/.zshrc, which
# is where TELEGRAM_TOKEN / TELEGRAM_CHAT_ID and the PATH to `claude` live. Source
# it here rather than copying secrets into a second file.
#
# Output goes to data/logs/<job>-<date>.log, kept 30 days. The Python side reports
# its own failures to Telegram; this wrapper reports the ones that happen before
# Python starts (missing venv, a lock still held by yesterday's run).
set -u
source ~/.zshrc >/dev/null 2>&1

job=${1:?usage: cron-job.zsh delta|audit}
root=${0:A:h:h}
cd "$root" || exit 2
mkdir -p data/logs
find data/logs -name '*.log' -mtime +30 -delete
exec >>"data/logs/${job}-$(date +%F).log" 2>&1
print -- "=== $(date -Is) $job"

notify() {
  [[ -n ${TELEGRAM_TOKEN:-} && -n ${TELEGRAM_CHAT_ID:-} ]] || return
  curl -sS -o /dev/null "https://api.telegram.org/bot${TELEGRAM_TOKEN}/sendMessage" \
    --form-string "chat_id=${TELEGRAM_CHAT_ID}" --form-string "text=$1" 2>/dev/null
}

if [[ ! -x .venv/bin/osschain ]]; then
  notify "osschain · $job did not start: .venv/bin/osschain is missing"
  exit 2
fi

# One job at a time: a slow first baseline must not overlap the next day's run.
exec 9>"data/logs/.${job}.lock"
if ! flock -n 9; then
  notify "osschain · $job skipped: the previous run is still going"
  exit 2
fi

case $job in
  delta) .venv/bin/osschain delta --suite sid --notify ;;
  audit) .venv/bin/osschain audit --notify ;;
  *) print -u2 "unknown job: $job"; exit 2 ;;
esac
rc=$?
print -- "=== $(date -Is) exit $rc"
# delta exits 1 when it found candidates (already reported); only 2+ is an error.
exit $(( rc == 1 ? 0 : rc ))
