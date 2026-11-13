#!/bin/sh
# Run from a weekly scheduler (launchd, cron): `rotor audit`, keep the report, and post a silent notification only if
# something needs doing. Old file backups are pruned first.
STATE="${ROTOR_STATE:-$HOME/.local/state/rotor}"
ROTOR="$(dirname "$(readlink -f "$0")")/rotor"
mkdir -p "$STATE"
"$ROTOR" prune-backups --days 30 >/dev/null 2>&1
"$ROTOR" audit > "$STATE/audit-latest.txt" 2>&1
rc=$?
date -u +"checked %Y-%m-%dT%H:%MZ" >> "$STATE/audit-latest.txt"
if [ "$rc" -ne 0 ]; then
  n=$(grep -c '^  ' "$STATE/audit-latest.txt")
  msg="$n secret(s) need attention: see $STATE/audit-latest.txt"
  if command -v terminal-notifier >/dev/null 2>&1; then
    terminal-notifier -title "rotor" -message "$msg" -group rotor-audit >/dev/null 2>&1 || true
  elif command -v osascript >/dev/null 2>&1; then
    osascript -e "display notification \"$msg\" with title \"rotor\"" >/dev/null 2>&1 || true
  fi
fi
exit 0
