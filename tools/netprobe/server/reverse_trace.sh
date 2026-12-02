#!/usr/bin/env bash
# Runs hourly from cron: traces the route FROM this server BACK to every client
# seen in the last 2 hours. The return path is what "China-optimized" lines
# (CN2 GIA AS4809, CMI AS58453, CU AS9929/AS10099) actually change.
set -euo pipefail

STATE=/var/lib/netprobe/clients.txt
OUT=/var/log/netprobe
mkdir -p "$OUT"
[ -f "$STATE" ] || exit 0

now=$(date +%s)
while read -r ip seen; do
  [[ "$ip" =~ ^[0-9.]+$ ]] || continue
  [ $((now - seen)) -le 7200 ] || continue
  {
    echo "===== $(date -u '+%F %T') UTC  ->  $ip"
    mtr -rwnz -c 20 "$ip" || echo "mtr failed"
    echo
  } >> "$OUT/mtr-$ip.log" 2>&1
done < "$STATE"
