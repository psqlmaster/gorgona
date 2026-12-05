#!/bin/bash
# Phase 0 item 4: end-to-end delivery latency distribution.
# Sends M markers stamped with epoch-us via SEND_CONF, listens on LISTEN_CONF
# (its conf_dir must hold the recipient .key) and reports p50/p95/p99 in ms.
# BIGFILE=<path> sends that file mid-run to expose read-cycle stalls.
# Usage: SEND_CONF=... LISTEN_CONF=... KEY=<pub path or hash> ./delivery_latency.sh
set -u
BIN=${BIN:-gorgona}
SEND_CONF=${SEND_CONF:?absolute sender client config}
LISTEN_CONF=${LISTEN_CONF:?absolute listener client config}
KEY=${KEY:?recipient pub path or hash}
M=${M:-20}
GAP_MS=${GAP_MS:-50}
BIGFILE=${BIGFILE:-}
for c in "$SEND_CONF" "$LISTEN_CONF"; do case "$c" in /*) ;; *) echo "config paths must be absolute"; exit 2;; esac; done
TMP=$(mktemp -d); trap 'kill 0 2>/dev/null; rm -rf "$TMP"' EXIT

stdbuf -oL "$BIN" -c "$LISTEN_CONF" listen new "$KEY" 2>/dev/null |
while IFS= read -r line; do printf '%s|%s\n' "$(date +%s%6N)" "$line"; done >"$TMP/recv.log" &
sleep 1

GAP=$(awk -v g="$GAP_MS" 'BEGIN{print g/1000}')
sent=0
for i in $(seq "$M"); do
    if [ -n "$BIGFILE" ] && [ "$i" -eq $((M / 2)) ]; then
        echo "big-file boundary before marker $i" >&2
        "$BIN" -c "$SEND_CONF" send-file "$BIGFILE" "$KEY" >/dev/null 2>&1
    fi
    id="dl$(date +%s%6N)"
    U=$(date -u '+%Y-%m-%d %H:%M:%S'); E=$(date -u -d '+1 day' '+%Y-%m-%d %H:%M:%S')
    "$BIN" -c "$SEND_CONF" send "$U" "$E" "$id" "$KEY" 2>/dev/null | grep -q "added successfully" || { echo "send failed at $i" >&2; continue; }
    echo "$id $(date +%s%6N)" >>"$TMP/sent"
    sent=$((sent + 1))
    sleep "$GAP"
done

for t in $(seq 30); do
    [ "$(grep -c '|dl' "$TMP/recv.log")" -ge "$sent" ] && break
    sleep 1
done

grep '|dl' "$TMP/recv.log" | sed -E 's/^([0-9]+)\|(dl[0-9]+).*/\1 \2/' >"$TMP/recv" || true
awk 'NR == FNR { sent_us[$1] = $2; next } ($2 in sent_us) { d[++n] = ($1 - sent_us[$2]) / 1000.0 }
     END {
         if (n == 0) { print "delivery: no markers matched"; exit 1 }
         for (i = 2; i <= n; i++) { t = d[i]; j = i - 1; while (j >= 1 && d[j] > t) { d[j+1] = d[j]; j-- } d[j+1] = t }
         printf "delivery: %d/%d markers, min %.2f ms, p50 %.2f, p95 %.2f, p99 %.2f, max %.2f\n",
                n, '"$sent"', d[1], d[int((n+1)*0.50)], d[int((n+1)*0.95)], d[int((n+1)*0.99)], d[n]
     }' "$TMP/sent" "$TMP/recv"
