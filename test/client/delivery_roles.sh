#!/bin/bash
# Phase 0 item 4 (mesh roles): listener/sender/report split for cross-container runs.
# split-mode wrapper of delivery_latency.sh for cross-container run: listener on one node, sender on another
set -u
BIN=${BIN:-gorgona}; TMPD=/tmp/dlat; ROLE=${1:-}
case "$ROLE" in
listener)
    rm -rf "$TMPD"; mkdir -p "$TMPD"
    stdbuf -oL "$BIN" -c "$LISTEN_CONF" listen new "$KEY" 2>/dev/null |
    while IFS= read -r line; do printf '%s|%s\n' "$(date +%s%6N)" "$line"; done >"$TMPD/recv.log" &
    echo $! > "$TMPD/lpid" ;;
sender)
    mkdir -p "$TMPD"; : > "$TMPD/sent"; sent=0
    GAP=$(awk -v g="${GAP_MS:-50}" 'BEGIN{print g/1000}')
    for i in $(seq "${M:-20}"); do
        if [ -n "${BIGFILE:-}" ] && [ "$i" -eq $(( ${M:-20} / 2 )) ]; then
            echo "big-file boundary before marker $i" >&2
            "$BIN" -c "$SEND_CONF" send-file "$BIGFILE" "$KEY" >/dev/null 2>&1
        fi
        id="dl$(date +%s%6N)"
        U=$(date -u '+%Y-%m-%d %H:%M:%S'); E=$(date -u -d '+1 day' '+%Y-%m-%d %H:%M:%S')
        "$BIN" -c "$SEND_CONF" send "$U" "$E" "$id" "$KEY" 2>/dev/null | grep -q "added successfully" || { echo "send failed at $i" >&2; continue; }
        echo "$id $(date +%s%6N)" >>"$TMPD/sent"; sent=$((sent+1)); sleep "$GAP"
    done
    echo "$sent" > "$TMPD/sent_count" ;;
report)
    sent=$(cat "$TMPD/sent_count")
    for t in $(seq 30); do [ "$(grep -c '|dl' "$TMPD/recv.log")" -ge "$sent" ] && break; sleep 1; done
    kill "$(cat "$TMPD/lpid")" 2>/dev/null
    grep '|dl' "$TMPD/recv.log" | sed -E 's/^([0-9]+)\|(dl[0-9]+).*/\1 \2/' >"$TMPD/recv" || true
    awk 'NR == FNR { sent_us[$1] = $2; next } ($2 in sent_us) { d[++n] = ($1 - sent_us[$2]) / 1000.0 }
         END {
             if (n == 0) { print "delivery: no markers matched"; exit 1 }
             for (i = 2; i <= n; i++) { t = d[i]; j = i - 1; while (j >= 1 && d[j] > t) { d[j+1] = d[j]; j-- } d[j+1] = t }
             printf "delivery: %d/%s markers, min %.2f ms, p50 %.2f, p95 %.2f, p99 %.2f, max %.2f\n",
                    n, "'"$sent"'", d[1], d[int((n+1)*0.50)], d[int((n+1)*0.95)], d[int((n+1)*0.99)], d[n]
         }' "$TMPD/sent" "$TMPD/recv" ;;
esac
