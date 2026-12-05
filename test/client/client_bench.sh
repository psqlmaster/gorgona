#!/bin/bash
# Phase 0 item 2: client-side latency matrix for `gorgona send`.
# Runs PAR senders x N sends in single-key (one shard) and multi-key
# (cross-shard) modes, collects GORGONA_BENCH lines and prints p50/p95/p99
# per phase plus process overhead (wall time minus network phases).
# Usage: CONF=/abs/gorgona.conf KEYS="/abs/a.pub /abs/b.pub" ./client_bench.sh [N] [PAR_LIST]
set -u
BIN=${BIN:-./gorgona}
CONF=${CONF:?set CONF to an absolute client config path}
N=${1:-20}
PAR_LIST=${2:-"1 4 16"}
[ -n "${KEYS:-}" ] || { echo "set KEYS to a space separated list of .pub paths"; exit 2; }
case "$CONF" in /*) ;; *) echo "CONF must be absolute"; exit 2;; esac
mapfile -t KEYARR <<< "$(printf '%s\n' $KEYS)"
NKEYS=${#KEYARR[@]}
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

run_cell() { # par mode
    local par=$1 mode=$2 i s k out="$TMP/$1-$2.out" errf w0 w1 U E rc
    : > "$out"
    local t0=$(date +%s%N)
    for s in $(seq "$par"); do
        for i in $(seq "$N"); do
            if [ "$NKEYS" -gt 1 ] && [ "$mode" = multi ]; then k=${KEYARR[$(( (s + i) % NKEYS ))]}; else k=${KEYARR[0]}; fi
            U=$(date -u '+%Y-%m-%d %H:%M:%S'); E=$(date -u -d '+1 day' '+%Y-%m-%d %H:%M:%S')
            errf="$TMP/$1-$2-$s-$i.err"
            w0=$(date +%s%N)
            GORGONA_BENCH=1 "$BIN" -c "$CONF" send "$U" "$E" "cb-$1-$2-$s-$i" "$k" >>"$out" 2>"$errf"
            rc=$?
            w1=$(date +%s%N)
            echo "WALL|$(( (w1 - w0) / 1000000 ))|rc$rc" >> "$errf"
        done &
    done
    wait
    local t1=$(date +%s%N)
    local ok; ok=$(grep -c "added successfully" "$out") || true
    local total=$((par * N))
    echo "== par=$par mode=$mode ok=$ok/$total wall=$(( (t1 - t0) / 1000000 ))ms (~$(( total * 1000000000 / (t1 - t0 + 1) )) msg/s)"
    cat "$TMP"/$1-$2-*.err | awk -v par="$par" -v mode="$mode" '
        function pct(a, n, p,   i, j, t, idx) {
            for (i = 2; i <= n; i++) { t = a[i]; j = i - 1; while (j >= 1 && a[j] > t) { a[j+1] = a[j]; j-- } a[j+1] = t }
            idx = int(n * p); if (idx < 1) idx = 1; if (idx > n) idx = n
            return a[idx]
        }
        /^BENCH\|/ { split($0, b, "|"); for (f = 1; f <= 5; f++) col[f, ++nb[f]] = b[f+1]; bsum += b[6]; next }
        /^WALL\|/  { split($0, w, "|"); if (w[3] ~ /rc0$/) col[6, ++nw] = w[2] - b[6]; next }
        END {
            if (nb[1] == 0) { print "   no BENCH lines captured"; exit }
            printf "   %-8s %9s %9s %9s\n", "phase(ms)", "p50", "p95", "p99"
            name[1]="connect"; name[2]="auth"; name[3]="send"; name[4]="ack"; name[5]="net_total"; name[6]="overhead"
            for (f = 1; f <= 6; f++) {
                n = (f <= 5) ? nb[f] : nw
                if (n == 0) continue
                split("", s); for (i = 1; i <= n; i++) s[i] = col[f, i]
                printf "   %-8s %9.2f %9.2f %9.2f\n", name[f], pct(s, n, 0.50), pct(s, n, 0.95), pct(s, n, 0.99) }
        }'
}

for par in $PAR_LIST; do
    run_cell "$par" single
    [ "$NKEYS" -gt 1 ] && run_cell "$par" multi
done
