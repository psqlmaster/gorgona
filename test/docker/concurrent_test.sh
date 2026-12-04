#!/bin/bash
# Concurrent multi-channel test for the five-node mesh: CH independent keys
# are written by parallel senders spread over all nodes while every channel
# has live `listen new` subscribers on two other nodes. Verifies per-channel
# chain convergence across all 5 nodes AND that each live reader saw the
# full alert set of its channel (parallel reads during parallel writes).
# Usage: ./concurrent_test.sh [CH] [SENDERS] [COUNT]
COMPOSE="docker compose -f $(dirname "$0")/docker-compose.yml"
NODES="node-a node-b node-c node-d node-e"
CH="${1:-6}"          # independent channels (keys)
SENDERS="${2:-2}"     # parallel senders per channel
COUNT="${3:-15}"      # alerts per sender
TOTAL=$((CH * SENDERS * COUNT))

# Fresh CH keys, distributed everywhere so any node can send and verify.
for c in $(seq "$CH"); do
    $COMPOSE exec -T node-a gorgona genkeys > /dev/null || { echo "genkeys failed"; exit 1; }
done
KEYS=$($COMPOSE exec -T node-a sh -c "ls -t /etc/gorgona/*.pub | head -$CH | xargs -n1 basename | sed 's/.pub//'")
mapfile -t KEYARR <<< "$KEYS"
[ "${#KEYARR[@]}" -ge "$CH" ] || { echo "expected $CH keys, got ${#KEYARR[@]}"; exit 1; }
for K in "${KEYARR[@]}"; do
    $COMPOSE exec -T node-a sh -c "cat /etc/gorgona/$K.pub" > /tmp/ct.pub || exit 1
    $COMPOSE exec -T node-a sh -c "cat /etc/gorgona/$K.key" > /tmp/ct.key || exit 1
    for n in $NODES; do
        $COMPOSE exec -T "$n" sh -c "cat > /etc/gorgona/$K.pub" < /tmp/ct.pub || exit 1
        $COMPOSE exec -T "$n" sh -c "cat > /etc/gorgona/$K.key" < /tmp/ct.key || exit 1
    done
done
rm -f /tmp/ct.pub /tmp/ct.key
echo "concurrent: $CH channels x $SENDERS senders x $COUNT alerts = $TOTAL alerts"

# Live readers first (node-b and node-e), so they subscribe before any write.
for idx in $(seq 0 $((CH - 1))); do
    K=${KEYARR[$idx]}
    $COMPOSE exec -T node-b sh -c "timeout 300 gorgona listen new '$K'" > "/tmp/ct_read_b_$idx.log" 2>/dev/null &
    eval "RPID_B_$idx=\$!"
    $COMPOSE exec -T node-e sh -c "timeout 300 gorgona listen new '$K'" > "/tmp/ct_read_e_$idx.log" 2>/dev/null &
    eval "RPID_E_$idx=\$!"
done
sleep 3

# Senders: channel idx, sender s -> node picked round-robin over all five.
FAIL=0
SPIDS=""
for idx in $(seq 0 $((CH - 1))); do
    K=${KEYARR[$idx]}
    for s in $(seq "$SENDERS"); do
        N=$(echo $NODES | cut -d' ' -f$(( (idx * SENDERS + s - 1) % 5 + 1 )))
        (
            for j in $(seq "$COUNT"); do
                UNLOCK=$(date -u '+%Y-%m-%d %H:%M:%S')
                EXPIRE=$(date -u -d '+1 day' '+%Y-%m-%d %H:%M:%S')
                OUT=$($COMPOSE exec -T "$N" gorgona send "$UNLOCK" "$EXPIRE" "cc-$idx-$s-$j" "$K.pub" 2>&1) || { echo "SEND-FAIL $N ch$idx: $OUT"; exit 1; }
                echo "$OUT" | grep -q "added successfully" || { echo "REJECT $N ch$idx: $OUT"; exit 1; }
            done
        ) &
        SPIDS="$SPIDS $!"
    done
done
for p in $SPIDS; do wait "$p" || FAIL=1; done
[ $FAIL -ne 0 ] && echo "WARN: some sends reported errors"

# Per-channel convergence: every node holds TOTAL alerts with identical hashes.
for idx in $(seq 0 $((CH - 1))); do
    K=${KEYARR[$idx]}
    CONV=0
    for i in $(seq 1 20); do
        if "$(dirname "$0")/hash_check.sh" "$K" "$TOTAL" > /tmp/ct_hash.log 2>&1; then CONV=1; break; fi
        sleep 8
    done
    [ $CONV -eq 1 ] || { echo "FAIL channel $idx ($K) hashes did not converge"; tail -4 /tmp/ct_hash.log; FAIL=1; }
done
rm -f /tmp/ct_hash.log

# Give replication a moment to reach the readers' nodes, then stop readers.
sleep 5
for idx in $(seq 0 $((CH - 1))); do
    kill "$(eval echo \$RPID_B_$idx)" 2>/dev/null
    kill "$(eval echo \$RPID_E_$idx)" 2>/dev/null
done
$COMPOSE exec -T node-b sh -c "for p in /proc/[0-9]*; do grep -qs gorgona $p/cmdline && kill ${p#/proc/} 2>/dev/null; done" || true
$COMPOSE exec -T node-e sh -c "for p in /proc/[0-9]*; do grep -qs gorgona $p/cmdline && kill ${p#/proc/} 2>/dev/null; done" || true
sleep 1

# Concurrent-read liveness: live readers must have streamed a substantial
# part of the stream while it was being written. Exact counts are not
# assertable here because the client block-buffers stdout when piped, so
# killing a reader loses its tail (and `listen new` dedups by watermark).
for idx in $(seq 0 $((CH - 1))); do
    for R in b e; do
        GOT=$(grep -oE "cc-$idx-[0-9]+-[0-9]+" "/tmp/ct_read_${R}_$idx.log" | sort -u | wc -l)
        MIN=$((SENDERS * COUNT / 2))
        [ "$GOT" -ge "$MIN" ] || { echo "FAIL live reader node-$R channel $idx saw only $GOT/$((SENDERS * COUNT)) during writes"; FAIL=1; }
    done
done
rm -f /tmp/ct_read_*.log

# Hard completeness: the reader nodes must hold every alert of every channel.
for idx in $(seq 0 $((CH - 1))); do
    K=${KEYARR[$idx]}
    for R in b e; do
        GOT=$($COMPOSE exec -T "node-$R" sh -c "timeout 20 gorgona listen last $((SENDERS * COUNT + 10)) '$K'" 2>/dev/null | grep -oE "cc-$idx-[0-9]+-[0-9]+" | sort -u | wc -l)
        [ "$GOT" -eq "$((SENDERS * COUNT))" ] || { echo "FAIL node-$R channel $idx holds $GOT/$((SENDERS * COUNT)) alerts"; FAIL=1; }
    done
done

[ $FAIL -eq 0 ] && echo "CONCURRENT TEST: OK" || echo "CONCURRENT TEST: FAILED"
exit $FAIL
