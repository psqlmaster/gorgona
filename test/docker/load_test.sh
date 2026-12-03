#!/bin/bash
# Load test for the five-node mesh: PAR parallel senders on every node push
# COUNT alerts each on one fresh key, then the test verifies all nodes
# converged to identical hash chains and measures end-to-end propagation
# latency of a final marker alert. Usage: ./load_test.sh [PAR] [COUNT]
COMPOSE="docker compose -f $(dirname "$0")/docker-compose.yml"
NODES="node-a node-b node-c node-d node-e"
PAR="${1:-4}"
COUNT="${2:-25}"

# Fresh key, pub and private part distributed everywhere so any node can
# send and any node can verify the chain afterwards.
$COMPOSE exec -T node-a gorgona genkeys > /dev/null || { echo "genkeys failed"; exit 1; }
KEY=$($COMPOSE exec -T node-a sh -c 'ls -t /etc/gorgona/*.pub | head -1 | xargs basename | sed s/.pub//')
[ -z "$KEY" ] && { echo "no key"; exit 1; }
$COMPOSE exec -T node-a sh -c "cat /etc/gorgona/$KEY.pub" > /tmp/load.pub || exit 1
$COMPOSE exec -T node-a sh -c "cat /etc/gorgona/$KEY.key" > /tmp/load.key || exit 1
for n in $NODES; do
    $COMPOSE exec -T "$n" sh -c "cat > /etc/gorgona/$KEY.pub" < /tmp/load.pub || exit 1
    $COMPOSE exec -T "$n" sh -c "cat > /etc/gorgona/$KEY.key" < /tmp/load.key || exit 1
done
rm -f /tmp/load.pub /tmp/load.key

TOTAL=$((5 * PAR * COUNT))
echo "load: $PAR senders x $COUNT alerts on each of 5 nodes = $TOTAL alerts, key $KEY"

sender() { # sender NODE IDX
    local UNLOCK EXPIRE J
    for J in $(seq "$3"); do
        UNLOCK=$(date -u '+%Y-%m-%d %H:%M:%S')
        EXPIRE=$(date -u -d '+1 day' '+%Y-%m-%d %H:%M:%S')
        local OUT
        OUT=$($COMPOSE exec -T "$1" gorgona send "$UNLOCK" "$EXPIRE" "load-$1-$2-$J" "$KEY.pub" 2>&1) || { echo "SEND-FAIL $1: $OUT"; return 1; }
        echo "$OUT" | grep -q "added successfully" || { echo "REJECT $1: $OUT"; return 1; }
    done
}

FAIL=0
T0=$(date +%s)
for n in $NODES; do
    for i in $(seq "$PAR"); do
        sender "$n" "$i" "$COUNT" &
    done
done
for job in $(jobs -p); do wait "$job" || FAIL=1; done
T1=$(date +%s)
[ $FAIL -ne 0 ] && echo "WARN: some sends reported errors"
ELAPSED=$((T1 - T0)); [ $ELAPSED -le 0 ] && ELAPSED=1
echo "ingest: $TOTAL alerts in ${ELAPSED}s (~$((TOTAL / ELAPSED)) msg/s cluster-wide)"

# Marker alert from node-e, timed until it shows up on node-b.
MARK="mark-$(date -u +%s)"
UNLOCK=$(date -u '+%Y-%m-%d %H:%M:%S')
EXPIRE=$(date -u -d '+1 day' '+%Y-%m-%d %H:%M:%S')
$COMPOSE exec -T node-e gorgona send "$UNLOCK" "$EXPIRE" "$MARK" "$KEY.pub" >/dev/null || { echo "FAIL marker send"; exit 1; }
MT0=$(date +%s)
SEEN=0
for i in $(seq 1 60); do
    sleep 2
    if $COMPOSE exec -T node-b sh -c "timeout 10 gorgona listen last 3 '$KEY'" 2>/dev/null | grep -q "$MARK"; then
        SEEN=1; break
    fi
done
[ $SEEN -eq 1 ] && echo "latency: marker alert visible on node-b in $(( $(date +%s) - MT0 ))s" || { echo "FAIL marker alert never reached node-b"; FAIL=1; }

# Every node must hold the full set with identical hashes.
CONVERGED=0
for i in $(seq 1 30); do
    if "$(dirname "$0")/hash_check.sh" "$KEY" "$TOTAL" > /tmp/load_hash.log 2>&1; then
        CONVERGED=1; break
    fi
    sleep 10
done
tail -6 /tmp/load_hash.log; rm -f /tmp/load_hash.log
[ $CONVERGED -eq 1 ] || { echo "FAIL hashes did not converge"; FAIL=1; }

[ $FAIL -eq 0 ] && echo "LOAD TEST: OK" || echo "LOAD TEST: FAILED"
exit $FAIL
