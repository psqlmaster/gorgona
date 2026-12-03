#!/bin/bash
# End-to-end delivery test across the five-node mesh: generate a key on
# node-a, distribute the private key to every other node, send one alert
# from node-a and verify it arrives on nodes b..e via gossip replication.
COMPOSE="docker compose -f $(dirname "$0")/docker-compose.yml"
NODES="node-b node-c node-d node-e"

$COMPOSE exec -T node-a gorgona genkeys > /dev/null || { echo "genkeys failed"; exit 1; }
KEY=$($COMPOSE exec -T node-a sh -c 'ls -t /etc/gorgona/*.pub | head -1 | xargs basename | sed s/.pub//')
if [ -z "$KEY" ]; then echo "no key found on node-a"; exit 1; fi
echo "test key: $KEY"

$COMPOSE exec -T node-a sh -c "cat /etc/gorgona/$KEY.key" > /tmp/mesh_test.key || exit 1
for n in $NODES; do
    $COMPOSE exec -T "$n" sh -c "cat > /etc/gorgona/$KEY.key" < /tmp/mesh_test.key || { echo "key copy to $n failed"; exit 1; }
done
rm -f /tmp/mesh_test.key

MSG="mesh5-$(date -u +%s)"
# unlock_at must stay within STALE_THRESHOLD_SEC (120s) of cluster time
UNLOCK=$(date -u '+%Y-%m-%d %H:%M:%S')
EXPIRE=$(date -u -d '+1 day' '+%Y-%m-%d %H:%M:%S')
$COMPOSE exec -T node-a gorgona send "$UNLOCK" "$EXPIRE" "$MSG" "$KEY.pub" || { echo "send failed"; exit 1; }

FAIL=0
for n in $NODES; do
    OUT=$($COMPOSE exec -T "$n" sh -c "timeout 20 gorgona listen last 5 '$KEY'" 2>/dev/null)
    if echo "$OUT" | grep -q "$MSG"; then
        echo "PASS $n received alert"
    else
        echo "FAIL $n did not receive alert"
        FAIL=1
    fi
done

# The sender itself must have the alert stored as well.
OUT=$($COMPOSE exec -T node-a sh -c "timeout 10 gorgona listen last 5 '$KEY'" 2>/dev/null)
echo "$OUT" | grep -q "$MSG" && echo "PASS node-a (sender) has it" || { echo "FAIL node-a lost its own alert"; FAIL=1; }

[ $FAIL -eq 0 ] && echo "MESH DELIVERY TEST: OK" || echo "MESH DELIVERY TEST: FAILED"
exit $FAIL
