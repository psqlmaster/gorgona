#!/bin/bash
# Split-brain test, a docker simulation of the manual procedure from github
# discussion #15: isolate one node from the mesh network, send diverging
# alerts on both sides of the partition, reconnect and verify that chain
# healing converges to identical hashes and both messages are present.
COMPOSE="docker compose -f $(dirname "$0")/docker-compose.yml"
NET="gorgona-mesh-test_default"
ISO=node-c
LIVE=node-a
NODES="node-b node-c node-d node-e"

# Fresh key distributed everywhere so both sides can decrypt after healing.
$COMPOSE exec -T $LIVE gorgona genkeys > /dev/null || { echo "genkeys failed"; exit 1; }
KEY=$($COMPOSE exec -T $LIVE sh -c 'ls -t /etc/gorgona/*.pub | head -1 | xargs basename | sed s/.pub//')
[ -z "$KEY" ] && { echo "no key"; exit 1; }
echo "test key: $KEY, isolating $ISO from $NET"
# Both sides must hold the pub (to send) and the private key (to decrypt).
$COMPOSE exec -T $LIVE sh -c "cat /etc/gorgona/$KEY.pub" > /tmp/part_test.pub || exit 1
$COMPOSE exec -T $LIVE sh -c "cat /etc/gorgona/$KEY.key" > /tmp/part_test.key || exit 1
for n in $NODES; do
    $COMPOSE exec -T "$n" sh -c "cat > /etc/gorgona/$KEY.pub" < /tmp/part_test.pub || exit 1
    $COMPOSE exec -T "$n" sh -c "cat > /etc/gorgona/$KEY.key" < /tmp/part_test.key || exit 1
done
rm -f /tmp/part_test.pub /tmp/part_test.key

send() { # send NODE TEXT
    local UNLOCK=$(date -u '+%Y-%m-%d %H:%M:%S')
    local EXPIRE=$(date -u -d '+1 day' '+%Y-%m-%d %H:%M:%S')
    $COMPOSE exec -T "$1" gorgona send "$UNLOCK" "$EXPIRE" "$2" "$KEY.pub" || { echo "FAIL: send from $1 did not go through"; exit 1; }
}

# Shared alert before the partition, must reach everyone.
send $LIVE "part-pre-$(date -u +%s)"
sleep 20

# Cut the isolated node off from the mesh (its localhost daemon stays usable).
$COMPOSE ps -q $ISO | xargs -I{} docker network disconnect -f $NET {} || { echo "disconnect failed"; exit 1; }
echo "partition open"

MSG_ISO="part-iso-$(date -u +%s)"
send $ISO "$MSG_ISO"
sleep 3
MSG_LIVE="part-live-$(date -u +%s)"
send $LIVE "$MSG_LIVE"

sleep 10
$COMPOSE ps -q $ISO | xargs -I{} docker network connect $NET {} || { echo "connect failed"; exit 1; }
echo "partition closed, waiting for chain healing"

# Poll until every node reports identical hashes for the key.
FAIL=1
for i in $(seq 1 24); do
    sleep 10
    if "$(dirname "$0")/hash_check.sh" "$KEY" 20 > /tmp/part_hash.log 2>&1; then
        FAIL=0
        break
    fi
done
tail -6 /tmp/part_hash.log
rm -f /tmp/part_hash.log
[ $FAIL -eq 0 ] || { echo "SPLIT-BRAIN TEST: hashes did not converge"; exit 1; }

# Both diverging messages must be visible on both sides of the former split.
OUT=$($COMPOSE exec -T $LIVE sh -c "timeout 15 gorgona listen last 5 '$KEY'" 2>/dev/null)
echo "$OUT" | grep -q "$MSG_ISO" && echo "PASS $LIVE received the isolated alert" || { echo "FAIL $LIVE missed $MSG_ISO"; FAIL=1; }
OUT=$($COMPOSE exec -T $ISO sh -c "timeout 15 gorgona listen last 5 '$KEY'" 2>/dev/null)
echo "$OUT" | grep -q "$MSG_LIVE" && echo "PASS $ISO received the online alert" || { echo "FAIL $ISO missed $MSG_LIVE"; FAIL=1; }

[ $FAIL -eq 0 ] && echo "SPLIT-BRAIN TEST: OK" || echo "SPLIT-BRAIN TEST: FAILED"
exit $FAIL
