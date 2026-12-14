#!/bin/bash
# Regression for the production zpPVK9fbEqo= incident (forensics of Dec 10,
# 2026, logs on gorgonad1/vyrok).
#
# What happened there: node-200 originated HB at 19:06:50 and appended it
# after its still-alive predecessor HB_prev (window pos:12). The 170<->200
# link was down ~3 min, so 170 got the same Alert ID at 19:10:01 - by then
# HB_prev had expired AND been cleaned on 170, so it appended after the older
# anchor (pos:11). Two hashes for one id. Then HB_prev died everywhere: no
# node could resurrect it, and chain sync cannot rewrite an existing id
# (storage_add_alert dedups by id with -4), while SYNC_CHAIN compares only
# tip+count and the surviving anchors keep ancestor search away from the
# full-reset path. The fork stayed until HB_next itself expired, and the next
# cleanup race forked it again - permanently different hashes in the logs.
#
# Deterministic replay on the testbed:
#   - node-b is the victim: sync_interval=30 (its own ticks clean expired
#     alerts) and its own background stream (keeps its logical clock alive
#     while isolated from the mesh).
#   - all other nodes: sync_interval=300, chain audit 300 -> they hold the
#     expired HB_prev and do not resurrect/re-chain anything during pass 1.
#   - HB_prev is delivered everywhere; node-b is cut off; HB_next is sent
#     from node-a (appends after live HB_prev); HB_prev expires and is
#     cleaned on the isolated node-b; reconnect -> HB_next arrives late,
#     appends after the anchor. Same id, two hashes -> FAIL under current
#     code. Rule: any Alert ID held by two or more nodes must carry exactly
#     one hash everywhere.
DIR="$(dirname "$0")"
COMPOSE="docker compose -f $DIR/docker-compose.yml"
NET="gorgona-mesh-test_default"
NODES="node-a node-b node-c node-d node-e"
VICTIM=node-b
PSK=0nKQXsJintvyCls382Ny2scfYikModCYONEDfxDAFjoj
TTL_PREV="${1:-45}"    # HB_prev lifetime: expires while the victim is isolated
TTL_NEXT=300           # HB_next must stay alive through rejoin + collection

restore() {
    $COMPOSE ps -q $VICTIM | xargs -I{} docker network connect $NET {} 2>/dev/null
    for n in $NODES; do
        [ -f "/tmp/div_$n.bak" ] && { cp "/tmp/div_$n.bak" "$DIR/$n.conf"; rm -f "/tmp/div_$n.bak"; }
    done
    $COMPOSE restart $NODES > /dev/null 2>&1
}
trap 'restore' EXIT

for n in $NODES; do
    cp "$DIR/$n.conf" "/tmp/div_$n.bak" || exit 1
    if [ "$n" = "$VICTIM" ]; then S=30; else S=300; fi
    sed -i "s/^sync_interval.*/sync_interval = $S/" "$DIR/$n.conf" || exit 1
    grep -q "^chain_audit_interval" "$DIR/$n.conf" \
        || sed -i "/^max_alerts.*/a chain_audit_interval = 300" "$DIR/$n.conf" || exit 1
done
$COMPOSE restart $NODES > /dev/null 2>&1
echo "config: $VICTIM sync_interval=30 (self-cleaning), others 300, audit off; waiting for mesh"
sleep 30

$COMPOSE exec -T node-a gorgona genkeys > /dev/null || { echo "genkeys failed"; exit 1; }
KEY=$($COMPOSE exec -T node-a sh -c 'ls -t /etc/gorgona/*.pub | head -1 | xargs basename | sed s/.pub//')
[ -z "$KEY" ] && { echo "no key found on node-a"; exit 1; }
echo "test key: $KEY (HB_prev TTL ${TTL_PREV}s, HB_next TTL ${TTL_NEXT}s)"

$COMPOSE exec -T node-a sh -c "cat /etc/gorgona/$KEY.key" > /tmp/div_test.key || exit 1
$COMPOSE exec -T node-a sh -c "cat /etc/gorgona/$KEY.pub" > /tmp/div_test.pub || exit 1
for n in $NODES; do
    $COMPOSE exec -T "$n" sh -c "cat > /etc/gorgona/$KEY.key" < /tmp/div_test.key \
        || { echo "key copy to $n failed"; exit 1; }
    $COMPOSE exec -T "$n" sh -c "cat > /etc/gorgona/$KEY.pub" < /tmp/div_test.pub \
        || { echo "pub copy to $n failed"; exit 1; }
done
rm -f /tmp/div_test.key /tmp/div_test.pub

# Long-lived anchors: matching ids in every window keep chain sync on the
# SYNC_RANGE path (ancestor found, range resends dedup with -4), exactly as
# production's 13 surviving alerts did - no full reset can trigger.
for j in 1 2 3; do
    UNLOCK=$(date -u '+%Y-%m-%d %H:%M:%S')
    EXPIRE=$(date -u -d '+1 day' '+%Y-%m-%d %H:%M:%S')
    $COMPOSE exec -T node-a gorgona send "$UNLOCK" "$EXPIRE" "anchor-$j-$(date -u +%s)" "$KEY.pub" >/dev/null 2>&1 \
        || { echo "FAIL send anchor $j"; exit 1; }
done

# Background streams from BOTH node-a and node-b: keep the logical clock of
# every node flowing (like production's other channels), including the
# isolated victim, so its maintenance ticks clean expired alerts on time.
$COMPOSE exec -T node-a gorgona genkeys > /dev/null 2>&1
BG=$($COMPOSE exec -T node-a sh -c 'ls -t /etc/gorgona/*.pub | head -1 | xargs basename | sed s/.pub//')
# BG.pub must exist on every bg sender, otherwise its sends fail silently and
# the node's logical clock freezes (that is what broke an earlier run).
$COMPOSE exec -T node-a sh -c "cat /etc/gorgona/$BG.pub" > /tmp/div_bg.pub || exit 1
for n in $NODES; do
    $COMPOSE exec -T "$n" sh -c "cat > /etc/gorgona/$BG.pub" < /tmp/div_bg.pub || { echo "bg pub copy failed"; exit 1; }
done
rm -f /tmp/div_bg.pub
END=$(( $(date +%s) + 300 ))
bg_stream() {
    while [ "$(date +%s)" -lt "$END" ]; do
        UNLOCK=$(date -u '+%Y-%m-%d %H:%M:%S')
        EXPIRE=$(date -u -d '+1 day' '+%Y-%m-%d %H:%M:%S')
        $COMPOSE exec -T "$1" gorgona send "$UNLOCK" "$EXPIRE" "bg-$1-$(date -u +%s)" "$BG.pub" >/dev/null 2>&1
        sleep 5
    done
}
bg_stream node-a & PID_BG_A=$!
bg_stream node-b & PID_BG_B=$!

send_hb() { # $1 = node, $2 = tag, $3 = ttl
    local UNLOCK=$(date -u '+%Y-%m-%d %H:%M:%S')
    local EXPIRE=$(date -u -d "+$3 sec" '+%Y-%m-%d %H:%M:%S')
    $COMPOSE exec -T "$1" gorgona send "$UNLOCK" "$EXPIRE" "hb-$2-$(date -u +%s)" "$KEY.pub" >/dev/null 2>&1 \
        || { echo "FAIL send hb-$2 from $1"; return 1; }
}

# HB_prev: lands everywhere.
send_hb node-a prev "$TTL_PREV" || exit 1
sleep 10

# Cut the victim off, like the flapping 170<->200 link.
$COMPOSE ps -q $VICTIM | xargs -I{} docker network disconnect -f $NET {} || { echo "disconnect failed"; exit 1; }
echo "victim $VICTIM isolated"

# HB_next: originated on node-a, whose tip is the live HB_prev.
sleep 5
send_hb node-a next "$TTL_NEXT" || exit 1
echo "HB_next sent from node-a (after live HB_prev there)"

# Let HB_prev expire and be cleaned by the victim's own ticks. Then kill
# HB_prev on the mesh side too (`status` runs maintenance; node-a already
# appended HB_next after it, so the fork is frozen): with no holder left,
# nobody can resurrect HB_prev into the victim and re-chain the fork away -
# exactly like production, where the predecessor died on both sides.
sleep $((TTL_PREV + 25))
cmd="status $PSK"
for p in 17771 17773 17774 17775; do echo "$cmd" | nc -w2 127.0.0.1 $p >/dev/null 2>&1; done
$COMPOSE ps -q $VICTIM | xargs -I{} docker network connect $NET {} || { echo "connect failed"; exit 1; }
# Mesh rejoin after a link flap takes tens of seconds (AUTH + chain sync).
echo "$VICTIM reconnected, waiting for the late HB_next to land"
HB_NEXT_ID=$(docker logs gorgona-mesh-test-node-a-1 2>&1 | grep -a "appended" | grep -a "$KEY" | tail -1 | awk '{print $8}')
LANDED=0
for t in $(seq 1 40); do
    sleep 5
    if docker logs gorgona-mesh-test-$VICTIM-1 2>&1 | grep -a "$HB_NEXT_ID" | grep -aqE "appended|backfilled"; then
        LANDED=1; break
    fi
done
[ "$LANDED" = 1 ] || { echo "FAIL HB_next never reached $VICTIM after reconnect"; exit 1; }
echo "HB_next landed on $VICTIM (id $HB_NEXT_ID), collecting"
sleep 2

collect() { # $1 = dest dir
    for n in $NODES; do
        : > "$1/$n"
        $COMPOSE exec -T "$n" sh -c "timeout 60 gorgona -v listen last 30 '$KEY'" 2>/dev/null \
            | awk '/^Alert ID: [0-9]+/{split($0,a," "); id=a[3]} /^Hash in the chain: [0-9]+/{split($0,a," "); print id, a[5]}' > "$1/$n"
        sort -k1,1n -u -o "$1/$n" "$1/$n"
    done
}

check_rule() { # $1 = dir; prints divergent ids (one per line)
    cat "$1"/node-* | sort -u | awk '
        { if (!($1 in h)) h[$1]=$2; else if (h[$1] != $2) bad[$1]=1 }
        END { for (id in bad) print id }' | sort -n
}

kill $PID_BG_A $PID_BG_B 2>/dev/null; wait 2>/dev/null

TMP=$(mktemp -d); trap 'rm -rf "$TMP"; restore' EXIT
mkdir -p "$TMP/pass1"
collect "$TMP/pass1"

TOTAL=$(cat "$TMP/pass1"/node-* | awk '{print $1}' | sort -u | wc -l)
echo "distinct alert ids alive cluster-wide: $TOTAL"
[ "$TOTAL" -lt 4 ] && { echo "FAIL test did not exercise the window (only $TOTAL ids)"; exit 1; }

BAD=$(check_rule "$TMP/pass1")
if [ -n "$BAD" ]; then
    echo "FAIL chain divergence: $(echo "$BAD" | wc -l)/$TOTAL alert ids carry different hashes on different nodes:"
    ID=$(echo "$BAD" | head -1)
    grep -H "^$ID " "$TMP/pass1"/node-* | sed 's|.*/pass1/||'
    echo "HASH DIVERGENCE TEST: FAILED"
    exit 1
fi
echo "PASS all common ids share one hash"
[ $(( $(wc -l < "$TMP/pass1/$VICTIM") )) -ge 2 ] || echo "NOTE: $VICTIM collected little, check the run"
echo "HASH DIVERGENCE TEST: OK"
