#!/bin/bash
# Regression for the production CW+DFHESGVw= churn (observed Dec 15, 2026 on
# gorgonad1/vyrok): a high-volume key whose window is pinned full at
# max_alerts. Removal there is pure deterministic trim (max_alert_ttl is 90
# days, nothing expires), so two nodes holding the same set must stay locked
# forever. Yet they sat permanently one alert apart (node-170 pos:1000,
# node-200 pos:999): a self-sustaining off-by-one fork at the trim boundary
# that range sync cannot clear (dedup -4) and that full sync kept re-racing -
# live gossip REPL frames are wire-identical to the donor's SYNC_REC stream,
# so an alert landing mid-pull re-skewed membership before the pull finished.
# Result: "hash mismatch without gaps -> Resetting" fired ~6x/day per key and
# never settled (churn), with delivery itself unaffected.
#
# Deterministic replay on the testbed:
#   - max_alerts is forced small (default 20) so a steady stream saturates the
#     window and trims the oldest id on every insert, like production.
#   - node-a streams one key continuously; node-b is the victim and gets its
#     link flapped mid-stream: while isolated it freezes an old top-N, origin
#     advances and trims those ids away, so on rejoin membership forks at the
#     trim boundary -> full-sync path.
#   - After settling, rule: any Alert ID held by two or more nodes must carry
#     exactly one hash everywhere. With the atomic full-sync freeze (park live
#     inserts during the pull, replay on SYNC_REC_END) the fork heals and stays
#     healed; without it the saturated window keeps re-forking.
DIR="$(dirname "$0")"
COMPOSE="docker compose -f $DIR/docker-compose.yml"
NET="gorgona-mesh-test_default"
NODES="node-a node-b node-c node-d node-e"
VICTIM=node-b
PSK=0nKQXsJintvyCls382Ny2scfYikModCYONEDfxDAFjoj
MAXA="${1:-20}"        # tiny window so the stream saturates and trims constantly
DURATION="${2:-180}"   # seconds of continuous streaming to one key

restore() {
    $COMPOSE ps -q $VICTIM | xargs -I{} docker network connect $NET {} 2>/dev/null
    for n in $NODES; do
        [ -f "/tmp/sat_$n.bak" ] && { cp "/tmp/sat_$n.bak" "$DIR/$n.conf"; rm -f "/tmp/sat_$n.bak"; }
    done
    $COMPOSE restart $NODES > /dev/null 2>&1
}
trap 'restore' EXIT

for n in $NODES; do
    cp "$DIR/$n.conf" "/tmp/sat_$n.bak" || exit 1
    sed -i "s/^max_alerts.*/max_alerts = $MAXA/" "$DIR/$n.conf" || exit 1
    sed -i "s/^sync_interval.*/sync_interval = 8/" "$DIR/$n.conf" || exit 1
    grep -q "^chain_audit_interval" "$DIR/$n.conf" \
        || sed -i "/^max_alerts.*/a chain_audit_interval = 20" "$DIR/$n.conf" || exit 1
done
$COMPOSE restart $NODES > /dev/null 2>&1
echo "config: max_alerts=$MAXA, sync_interval=8 on all nodes; waiting for mesh"
sleep 30

$COMPOSE exec -T node-a gorgona genkeys > /dev/null || { echo "genkeys failed"; exit 1; }
KEY=$($COMPOSE exec -T node-a sh -c 'ls -t /etc/gorgona/*.pub | head -1 | xargs basename | sed s/.pub//')
[ -z "$KEY" ] && { echo "no key found on node-a"; exit 1; }
echo "test key: $KEY (saturated window, ${DURATION}s stream)"

$COMPOSE exec -T node-a sh -c "cat /etc/gorgona/$KEY.key" > /tmp/sat_test.key || exit 1
$COMPOSE exec -T node-a sh -c "cat /etc/gorgona/$KEY.pub" > /tmp/sat_test.pub || exit 1
for n in $NODES; do
    $COMPOSE exec -T "$n" sh -c "cat > /etc/gorgona/$KEY.key" < /tmp/sat_test.key \
        || { echo "key copy to $n failed"; exit 1; }
    $COMPOSE exec -T "$n" sh -c "cat > /etc/gorgona/$KEY.pub" < /tmp/sat_test.pub \
        || { echo "pub copy to $n failed"; exit 1; }
done
rm -f /tmp/sat_test.key /tmp/sat_test.pub

send_one() { # $1 = node
    local UNLOCK=$(date -u '+%Y-%m-%d %H:%M:%S')
    local EXPIRE=$(date -u -d '+1 day' '+%Y-%m-%d %H:%M:%S')
    $COMPOSE exec -T "$1" gorgona send "$UNLOCK" "$EXPIRE" "sat-$(date -u +%s%N)" "$KEY.pub" >/dev/null 2>&1
}

# Steady stream from the origin keeps every node's window pinned at max_alerts.
END=$(( $(date +%s) + DURATION ))
FLAPPED=0
echo "streaming to $KEY from node-a for ${DURATION}s (window=$MAXA)"
while [ "$(date +%s)" -lt "$END" ]; do
    send_one node-a
    # Mid-stream link flap on the victim: it freezes an old top-N while the
    # origin advances and trims those ids away -> trim-boundary fork on rejoin.
    if [ "$FLAPPED" = 0 ] && [ "$(date +%s)" -ge $(( END - DURATION / 2 )) ]; then
        FLAPPED=1
        $COMPOSE ps -q $VICTIM | xargs -I{} docker network disconnect -f $NET {} \
            || { echo "disconnect failed"; exit 1; }
        echo "victim $VICTIM isolated mid-stream (seeding trim-boundary fork)"
        sleep 30
        $COMPOSE ps -q $VICTIM | xargs -I{} docker network connect $NET {} \
            || { echo "connect failed"; exit 1; }
        echo "victim $VICTIM reconnected"
    fi
    sleep 2
done

# Let the mesh settle: chain sync + full-sync freeze/replay must heal the fork
# and keep it healed under continued (now quiescent) state.
echo "stream done, settling for convergence"
sleep 60

collect() { # $1 = dest dir
    for n in $NODES; do
        : > "$1/$n"
        $COMPOSE exec -T "$n" sh -c "timeout 60 gorgona -v listen last $((MAXA + 5)) '$KEY'" 2>/dev/null \
            | awk '/^Alert ID: [0-9]+/{split($0,a," "); id=a[3]} /^Hash in the chain: [0-9]+/{split($0,a," "); print id, a[5]}' > "$1/$n"
        sort -k1,1n -u -o "$1/$n" "$1/$n"
    done
}

check_rule() { # $1 = dir; prints divergent ids (one per line)
    cat "$1"/node-* | sort -u | awk '
        { if (!($1 in h)) h[$1]=$2; else if (h[$1] != $2) bad[$1]=1 }
        END { for (id in bad) print id }' | sort -n
}

TMP=$(mktemp -d); trap 'rm -rf "$TMP"; restore' EXIT
mkdir -p "$TMP/pass1"
collect "$TMP/pass1"

TOTAL=$(cat "$TMP/pass1"/node-* | awk '{print $1}' | sort -u | wc -l)
echo "distinct alert ids alive cluster-wide: $TOTAL"
[ "$TOTAL" -lt 4 ] && { echo "FAIL test did not exercise the window (only $TOTAL ids)"; exit 1; }

# Churn telemetry: how many full-sync resets each node logged this run.
echo "full-sync reset counts per node (churn):"
for n in $NODES; do
    c=$(docker logs gorgona-mesh-test-$n-1 2>&1 | grep -a "$KEY" | grep -ac Resetting)
    echo "  $n: ${c:-0}"
done

# Diagnostic: are the diverged nodes holding identical ID SETS (true fork) or
# different sets (replication gap)? Print per-node id-set fingerprint.
echo "per-node id-set fingerprint (count | md5 of sorted ids):"
for n in $NODES; do
    cnt=$(awk '{print $1}' "$TMP/pass1/$n" | sort -u | wc -l)
    fp=$(awk '{print $1}' "$TMP/pass1/$n" | sort -un | md5sum | cut -c1-12)
    echo "  $n: count=$cnt setfp=$fp"
done

BAD=$(check_rule "$TMP/pass1")
if [ -n "$BAD" ]; then
    echo "FAIL saturated-window divergence: $(echo "$BAD" | wc -l)/$TOTAL alert ids carry different hashes on different nodes:"
    ID=$(echo "$BAD" | head -1)
    grep -H "^$ID " "$TMP/pass1"/node-* | sed 's|.*/pass1/||'
    echo "SATURATION TEST: FAILED"
    exit 1
fi
echo "PASS all common ids share one hash (saturated window converged and held)"
echo "SATURATION TEST: OK"
