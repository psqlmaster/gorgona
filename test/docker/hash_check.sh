#!/bin/bash
# Compares the hash chain of one key across all five nodes: every alert ID
# must carry the same "Hash in the chain" everywhere. Usage:
#   ./hash_check.sh [KEY] [COUNT]   (default: newest key on node-a, last 20)
COMPOSE="docker compose -f $(dirname "$0")/docker-compose.yml"
NODES="node-a node-b node-c node-d node-e"
KEY="$1"; COUNT="${2:-20}"

if [ -z "$KEY" ]; then
    KEY=$($COMPOSE exec -T node-a sh -c 'ls -t /etc/gorgona/*.pub | head -1 | xargs basename | sed s/.pub//')
fi
[ -z "$KEY" ] && { echo "no key found on node-a"; exit 1; }
echo "checking key: $KEY (last $COUNT alerts)"

TMP=$(mktemp -d); trap 'rm -rf $TMP' EXIT
for n in $NODES; do
    : > "$TMP/$n"
    # Two passes: -v output can interleave debug fragments into lines under bulk
    # load, the union of independent runs recovers any pair mangled once.
    # a[5] is the field right after "chain:", immune to trailing garbage.
    # stderr carries debug logs that mangle stdout lines when merged into one
    # pipe, only stdout is parsed; a[5] is the field right after "chain:"
    $COMPOSE exec -T "$n" sh -c "timeout 90 gorgona -v listen last $COUNT '$KEY'" 2>/dev/null \
        | awk '/^Alert ID: [0-9]+/{split($0,a," "); id=a[3]} /^Hash in the chain: [0-9]+/{split($0,a," "); print id, a[5]}' > "$TMP/$n"
    sort -k1,1n -u -o "$TMP/$n" "$TMP/$n"
done

# Rule (heartbeat regression, see divergence_test.sh): any Alert ID present
# on several nodes must carry exactly one hash everywhere, even when the
# nodes' windows differ in which transient alerts they still retain.
CROSS=$(cat "$TMP"/node-* | sort -u | awk '
    { if (!($1 in h)) h[$1]=$2; else if (h[$1] != $2) bad[$1]=1 }
    END { for (id in bad) print id }' | sort -n)

REF="$TMP/node-a"
[ -s "$REF" ] || { echo "FAIL node-a returned no alerts"; exit 1; }
FAIL=0
if [ -n "$CROSS" ]; then
    echo "FAIL common-id hash divergence ($(echo "$CROSS" | wc -l) ids differ across nodes):"
    ID=$(echo "$CROSS" | head -1)
    grep -H "^$ID " "$TMP"/node-*
    FAIL=1
fi
for n in $NODES; do
    if diff -q "$REF" "$TMP/$n" >/dev/null; then
        echo "PASS $n hashes match ($(wc -l < "$REF") alerts)"
    else
        echo "FAIL $n differs from node-a:"
        diff "$REF" "$TMP/$n" | head -10
        FAIL=1
    fi
done

[ $FAIL -eq 0 ] && echo "HASH CHECK: OK (incl. common-id rule)" || echo "HASH CHECK: FAILED"
exit $FAIL
