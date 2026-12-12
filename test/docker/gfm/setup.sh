#!/bin/bash
# Bring the gfm stand up and bootstrap it into the star topology
# (node-a = leader, node-b..e = standbys). Run after `up -d --build`.
# Assumes all 5 containers are created together; if you recreated only one
# container after `down`, do a full `down -v && setup.sh` instead.
DIR=$(cd "$(dirname "$0")" && pwd)
COMPOSE="docker compose -f $DIR/docker-compose.yml"
NODES="node-a node-b node-c"

$COMPOSE up -d || exit 1

echo "waiting for containers..."
for n in $NODES; do
    ok=0
    for i in $(seq 1 60); do
        $COMPOSE exec -T "$n" test -d /etc/gorgona >/dev/null 2>&1 && { ok=1; break; }
        sleep 1
    done
    [ $ok -eq 1 ] || { echo "FATAL: $n not ready"; exit 1; }
done

# One shared gfm channel key for the whole cluster (same trick as mesh_test.sh):
# every node sends and listens on the same hash, nodes are told apart by the
# node_address field inside the messages. The pair is FIXED and lives in
# test/docker/gfm/keys/ - it survives `down -v`, so operators can keep reading
# the alert channel with the same client config across resets.
KEY_DIR=$DIR/keys
PUB_FILE=$(ls "$KEY_DIR"/*.pub 2>/dev/null | head -1)
[ -n "$PUB_FILE" ] || { echo "FATAL: no key pair in $KEY_DIR (expected <hash>.pub + <hash>.key)"; exit 1; }
HASH=$(basename "$PUB_FILE" .pub)
[ -f "$KEY_DIR/$HASH.key" ] || { echo "FATAL: missing $KEY_DIR/$HASH.key"; exit 1; }
for n in $NODES; do
    $COMPOSE exec -T "$n" sh -c "cat > /etc/gorgona/$HASH.key" < "$KEY_DIR/$HASH.key" || exit 1
    $COMPOSE exec -T "$n" sh -c "cat > /etc/gorgona/$HASH.pub" < "$PUB_FILE" || exit 1
    echo "$HASH" | $COMPOSE exec -T "$n" sh -c 'cat > /etc/gorgona/.gfm_hash' || exit 1
done
echo "gfm channel key: $HASH"

echo "waiting for rendered gfm.conf on all nodes..."
for n in $NODES; do
    ok=0
    for i in $(seq 1 180); do
        $COMPOSE exec -T "$n" test -f /etc/gorgona/gfm.conf >/dev/null 2>&1 && { ok=1; break; }
        sleep 1
    done
    [ $ok -eq 1 ] || { echo "FATAL: gfm.conf not rendered on $n"; exit 1; }
done

# Bootstrap standbys BEFORE gfm starts: basebackup from node-a, slot per child,
# standby.signal - so no empty-node election storm happens at t=0.
# The data dir is wiped first on purpose: freshly initdb'ed clusters created
# within the same second share an identifier and pg_rewind "succeeds" between
# them, leaving a WAL-inconsistent standby instead of a real basebackup.
echo "bootstrapping standbys from node-a..."
for n in node-b node-c; do
    $COMPOSE exec -T "$n" sh -c "pg_ctlcluster ${PG_MAJOR:-19} main stop >/dev/null 2>&1 || true; rm -rf /var/lib/postgresql/${PG_MAJOR:-19}/main/*" || exit 1
    $COMPOSE exec -T "$n" bash /usr/local/bin/gfm_rebuild.sh /etc/gorgona/gfm.conf node-a \
        || { echo "FATAL: rebuild of $n failed (see $COMPOSE logs $n)"; exit 1; }
done

for n in $NODES; do $COMPOSE exec -T "$n" touch /etc/gorgona/.gfm_ready; done
echo "GFM STAND READY (node-a = leader, node-b..e = standbys)"
