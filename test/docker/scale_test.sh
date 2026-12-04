#!/bin/bash
# Scale test (Phase 5 criterion): node-a must accept 10k+ concurrent TCP
# connections with the protocol unchanged. Run on the testbed host.
# Raises max_clients on node-a, floods raw sockets from forked worker
# processes (each stays under the host ulimit -n), checks the kernel
# socket table and server liveness during the flood, releases, restores
# config and re-runs mesh_test as a sanity gate.
# Usage: ./scale_test.sh [N]
DIR=$(cd "$(dirname "$0")" && pwd)
COMPOSE="docker compose -f $DIR/docker-compose.yml"
N="${1:-10000}"
FAIL=0

sockstat() { docker exec gorgona-mesh-test-node-a-1 awk '/^sockets:/ {print $3}' /proc/net/sockstat; }

cp "$DIR/node-a.conf" /tmp/st_node-a.bak || exit 1
sed -i "s/^max_clients.*/max_clients = $((N + 500))/" "$DIR/node-a.conf"
$COMPOSE up -d --force-recreate node-a > /dev/null 2>&1   # must recreate: bind-mount content changes are invisible to compose
sleep 10

cat > /tmp/st_worker.py <<'PYEOF'
import socket, time, sys
n = int(sys.argv[1])
socks = []
for i in range(n):
    try:
        socks.append(socket.create_connection(("127.0.0.1", 17771), 3))
    except Exception as e:
        print(f"worker connect fail at {i}: {e}", flush=True)
        break
print(f"worker opened {len(socks)}", flush=True)
time.sleep(30)   # hold; parent kills us after the probes
PYEOF

REMAIN=$N
WPIDS=""
while [ "$REMAIN" -gt 0 ]; do
    B=$(( REMAIN > 800 ? 800 : REMAIN ))
    python3 /tmp/st_worker.py "$B" &
    WPIDS="$WPIDS $!"
    REMAIN=$((REMAIN - B))
done
sleep 12   # workers are connected and holding

USED=$(sockstat)
echo "node-a kernel sockets in use during flood: ${USED:-?}"
[ "${USED:-0}" -ge "$((N * 9 / 10))" ] || { echo "FAIL only $USED of $N connections established"; FAIL=1; }

# Server must answer text commands even under load.
printf "info\n" | timeout 5 nc -q1 127.0.0.1 17771 | head -1 | grep -q "Gorgona Node" || { echo "FAIL info not answered under flood"; FAIL=1; }

kill $WPIDS 2>/dev/null
wait 2>/dev/null
rm -f /tmp/st_worker.py
sleep 10   # server reaps the closed connections
USED_AFTER=$(sockstat)
echo "node-a kernel sockets after release: ${USED_AFTER:-?}"
[ "${USED_AFTER:-99999}" -le 500 ] || { echo "FAIL server did not reap: $USED_AFTER still in use"; FAIL=1; }

# Restore config, restart, sanity mesh test.
cp /tmp/st_node-a.bak "$DIR/node-a.conf"; rm -f /tmp/st_node-a.bak
$COMPOSE up -d --force-recreate node-a > /dev/null 2>&1
sleep 20
$DIR/mesh_test.sh > /tmp/st_mesh.log 2>&1 || { echo "FAIL mesh_test after scale test"; tail -3 /tmp/st_mesh.log; FAIL=1; }

[ $FAIL -eq 0 ] && echo "SCALE TEST: OK ($N connections)" || echo "SCALE TEST: FAILED"
exit $FAIL
