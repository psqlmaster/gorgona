#!/bin/bash
# One gfm node: gorgonad + PostgreSQL (via init_pg.sh) + gfm.py.
# Startup is gated by two marker files that setup.sh distributes:
#   .gfm_hash  - hash of the shared gfm channel key (then gfm.conf is rendered)
#   .gfm_ready - standbys were bootstrapped via gfm_rebuild.sh, HA may start.
# On container restart both markers are still in place and gfm starts at once.
set -e
mkdir -p /var/log/gorgona /var/lib/gorgona

gorgonad >> /var/log/gorgona/gorgonad.out 2>&1 &

bash /usr/local/bin/init_pg.sh

NODE=$(hostname)   # compose sets hostname = service name (node-a..node-e)

while [ ! -f /etc/gorgona/.gfm_hash ]; do sleep 2; done
HASH=$(cat /etc/gorgona/.gfm_hash)

# Render gfm.conf. Self is excluded from quorum_nodes: gfm.py counts itself
# once, listing it again would double-count and skew the majority math.
QN=""
for n in node-a node-b node-c; do
    [ "$n" = "$NODE" ] && continue
    QN="${QN:+$QN, }$n:5432"
done
sed -e "s/{{NODE}}/$NODE/" \
    -e "s/{{PUB_HASH}}/$HASH/" \
    -e "s|{{QUORUM_NODES}}|$QN|" \
    -e "s/{{QUORUM_TOTAL}}/${QUORUM_TOTAL:-3}/" \
    -e "s/{{PG_MAJOR}}/${PG_MAJOR:-19}/g" \
    /opt/gfm/gfm.conf.tmpl > /etc/gorgona/gfm.conf

while [ ! -f /etc/gorgona/.gfm_ready ]; do sleep 2; done

# PID1 в контейнере игнорирует SIGTERM без обработчика, а exec-нутый python
# и есть PID1 -> compose stop превращается в SIGKILL через grace period.
# Держим python ребёнком и пробрасываем сигнал явно.
python3 /usr/local/bin/gfm.py /etc/gorgona/gfm.conf &
GFM_PID=$!
trap "kill $GFM_PID 2>/dev/null" TERM INT
wait $GFM_PID
