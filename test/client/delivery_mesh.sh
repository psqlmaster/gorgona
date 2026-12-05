#!/bin/bash
# Phase 0 item 4 (mesh driver): starts listener on node-b, sender on node-a, report on node-b.
# Run from the testbed host tree /root/gorgona-testbed; env: BIGFILE=<path in node-a>, M, GAP_MS.
# runs on the testbed host; env: BIGFILE=<path in node-a>, M, GAP_MS
C="docker compose -f /root/gorgona-testbed/test/docker/docker-compose.yml"
KEY=${KEY:-$(docker exec gorgona-mesh-test-node-a-1 sh -c 'ls -t /etc/gorgona/*.key | head -1 | xargs basename | sed s/.key$//')}
export KEY
$C exec -d node-b bash -c "BIN=gorgona LISTEN_CONF=/etc/gorgona/gorgona.conf KEY=$KEY bash /tmp/delivery_roles.sh listener"
sleep 2
$C exec -T node-a bash -c "BIGFILE=${BIGFILE:-} BIN=gorgona SEND_CONF=/etc/gorgona/gorgona.conf KEY=$KEY M=${M:-20} GAP_MS=${GAP_MS:-50} bash /tmp/delivery_roles.sh sender"
$C cp node-a:/tmp/dlat/sent /tmp/dl_sent && $C cp node-a:/tmp/dlat/sent_count /tmp/dl_cnt
$C cp /tmp/dl_sent node-b:/tmp/dlat/sent && $C cp /tmp/dl_cnt node-b:/tmp/dlat/sent_count
$C exec -T node-b bash -c "BIN=gorgona KEY=$KEY bash /tmp/delivery_roles.sh report"
