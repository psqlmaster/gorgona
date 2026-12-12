#!/bin/bash
# Background load for gfm scenarios: 1 INSERT/sec into loadgen table on the
# CURRENT leader (leader is re-detected every iteration, so the stream follows
# failovers). Keeps WAL moving so scenarios measure real replication, not a
# static cluster. Usage: loadgen.sh [duration_s] [stop_flag_file]
DIR=$(cd "$(dirname "$0")" && pwd)
COMPOSE="docker compose -f $DIR/docker-compose.yml"
NODES="node-a node-b node-c node-d node-e"
END=$((SECONDS + ${1:-600}))
STOPFLAG=${2:-}

# Table is created on whoever is leader now; standbys get it via replication.
for n in $NODES; do
    if [ "$($COMPOSE exec -T "$n" sudo -u postgres psql -p 5432 -At -c 'SELECT pg_is_in_recovery();' 2>/dev/null)" = "f" ]; then
        $COMPOSE exec -T "$n" sudo -u postgres psql -p 5432 -q -c \
            "CREATE TABLE IF NOT EXISTS loadgen(id serial primary key, ts timestamptz default now());" >/dev/null 2>&1
        break
    fi
done

while [ $SECONDS -lt $END ]; do
    [ -n "$STOPFLAG" ] && [ -f "$STOPFLAG" ] && exit 0
    for n in $NODES; do
        if [ "$($COMPOSE exec -T "$n" sudo -u postgres psql -p 5432 -At -c 'SELECT pg_is_in_recovery();' 2>/dev/null)" = "f" ]; then
            $COMPOSE exec -T "$n" sudo -u postgres psql -p 5432 -q -c \
                "INSERT INTO loadgen(ts) VALUES (now());" >/dev/null 2>&1 && break
        fi
    done
    sleep 1
done
