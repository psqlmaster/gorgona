#!/bin/bash
# Idempotent PostgreSQL bootstrap for one gfm node. Runs on every container
# start, before gfm.py. The named volume hides the image's cluster dir, so
# the cluster is (re)created on first boot with data checksums - pg_rewind
# needs checksums or wal_log_hints to bring a crashed old leader back.
set -e
PGV=${PG_MAJOR:-19}
INST=main
PGDATA_DIR=/var/lib/postgresql/$PGV/$INST
CONF=/etc/postgresql/$PGV/$INST/postgresql.conf
HBA=/etc/postgresql/$PGV/$INST/pg_hba.conf

FIRST_BOOT=0
if [ ! -f "$PGDATA_DIR/PG_VERSION" ]; then
    pg_dropcluster --stop $PGV $INST >/dev/null 2>&1 || true
    pg_createcluster --start-conf=manual $PGV $INST -- --data-checksums >/dev/null
    FIRST_BOOT=1
fi

if [ ! -f "$CONF" ]; then
    # Container was recreated (/etc/postgresql wiped) but the data volume
    # survived: recreate the cluster config around the existing datadir.
    # pg_createcluster adopts a datadir that already has PG_VERSION.
    if [ -f "$PGDATA_DIR/PG_VERSION" ]; then
        # PG19 keeps configs in the datadir; move_conffile() demands they exist.
        for f in postgresql.conf pg_hba.conf pg_ident.conf; do
            [ -f "$PGDATA_DIR/$f" ] || { touch "$PGDATA_DIR/$f"; chown postgres:postgres "$PGDATA_DIR/$f"; }
        done
    fi
    # NO pg_dropcluster here - it would wipe the surviving datadir.
    pg_createcluster --start-conf=manual $PGV $INST >/dev/null
fi

set_conf() { # set_conf <key> <value>
    if grep -q "^$1[[:space:]]*=" "$CONF"; then
        sed -i "s|^$1[[:space:]]*=.*|$1 = $2|" "$CONF"
    else
        echo "$1 = $2" >> "$CONF"
    fi
}
set_conf listen_addresses "'*'"
set_conf wal_level replica
set_conf hot_standby on
set_conf wal_log_hints on
set_conf max_wal_senders 10
set_conf max_replication_slots 10
# Safety net for leaked slots (gfm sweep is the primary mechanism).
set_conf max_slot_wal_keep_size "'4GB'"

# Open the docker network to replication and client connections (idempotent;
# pg_hba lives in /etc, so it is NOT inherited via basebackup - every node
# must carry it itself).
grep -q "^host all all all" "$HBA" || \
    printf 'host all all all scram-sha-256\nhost replication repuser all scram-sha-256\n' >> "$HBA"

# .pgpass for the root-run helpers (gfm_rebuild.sh exports PGPASSFILE here).
if [ ! -f /var/lib/postgresql/.pgpass ]; then
    echo '*:*:*:repuser:repuser' > /var/lib/postgresql/.pgpass
    chown postgres:postgres /var/lib/postgresql/.pgpass
    chmod 600 /var/lib/postgresql/.pgpass
fi

# Startup policy (этап 2.5b): PG поднимается здесь только когда это безопасно.
# Существующие primary-данные без standby.signal остаются DOWN - их стартует
# gfm через startup gate, иначе между стартом контейнера и деммутом зомби
# принимает клиентские записи (раздувание LSN).
if [ $FIRST_BOOT -eq 1 ] || [ -f "$PGDATA_DIR/standby.signal" ]; then
    # A failed standby start (diverged timeline, corrupt data) must NOT kill
    # the container: gfm.py below is exactly what heals such nodes (rebuild /
    # basebackup). Tolerate the failure here.
    pg_isready -q || pg_ctlcluster $PGV $INST start || echo "init_pg: PG start failed, leaving recovery to gfm"

    for i in $(seq 1 30); do pg_isready -q && break; sleep 1; done

    # repuser is created on the leader only; standbys inherit it via basebackup.
    # SUPERUSER keeps the test stand simple (pg_rewind source requirements);
    # in production a narrower role would be checked instead.
    if [ "$(sudo -u postgres psql -p 5432 -Atc 'SELECT pg_is_in_recovery();' 2>/dev/null)" = "f" ]; then
        sudo -u postgres psql -p 5432 -q -c \
            "CREATE ROLE repuser LOGIN REPLICATION SUPERUSER PASSWORD 'repuser';" >/dev/null 2>&1 || true
    fi
else
    echo "init_pg: existing primary data left down for the gfm startup gate"
fi
