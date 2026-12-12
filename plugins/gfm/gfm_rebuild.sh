#!/bin/bash
# /usr/local/bin/gfm_rebuild.sh
# Smart Recovery Script for PostgreSQL (Multi-Instance Version)

CONF_SRC=$1
MASTER_HOST=$2
# Третий аргумент "full" - явная эскалация от gfm.py (несколько ребилдов
# подряд не помогли): пропускаем pg_rewind, сразу полная пересборка.
FORCE_FULL=${3:-}

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

usage() {
    echo -e "${BLUE}GFM Smart Rebuild Tool${NC}"
    echo -e "Использование: $0 ${GREEN}<путь_к_конфигу>${NC} [IP_мастера]"
    exit 1
}

if [ -z "$CONF_SRC" ] || [ ! -f "$CONF_SRC" ]; then
    usage
fi

get_val() {
    local section=$1
    local key=$2
    sed -nr "/^\[$section\]/,/^\[.*\]/ { s/^[[:space:]]*$key[[:space:]]*=[[:space:]]*//p }" "$CONF_SRC" | \
    sed 's/[#;].*//' | tr -d '"' | tr -d "'" | tr -d '\r' | xargs
}

# 1. Чтение параметров
CLUSTER_ID=$(get_val "cluster" "cluster_id")
MY_PUB_HASH=$(get_val "cluster" "my_pub_hash")
PG_SVC=$(get_val "postgresql" "service_name")
PG_VER=$(get_val "postgresql" "pg_version")
PG_INST=$(get_val "postgresql" "pg_instance_name")
PG_PORT=$(get_val "postgresql" "port")
[ -z "$PG_PORT" ] && PG_PORT=5432
GORGONA_BIN=$(get_val "paths" "gorgona_bin")
[ -z "$GORGONA_BIN" ] && GORGONA_BIN="/usr/bin/gorgona"

PG_DATA=$(get_val "paths" "pg_data")
[ -z "$PG_DATA" ] && PG_DATA="/var/lib/postgresql/${PG_VER}/${PG_INST}"
PG_BIN="/usr/lib/postgresql/${PG_VER}/bin"
CONF_PATH="/etc/postgresql/${PG_VER}/${PG_INST}/postgresql.conf"
STATUS_FILE="/etc/gorgona/status_${CLUSTER_ID}.json"
LOG_FILE="/var/log/gorgona/rebuild_${CLUSTER_ID}.log"

USER="repuser"
export PGPASSFILE="/var/lib/postgresql/.pgpass"
MY_NAME=$(get_val "cluster" "node_address")
[ -z "$MY_NAME" ] && MY_NAME=$(hostname)

# В именах слотов PG допускаются только [a-zA-Z0-9_], длина <= 63
SLOT_NAME="replica_slot_$(echo "${MY_NAME}" | tr '.-' '__')_${PG_INST}"
if [ ${#SLOT_NAME} -gt 63 ]; then
    SLOT_SUFFIX=$(printf '%s' "$SLOT_NAME" | md5sum | cut -c1-8)
    SLOT_NAME="$(printf '%s' "$SLOT_NAME" | cut -c1-54)_${SLOT_SUFFIX}"
fi
PUB_KEY_ARG="${MY_PUB_HASH}.pub"

log_msg() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [$CLUSTER_ID] $1" | tee -a "$LOG_FILE"
}

send_gorgona_event() {
    local event_text=$1
    local start_time=$(date -u +'%Y-%m-%d %H:%M:%S')
    local end_time=$(date -u -d "+1 hour" +'%Y-%m-%d %H:%M:%S')
    local msg="EVENT|$CLUSTER_ID|$MY_NAME|$event_text"

    $GORGONA_BIN send "$start_time" "$end_time" "$msg" "$PUB_KEY_ARG" >/dev/null 2>&1
}

mkdir -p /var/log/gorgona
log_msg "--- START RECOVERY CHECK ---"

# ==============================================================================
# УЛЬТРА-ЗАЩИТА: БЛОКИРОВКА И ПРОВЕРКА РОЛЕЙ
# ==============================================================================
# Один источник правды о ребилде - эксклюзивный flock на LOCK_FILE (не
# пересекается с /tmp/gfm_db_query_*.lock и автоматически снимается ядром
# при любом SIGKILL/OOM/ребуте — отдельный .flag не нужен).
LOCK_FILE="/tmp/gfm_rebuild_${CLUSTER_ID}.lock"
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
    log_msg "Another rebuild process is already running. Exiting."
    exit 0
fi

if sudo -u postgres "$PG_BIN/pg_isready" -p "$PG_PORT" -t 3 >/dev/null 2>&1; then
    MY_RECOVERY=$(sudo -u postgres "$PG_BIN/psql" -p "$PG_PORT" -At -c "SELECT pg_is_in_recovery();" 2>/dev/null)
    WAL_COUNT=$(sudo -u postgres "$PG_BIN/psql" -p "$PG_PORT" -At -c "SELECT count(*) FROM pg_stat_wal_receiver;" 2>/dev/null)
    # СЦЕНАРИЙ А: Я - работающая реплика. Ребилд не нужен.
    if [[ "$MY_RECOVERY" == "t" ]] && [[ "$WAL_COUNT" -gt 0 ]]; then
        REPORT="Replication is already ACTIVE and STREAMING. Rebuild aborted."
        log_msg "PROTECTION: $REPORT"
        send_gorgona_event "$REPORT"
        echo -e "${GREEN}>>> $REPORT${NC}"
        exit 0
    fi
    # СЦЕНАРИЙ Б: Я - Лидер (Master).
    if [[ "$MY_RECOVERY" == "f" ]]; then
        log_msg "I am currently the LEADER. Verifying if target $MASTER_HOST is a valid source..."
        TARGET_RECOVERY=$(sudo -u postgres PGPASSFILE="$PGPASSFILE" "$PG_BIN/psql" -h "$MASTER_HOST" -p "$PG_PORT" -U "$USER" -d postgres -At -c "SELECT pg_is_in_recovery();" 2>/dev/null)
        if [[ "$TARGET_RECOVERY" == "t" ]] || [ -z "$TARGET_RECOVERY" ]; then
            REPORT="Refusing to rebuild: I am LEADER and target $MASTER_HOST is NOT a Master. To switch roles, use gfm_cluster_switch."
            log_msg "CRITICAL: $REPORT"
            send_gorgona_event "$REPORT"
            echo -e "${RED}>>> $REPORT${NC}"
            exit 1
        fi
    fi
fi

# 3. Поиск мастера
if [ -z "$MASTER_HOST" ] || [ "$MASTER_HOST" == "null" ]; then
    log_msg "Master IP not provided. Checking local status JSON..."
    if [ -f "$STATUS_FILE" ]; then
        MASTER_HOST=$(grep -oP '"leader": "\K[^"]+' "$STATUS_FILE")
    fi
fi

if [ -z "$MASTER_HOST" ] || [ "$MASTER_HOST" == "null" ] || [ "$MASTER_HOST" == "$MY_NAME" ]; then
    log_msg "JSON Leader is stale/empty. Scanning mesh history for LEADER_STATUS..."
    MASTER_HOST=$($GORGONA_BIN listen last 20 "$MY_PUB_HASH" | grep -A 1 "Decrypted Content:" | grep "LEADER_STATUS|${CLUSTER_ID}|" | grep -v "|${MY_NAME}|" | tail -n 1 | cut -d'|' -f3)
fi

log_msg "Target Master resolved to: $MASTER_HOST"

if [ -z "$MASTER_HOST" ] || [ "$MASTER_HOST" == "$MY_NAME" ]; then
    log_msg "FATAL: Could not identify a remote Master. Check mesh network."
    exit 1
fi

# 4. Проверка связи с мастером
if ! sudo -u postgres "$PG_BIN/pg_isready" -h "$MASTER_HOST" -p "$PG_PORT" -t 10; then
    log_msg "FATAL: Master $MASTER_HOST is not accepting connections on port $PG_PORT."
    exit 1
fi

# 5. Остановка локального сервиса (9>&- закрывает унаследованный fd с flock)
systemctl stop "$PG_SVC" 9>&-

# ==============================================================================
# 6. ОЧИСТКА СИРОТСКИХ СЛОТОВ
# ==============================================================================
log_msg "Scanning master $MASTER_HOST for inactive orphan slots..."
QUERY="SELECT slot_name FROM pg_replication_slots WHERE active = 'f' AND slot_name LIKE 'replica_slot_%' AND slot_name != '$SLOT_NAME';"
ORPHAN_DATA=$(sudo -u postgres PGPASSFILE="$PGPASSFILE" "$PG_BIN/psql" -h "$MASTER_HOST" -p "$PG_PORT" -U "$USER" -d postgres -At -c "$QUERY" 2>&1)
EXIT_CODE=$?
if [ $EXIT_CODE -ne 0 ]; then
    log_msg "WARNING: Could not fetch orphan slots. Master said: $ORPHAN_DATA"
    ORPHAN_SLOTS=""
else
    ORPHAN_SLOTS=$(echo "$ORPHAN_DATA" | xargs)
fi
if [ -n "$ORPHAN_SLOTS" ]; then
    for old_slot in $ORPHAN_SLOTS; do
        log_msg "Removing inactive orphan slot '$old_slot' from master..."
        DROP_RES=$(sudo -u postgres PGPASSFILE="$PGPASSFILE" "$PG_BIN/psql" -h "$MASTER_HOST" -p "$PG_PORT" -U "$USER" -d postgres -tAc "SELECT pg_drop_replication_slot('$old_slot');" 2>&1)
        log_msg "Master response: $DROP_RES"
    done
else
    log_msg "No inactive orphan slots found on master."
fi

# ==============================================================================
# 7. ХЕЛПЕРЫ ВОССТАНОВЛЕНИЯ И СТАРТА
# ==============================================================================
do_full_basebackup() {
    log_msg "Performing full pg_basebackup from $MASTER_HOST..."
    if [ -d "$PG_DATA" ] && [ -n "$PG_DATA" ]; then
        rm -rf "${PG_DATA:?}"/*
    fi

    # Проверяем наличие слота заранее, чтобы не ловить "already exists"
    # и не тратить попытку с --create-slot впустую.
    local slot_exists
    slot_exists=$(sudo -u postgres PGPASSFILE="$PGPASSFILE" "$PG_BIN/psql" \
        -h "$MASTER_HOST" -p "$PG_PORT" -U "$USER" -d postgres -At \
        -c "SELECT count(*) FROM pg_replication_slots WHERE slot_name = '$SLOT_NAME';" 2>/dev/null || echo "0")

    if [ "${slot_exists:-0}" -gt 0 ]; then
        log_msg "Slot '$SLOT_NAME' already exists on $MASTER_HOST, reusing it."
        if sudo -u postgres PGPASSFILE="$PGPASSFILE" "$PG_BIN/pg_basebackup" -h "$MASTER_HOST" -p "$PG_PORT" -D "$PG_DATA" -U "$USER" -P -R \
            --slot="$SLOT_NAME" -X stream >> "$LOG_FILE" 2>&1; then
            log_msg "SUCCESS: pg_basebackup completed using existing slot."
            return 0
        fi
    else
        if sudo -u postgres PGPASSFILE="$PGPASSFILE" "$PG_BIN/pg_basebackup" -h "$MASTER_HOST" -p "$PG_PORT" -D "$PG_DATA" -U "$USER" -P -R \
            --slot="$SLOT_NAME" --create-slot -X stream >> "$LOG_FILE" 2>&1; then
            log_msg "SUCCESS: pg_basebackup completed with slot creation."
            return 0
        fi
        log_msg "WARNING: Basebackup with --create-slot failed. Retrying with existing slot..."
        if sudo -u postgres PGPASSFILE="$PGPASSFILE" "$PG_BIN/pg_basebackup" -h "$MASTER_HOST" -p "$PG_PORT" -D "$PG_DATA" -U "$USER" -P -R \
            --slot="$SLOT_NAME" -X stream >> "$LOG_FILE" 2>&1; then
            log_msg "SUCCESS: pg_basebackup completed."
            return 0
        fi
    fi

    log_msg "FATAL: All pg_basebackup attempts failed. Check Master connectivity and HBA."
    exit 1
}

finalize_standby_conf() {
    sudo -u postgres touch "$PG_DATA/standby.signal"

    log_msg "Cleaning and writing recovery configuration to postgresql.auto.conf..."
    local AUTO_CONF="$PG_DATA/postgresql.auto.conf"
    sudo -u postgres touch "$AUTO_CONF"

    sudo -u postgres sed -i '/^primary_conninfo/d' "$AUTO_CONF"
    sudo -u postgres sed -i '/^primary_slot_name/d' "$AUTO_CONF"

    printf "primary_conninfo = 'host=%s port=%s user=%s application_name=%s'\nprimary_slot_name = '%s'\n" \
        "$MASTER_HOST" "$PG_PORT" "$USER" "$MY_NAME" "$SLOT_NAME" \
        | sudo -u postgres tee -a "$AUTO_CONF" > /dev/null

    log_msg "Ensuring replication slot '$SLOT_NAME' exists on master $MASTER_HOST..."
    sudo -u postgres PGPASSFILE="$PGPASSFILE" "$PG_BIN/psql" -h "$MASTER_HOST" -p "$PG_PORT" -U "$USER" -d postgres -tAc \
        "SELECT pg_create_physical_replication_slot('$SLOT_NAME') WHERE NOT EXISTS \
         (SELECT 1 FROM pg_replication_slots WHERE slot_name = '$SLOT_NAME');" \
        >> "$LOG_FILE" 2>&1 || log_msg "NOTICE: Slot creation skipped (it might already be active)."

    chown -R postgres:postgres "$PG_DATA"

    if [ -f "$CONF_PATH" ]; then
        sed -i "s/^[#[:space:]]*port[[:space:]]*=[[:space:]]*.*/port = $PG_PORT/" "$CONF_PATH"
    fi
}

start_pg_wait() {
    systemctl start "$PG_SVC" 9>&- || return 1
    local waited=0 grace=0 max_wait=${PG_START_MAX_WAIT:-3600}
    while [ $waited -lt $max_wait ]; do
        if sudo -u postgres "$PG_BIN/pg_isready" -h 127.0.0.1 -p "$PG_PORT" >/dev/null 2>&1; then
            return 0
        fi
        if [ -f "$PG_DATA/postmaster.pid" ]; then
            local pid
            pid=$(head -1 "$PG_DATA/postmaster.pid" 2>/dev/null)
            if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
                sleep 5; waited=$((waited+5)); continue
            fi
            sleep 2
            sudo -u postgres "$PG_BIN/pg_isready" -h 127.0.0.1 -p "$PG_PORT" >/dev/null 2>&1 && return 0
            log_msg "ERROR: postmaster died after start (pid $pid gone)"
            return 1
        fi
        grace=$((grace+5))
        [ $grace -ge 60 ] && { log_msg "ERROR: postmaster never appeared within ${grace}s"; return 1; }
        sleep 5; waited=$((waited+5))
    done
    log_msg "ERROR: PG did not become ready within ${max_wait}s (postmaster was alive)"
    return 1
}

# ==============================================================================
# 8. ВОССТАНОВЛЕНИЕ И ЗАПУСК
# ==============================================================================
REWIND_OK=0
if [ -f "$PG_DATA/global/pg_control" ] && [ "$FORCE_FULL" != "full" ]; then
    log_msg "Data exists. Attempting pg_rewind..."
    REWIND_EXTRA=()
    # Debian/Ubuntu держат postgresql.conf в /etc/postgresql/... — без --config-file
    # single-user crash recovery внутри pg_rewind не находит конфиг и падает.
    [ -f "$CONF_PATH" ] && REWIND_EXTRA+=(--config-file="$CONF_PATH")

    if sudo -u postgres PGPASSFILE="$PGPASSFILE" "$PG_BIN/pg_rewind" \
        --target-pgdata="$PG_DATA" \
        --source-server="host=$MASTER_HOST port=$PG_PORT user=$USER dbname=postgres" \
        "${REWIND_EXTRA[@]}" >> "$LOG_FILE" 2>&1; then
        log_msg "SUCCESS: pg_rewind completed."
        REWIND_OK=1
    else
        log_msg "NOTICE: pg_rewind failed (this is normal if timelines diverged too far), falling back to full pg_basebackup."
    fi
fi

if [ $REWIND_OK -eq 1 ]; then
    finalize_standby_conf
    log_msg "Starting $PG_SVC after pg_rewind..."
    if start_pg_wait; then
        log_msg "--- RECOVERY FINISHED SUCCESSFULLY ---"
        exit 0
    fi
    log_msg "WARNING: pg_rewind reported success ('no rewind required' / exit 0) but PostgreSQL did not come up. Escalating to full pg_basebackup in this run."
    systemctl stop "$PG_SVC" 9>&- 2>/dev/null || true
fi

do_full_basebackup
finalize_standby_conf

log_msg "Starting $PG_SVC after full pg_basebackup..."
if start_pg_wait; then
    log_msg "--- RECOVERY FINISHED SUCCESSFULLY ---"
else
    log_msg "FATAL: Service $PG_SVC failed to start. Check Postgres logs: /var/log/postgresql/..."
    exit 1
fi