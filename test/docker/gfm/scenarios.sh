#!/bin/bash
# Stage-0 acceptance scenarios for the gfm stand (star topology):
#   1 replication        - leader writes, every standby serves the data
#   2 kill_leader        - hard-stop the leader container, HA must elect
#                          exactly one new leader and keep replicating
#   3 old_leader_return  - restart it: split-brain resolution + rewind/rebuild
#                          back as a standby of the NEW leader (load paused)
#   4 zombie_under_load  - epoch/startup-gate test (этап 2.5): same transition
#                          but loadgen NEVER stops; the returning old leader
#                          must not serve a single moment as primary
#   5 standby_crash      - a REPLICA dies: zero HA reaction expected (no
#                          election, leader untouched), then it returns and
#                          re-replicates via the cheap rebuild path
#   6 graph_observability- stage 1: every node sees the same star graph via
#                          REPL_STATUS; a dead node is pruned after graph_ttl
#   7 quorum_sweep       - k=1..N-1 replicas, kill every member in turn
# Run order matters (2 continues from 1, 3 from 2). Usage: scenarios.sh [1..7|all]
#
# Load generator (loadgen.sh) runs for the whole session: 1 row/sec into
# table "loadgen" on the current leader. Tests measure live replication
# (advancing LSN), not a static cluster. Table dropped, loader stopped on exit.

DIR=$(cd "$(dirname "$0")" && pwd)
COMPOSE="docker compose -f $DIR/docker-compose.yml"
NODES="node-a node-b node-c"
TOTAL_NODES=$(echo $NODES | wc -w)
STATUS=/etc/gorgona/status_gfmtest.json
FAIL=0
TMPL_DIRTY=0

sql()  { $COMPOSE exec -T "$1" sudo -u postgres psql -p 5432 -At -c "$2" 2>/dev/null; }
role() { $COMPOSE exec -T "$1" sh -c "grep -o '\"role\": \"[A-Z]*\"' $STATUS 2>/dev/null | cut -d'\"' -f4" 2>/dev/null; }

# leaders -> "<count> <name-of-last-seen>"
leaders() {
    local n=0 l=""
    for x in $NODES; do
        [ "$(role "$x")" = "LEADER" ] && { n=$((n+1)); l=$x; }
    done
    echo "$n $l"
}

wait_for() { # wait_for <desc> <timeout_s> <fn args...>
    local desc=$1 t=$2; shift 2
    local end=$((SECONDS + t))
    while [ $SECONDS -lt $end ]; do
        "$@" && { echo "PASS $desc"; return 0; }
        sleep 3
    done
    echo "FAIL $desc"
    FAIL=1
    return 1
}

one_leader()   { local r; r=$(leaders); [ "${r% *}" = "1" ]; }
zero_leaders() { local r; r=$(leaders); [ "${r% *}" = "0" ]; }
is_role()      { [ "$(role "$1")" = "$2" ]; }
has_note()     { [ "$(sql "$1" "SELECT count(*) FROM t WHERE note='$2';")" = "1" ]; }

# --- loadgen lifecycle + freshness probe ---
STOPF="/tmp/gfm_loadgen_stop_$$"
cleanup() {
    touch "$STOPF" 2>/dev/null
    [ -n "$LG_PID" ] && { kill "$LG_PID" 2>/dev/null; wait "$LG_PID" 2>/dev/null; }
    rm -f "$STOPF"
    if [ "$TMPL_DIRTY" = "1" ] && [ -f "$DIR/gfm.conf.tmpl" ]; then
        sed -i "s/^quorum_total_nodes = .*/quorum_total_nodes = $TOTAL_NODES/" "$DIR/gfm.conf.tmpl"
    fi
    # Drop the test table wherever it can be dropped (only the leader accepts).
    for n in $NODES; do
        $COMPOSE exec -T "$n" sudo -u postgres psql -p 5432 -q -c "DROP TABLE IF EXISTS loadgen;" >/dev/null 2>&1 && break
    done
}
trap cleanup EXIT

start_loadgen() {
    # Не заводить второй поток нагрузки поверх живого.
    [ -n "$LG_PID" ] && kill -0 "$LG_PID" 2>/dev/null && return
    rm -f "$STOPF"; bash "$DIR/loadgen.sh" 900 "$STOPF" & LG_PID=$!; sleep 5
}

# Cluster-aware insert: re-resolve the current leader on every attempt.
insert_note_any() { # insert_note_any <note>
    local note=$1 i L
    for i in $(seq 1 20); do
        read -r _ L <<<"$(leaders)"
        if [ -n "$L" ] && $COMPOSE exec -T "$L" sudo -u postgres psql -p 5432 -q \
                -c "CREATE TABLE IF NOT EXISTS t(id serial primary key, note text); INSERT INTO t(note) VALUES ('$note');" >/dev/null 2>&1; then
            return 0
        fi
        sleep 5
    done
    return 1
}

insert_note() { # insert_note <node> <note>: retry until the write sticks
    local n=$1 note=$2 i
    for i in $(seq 1 10); do
        $COMPOSE exec -T "$n" sudo -u postgres psql -p 5432 -q -c "INSERT INTO t(note) VALUES ('$note');" >/dev/null 2>&1 && return 0
        sleep 3
    done
    return 1
}

last_id()   { sql "$1" "SELECT COALESCE(max(id),0) FROM loadgen;"; }
advancing() { # standby actually replays the live stream: id grows over 5s
    local a b
    a=$(last_id "$1"); sleep 5; b=$(last_id "$1")
    [ "${b:-0}" -gt "${a:-0}" ]
}

s1_replication() {
    echo "--- scenario 1: replication (star) ---"
    wait_for "exactly one leader" 60 one_leader || return
    read -r _ LEAD <<<"$(leaders)"
    echo "leader: $LEAD"
    NOTE="s1-$(date +%s)"
    insert_note_any "$NOTE" || { echo "FAIL s1 marker insert failed"; FAIL=1; return; }
    read -r _ LEAD <<<"$(leaders)"
    for n in $NODES; do
        [ "$n" = "$LEAD" ] && continue
        wait_for "$n replicated row" 30 has_note "$n" "$NOTE"
        wait_for "$n replays live stream" 30 advancing "$n"
    done
}

s2_kill_leader() {
    echo "--- scenario 2: leader crash -> election ---"
    read -r _ OLD <<<"$(leaders)"
    [ -n "$OLD" ] || { echo "FAIL no leader to kill"; FAIL=1; return; }
    echo "stopping leader $OLD (hard)..."
    $COMPOSE stop "$OLD" > /dev/null 2>&1
    wait_for "new leader elected" 90 one_leader || return
    read -r _ NEW <<<"$(leaders)"
    [ "$NEW" != "$OLD" ] || { echo "FAIL old leader resurrected itself"; FAIL=1; return; }
    echo "new leader: $NEW"
    # Write through the new leader: proves it accepts writes AND that its LSN
    # is strictly ahead of the dead one (matters for scenario 3 arbitration).
    NOTE="s2-$(date +%s)"
    insert_note_any "$NOTE" || { echo "FAIL s2 marker insert failed"; FAIL=1; return; }
    read -r _ NEW <<<"$(leaders)"
    for n in $NODES; do
        [ "$n" = "$NEW" ] || [ "$n" = "$OLD" ] && continue
        wait_for "$n follows new leader" 300 has_note "$n" "$NOTE"
        wait_for "$n replays live stream after failover" 90 advancing "$n"
    done
}

s4_zombie_under_load() {
    echo "--- scenario 4: old leader returns under continuous load (epoch + startup gate) ---"
    start_loadgen
    read -r _ CUR <<<"$(leaders)"
    [ -n "$CUR" ] || { echo "FAIL no current leader"; FAIL=1; return; }
    echo "stopping current leader $CUR (hard), load keeps running..."
    $COMPOSE stop "$CUR" > /dev/null 2>&1
    wait_for "new leader elected under load" 90 one_leader || return
    read -r _ NEW <<<"$(leaders)"
    [ "$NEW" != "$CUR" ] || { echo "FAIL old leader resurrected itself"; FAIL=1; return; }
    echo "starting zombie $CUR while loadgen hammers the cluster..."
    $COMPOSE start "$CUR" > /dev/null 2>&1
    # Sample every 2s: PG on the zombie must NEVER be up as a primary
    # (pg_is_in_recovery()=f).
    local end=$((SECONDS + 300)) seen=0 rec=""
    while [ $SECONDS -lt $end ]; do
        rec=$(sql "$CUR" "SELECT pg_is_in_recovery();" | tail -1)
        if [ "$rec" = "f" ]; then
            echo "FAIL zombie served as primary under load (sample #$seen)"
            FAIL=1; return
        fi
        seen=$((seen+1))
        [ "$rec" = "t" ] && break
        sleep 2
    done
    if [ "$rec" != "t" ]; then
        echo "FAIL zombie never booted in recovery within 300s (last rec='$rec')"
        FAIL=1; return
    fi
    echo "zombie never booted as primary (sampled ${seen}x)"
    wait_for "$CUR rejoins as standby" 300 is_role "$CUR" STANDBY || return
    read -r _ NOW_LEAD <<<"$(leaders)"
    [ "$NOW_LEAD" = "$NEW" ] || { echo "FAIL leadership flipped to $NOW_LEAD"; FAIL=1; return; }
    NOTE="s4-$(date +%s)"
    insert_note_any "$NOTE" || { echo "FAIL s4 marker insert failed"; FAIL=1; return; }
    read -r _ NEW <<<"$(leaders)"
    wait_for "$CUR replays after rejoin" 60 has_note "$CUR" "$NOTE"
    wait_for "$CUR replays live stream" 30 advancing "$CUR"
}

# --- replication graph (stage 1) helpers ---
# node -> "size|my_parent|my_level|children_csv"
gdump() {
    $COMPOSE exec -T "$1" python3 -c "
import json
d = json.load(open('$STATUS'))
g = d.get('graph', {})
print('%d|%s|%s|%s' % (len(g), g.get(d['node'], '?'), d.get('level'), ','.join(d.get('children', []))))
" 2>/dev/null
}

check_graph() { # check_graph <leader>: all nodes see the identical star
    local lead=$1 sb n size par lvl kids
    sb=$(for x in $NODES; do [ "$x" != "$lead" ] && echo "$x"; done | sort | paste -sd,)
    for n in $NODES; do
        IFS='|' read -r size par lvl kids <<<"$(gdump "$n")"
        [ "$size" = "$TOTAL_NODES" ] || return 1
        [ "$par" = "$lead" ] && [ "$lvl" = "1" ] && continue
        if [ "$n" = "$lead" ]; then
            [ "$par" = "-" ] && [ "$lvl" = "0" ] && [ "$kids" = "$sb" ] || return 1
        else
            return 1
        fi
    done
    return 0
}

check_graph_absent() { # every survivor sees the graph without $2
    local lead=$1 gone=$2 n size N
    N=$((TOTAL_NODES - 1))
    for n in $NODES; do
        [ "$n" = "$gone" ] && continue
        size=$(gdump "$n" | cut -d'|' -f1)
        [ "$size" = "$N" ] || return 1
    done
    local kids
    kids=$(gdump "$lead" | cut -d'|' -f4)
    echo ",$kids," | grep -q ",$gone," && return 1
    return 0
}

s6_graph_observability() {
    echo "--- scenario 6: replication graph observability (stage 1) ---"
    read -r _ CUR <<<"$(leaders)"
    [ -n "$CUR" ] || { echo "FAIL no leader"; FAIL=1; return; }
    wait_for "all nodes see the same star graph" 60 check_graph "$CUR"
    V="$(for x in $NODES; do [ "$x" != "$CUR" ] && { echo "$x"; break; }; done)"
    echo "stopping standby $V, expecting it pruned from graphs..."
    $COMPOSE stop "$V" > /dev/null 2>&1
    wait_for "graph prunes dead $V" 240 check_graph_absent "$CUR" "$V"
    $COMPOSE start "$V" > /dev/null 2>&1
    wait_for "$V rejoins as standby" 300 is_role "$V" STANDBY || return
    wait_for "graph back to full star" 300 check_graph "$CUR"
}

# --- quorum sweep (k replicas, kill each member in turn) ---
is_member() { local r; r=$(role "$1"); [ "$r" = "STANDBY" ] || [ "$r" = "LEADER" ]; }

# All listed nodes answer SQL (PG actually up, not mid-rebuild)
all_up() { local n; for n in $1; do [ "$(sql "$n" "SELECT 1;" | tr -dc '0-9')" = "1" ] || return 1; done; return 0; }

# Exactly one leader, identical across two samples 12s apart (post-election churn guard).
stable_leader() {
    local a b
    a=$(leaders); sleep 12; b=$(leaders)
    [ "$a" = "$b" ] && [ "${a% *}" = "1" ]
}

restore_quorum() {
    sed -i "s/^quorum_total_nodes = .*/quorum_total_nodes = $TOTAL_NODES/" "$DIR/gfm.conf.tmpl"
    TMPL_DIRTY=0
    $COMPOSE up -d >/dev/null 2>&1
    $COMPOSE restart >/dev/null 2>&1
    wait_for "full ${TOTAL_NODES}-node star restored" 240 stable_leader
}

s7_quorum_sweep() {
    echo "--- scenario 7: quorum sweep, k=1..$((TOTAL_NODES - 1)) replicas, kill every member ---"
    local TMPL="$DIR/gfm.conf.tmpl"
    start_loadgen
    TMPL_DIRTY=1
    for k in $(seq 1 $((TOTAL_NODES - 1))); do
        local total=$((k+1)) need surv cnt
        need=$(( total/2 + 1 ))
        local ACTIVE=($(echo $NODES | cut -d' ' -f1-$total))
        echo "== k=$k replicas (active: ${ACTIVE[*]}, quorum_total=$total, need=$need) =="
        if [ $total -lt $TOTAL_NODES ]; then
            local INACTIVE=($(echo $NODES | cut -d' ' -f$((total+1))-$TOTAL_NODES))
            $COMPOSE stop "${INACTIVE[@]}" >/dev/null 2>&1
        fi
        sed -i "s/^quorum_total_nodes = .*/quorum_total_nodes = $total/" "$TMPL"
        $COMPOSE restart "${ACTIVE[@]}" >/dev/null 2>&1
        wait_for "k=$k: all active members serve SQL initially" 420 all_up "${ACTIVE[*]}" || { restore_quorum; return; }
        wait_for "k=$k: leader settles" 420 stable_leader || { restore_quorum; return; }
        read -r _ LEAD <<<"$(leaders)"
        [ -n "$LEAD" ] || { echo "FAIL k=$k: no leader after settle"; FAIL=1; restore_quorum; return; }
        local NOTE="s7k${k}-$(date +%s)"
        insert_note_any "$NOTE" || { echo "FAIL k=$k marker insert failed"; FAIL=1; restore_quorum; return; }
        read -r _ LEAD <<<"$(leaders)"
        for n in "${ACTIVE[@]}"; do
            [ "$n" = "$LEAD" ] && continue
            wait_for "k=$k $n replays marker" 300 has_note "$n" "$NOTE"
        done
        for v in "${ACTIVE[@]}"; do
            read -r _ LEAD <<<"$(leaders)"
            local was_lead=0
            [ "$v" = "$LEAD" ] && was_lead=1
            echo "  k=$k: killing $v$( [ $was_lead = 1 ] && echo ' (leader)' )..."
            $COMPOSE stop "$v" >/dev/null 2>&1
            surv=$((total-1))
            if [ $surv -ge $need ]; then
                sleep 15
                wait_for "k=$k: leader after killing $v" 150 one_leader || { restore_quorum; return; }
            else
                # При total=2 гибель лидера запрещает выборы, а гибель стендбая
                # должна зафенсить лидера в пределах graph_ttl (до 120с).
                wait_for "k=$k: no leader without quorum after killing $v" 150 zero_leaders || { restore_quorum; return; }
                sleep 15
                cnt=$(leaders | awk '{print $1}')
                [ "$cnt" = "0" ] || { echo "FAIL k=$k: promotion without quorum (leaders=$cnt)"; FAIL=1; restore_quorum; return; }
                echo "  PASS k=$k: no promotion without quorum"
            fi
            $COMPOSE start "$v" >/dev/null 2>&1
            # Сначала ждём реальный SQL (исключает ложный PASS по старому status JSON)
            wait_for "k=$k: all active members serve SQL" 600 all_up "${ACTIVE[*]}" || { restore_quorum; return; }
            wait_for "k=$k: $v rejoins the cluster" 120 is_member "$v" || { restore_quorum; return; }
            wait_for "k=$k: leader stable after $v return" 180 stable_leader || { restore_quorum; return; }
        done
    done
    restore_quorum
}

s5_standby_crash() {
    echo "--- scenario 5: standby crash -> no HA reaction -> clean rejoin ---"
    start_loadgen
    read -r _ CUR <<<"$(leaders)"
    [ -n "$CUR" ] || { echo "FAIL no current leader"; FAIL=1; return; }
    VICTIM=""
    for n in $NODES; do
        [ "$n" = "$CUR" ] && continue
        [ "$(role "$n")" = "STANDBY" ] && { VICTIM=$n; break; }
    done
    [ -n "$VICTIM" ] || { echo "FAIL no standby victim found"; FAIL=1; return; }
    echo "killing standby $VICTIM (leader $CUR stays)..."
    $COMPOSE stop "$VICTIM" > /dev/null 2>&1
    sleep 20
    read -r _ NOW <<<"$(leaders)"
    [ "$NOW" = "$CUR" ] || { echo "FAIL standby death changed leadership ($CUR -> $NOW)"; FAIL=1; return; }
    echo "PASS leadership untouched by standby death"
    for n in $NODES; do
        [ "$n" = "$CUR" ] || [ "$n" = "$VICTIM" ] && continue
        wait_for "$n still replaying stream" 30 advancing "$n"
    done
    echo "starting standby $VICTIM again..."
    $COMPOSE start "$VICTIM" > /dev/null 2>&1
    wait_for "$VICTIM rejoins as standby" 300 is_role "$VICTIM" STANDBY || return
    NOTE="s5-$(date +%s)"
    insert_note_any "$NOTE" || { echo "FAIL s5 marker insert failed"; FAIL=1; return; }
    read -r _ CUR <<<"$(leaders)"
    wait_for "$VICTIM replays after rejoin" 90 has_note "$VICTIM" "$NOTE"
    wait_for "$VICTIM replays live stream" 30 advancing "$VICTIM"
}

s3_old_leader_return() {
    echo "--- scenario 3: old leader returns -> demote + rewind ---"
    read -r _ NEW <<<"$(leaders)"
    [ -n "$NEW" ] || { echo "FAIL no current leader"; FAIL=1; return; }
    OLD=""
    for n in $NODES; do
        $COMPOSE exec -T "$n" true >/dev/null 2>&1 || OLD=$n
    done
    [ -n "$OLD" ] || { echo "FAIL no stopped node found"; FAIL=1; return; }
    [ -n "$LG_PID" ] && { kill "$LG_PID" 2>/dev/null; wait "$LG_PID" 2>/dev/null; }
    sleep 3
    echo "starting old leader $OLD..."
    $COMPOSE start "$OLD" > /dev/null 2>&1
    wait_for "$OLD rejoins as standby" 300 is_role "$OLD" STANDBY || return
    start_loadgen
    NOTE="s3-$(date +%s)"
    insert_note_any "$NOTE" || { echo "FAIL s3 marker insert failed"; FAIL=1; return; }
    read -r _ NEW <<<"$(leaders)"
    wait_for "$OLD replays new writes" 60 has_note "$OLD" "$NOTE"
    wait_for "$OLD replays live stream" 30 advancing "$OLD"
}

case "${1:-all}" in
    1)   start_loadgen; s1_replication ;;
    2)   start_loadgen; s2_kill_leader ;;
    3)   start_loadgen; s3_old_leader_return ;;
    4)   s4_zombie_under_load ;;
    5)   s5_standby_crash ;;
    6)   s6_graph_observability ;;
    7)   s7_quorum_sweep ;;
    all) start_loadgen; s1_replication; s2_kill_leader; s3_old_leader_return; s4_zombie_under_load; s5_standby_crash; s6_graph_observability; s7_quorum_sweep ;;
    *)   echo "usage: $0 [1|2|3|4|5|6|7|all]"; exit 2 ;;
esac

[ $FAIL -eq 0 ] && echo "GFM STAGE-0 SCENARIOS: OK" || echo "GFM STAGE-0 SCENARIOS: FAILED"
exit $FAIL
