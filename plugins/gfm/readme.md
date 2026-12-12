# GFM: Gorgona Failover Manager for PostgreSQL

**GFM** is a decentralized high-availability (HA) daemon for PostgreSQL. It uses the
**Gorgona P2P mesh** as an encrypted, serverless control plane for leader election,
split-brain protection and automated self-healing. Unlike Patroni or Stolon it needs
no consensus store (etcd/Consul/ZooKeeper), which fits edge deployments, multi-region
clusters and high-security environments.

---

## Core features

- **P2P orchestration:** fully decentralized signaling over the Gorgona mesh, no single point of failure.
- **Promotion epochs:** every election increments a persistent monotonic epoch carried in all protocol messages. A leader is legitimate by its epoch (authority), not by WAL volume - a zombie old leader that accepted client writes always loses to the elected successor.
- **TCP quorum fencing:** the Leader stops PostgreSQL ("self-fence") when it loses TCP reachability to `(N/2)+1` cluster members.
- **Startup gate:** a node whose local data would boot as primary does not start PostgreSQL until the mesh confirms no higher-epoch leader exists, closing the window where a restarting old leader could accept client writes.
- **Manual leadership assignment:** a one-shot force flag makes any healthy standby run an immediate election (it wins by epoch); the current leader yields and rejoins via `pg_rewind`.
- **Replication graph observability:** every node broadcasts its tree edge (`REPL_STATUS`); each GFM builds the full topology locally and exposes it in the status JSON.
- **Auto witness detection:** a node without a local PostgreSQL (or with a non-PG port in the quorum list) acts as an arbitrator/vote only.
- **Multi-instance isolation:** several independent GFM clusters per host via unique `cluster_id` and systemd templates.
- **Deterministic tie-breaking:** equal epochs compare LSN, then alphabetical node name.
- **Escalating self-healing:** repeated failed rebuilds (3+ within 5 minutes) automatically escalate to a full `pg_basebackup` rebuild, covering divergence that `pg_rewind` cannot fix.

---

## Protocol messages (mesh payloads, all encrypted end-to-end)

| Message | Purpose |
|---|---|
| `LEADER_STATUS\|<cid>\|<node>\|<lsn>\|<epoch>` | leader heartbeat (~every `heartbeat_interval`) |
| `CANDIDATE\|<cid>\|<node>\|<lsn>\|<epoch>` | election announcement; epoch is pre-persisted before broadcast |
| `REPL_STATUS\|<cid>\|<node>\|<parent>\|<lsn>\|<epoch>` | replication tree edge for the observability graph (`-` = root); read-only, never affects HA decisions |
| `MONITOR\|<node_time>\|<cid>\|<node>\|<epoch>\|<role>\|<lsn>\|<repl_state>\|<ip:port>` | telemetry to the admin hash (last field is the epoch, convenient for grep filtering) |
| `EVENT\|<cid>\|<node>\|<text>` | long-TTL audit events (promotions, fencing, rebuilds) |

Conflict rules: higher epoch always wins regardless of LSN; equal epochs compare LSN
then name. Messages with a lower epoch than the node's own authority are ignored
(stale zombie claims cannot destabilize a live cluster). A live Leader challenged by
a `CANDIDATE` answers with an immediate status pulse instead of stepping down, so a
single lost heartbeat burst cannot trigger a successful coup.

---

## Configuration (`gfm.conf`)

Single source of truth; no external inventory. Sections:

```ini
[cluster]
my_pub_hash = +I9IQuXYW8I=          ; mesh hash used for the control channel
admin_pub_hash = zpPVK9fbEqo=       ; admin/monitoring hash receiving MONITOR/EVENT
quorum_total_nodes = 3              ; majority base
cluster_id = pg_prod_5432           ; isolates logs, status and epoch files per instance
node_address =                      ; announced name; empty = hostname (use FQDN under real DNS)
quorum_nodes = 10.0.0.1:5432, 10.0.0.2:5432, 10.0.0.3:7777   ; port != PG port => witness

[postgresql]
service_name = postgresql@17-main   ; systemd unit used for start/stop
pg_version = 17
pg_instance_name = main
port = 5432

[timings]
heartbeat_interval = 15             ; leader broadcast cadence
max_missing_heartbeats = 3          ; election_timeout = interval*missing + 5
monitor_interval = 300
heartbeat_ttl = 45                  ; mesh TTL of status/repl messages; keep > gossip sync latency
event_ttl = 86400
default_ttl = 3600

[paths]
base_dir = /etc/gorgona             ; keys, epoch files, status JSON live here
gorgona_bin = /usr/bin/gorgona
psql_bin = /usr/bin/psql
pg_ctl_bin = /usr/bin/pg_ctlcluster
rebuild_script = /usr/local/bin/gfm_rebuild.sh
pg_data = /var/lib/postgresql/17/main   ; enables the startup gate; empty = gate disabled
```

State files created by GFM under `base_dir`:

- `epoch_<cid>` - this node's own authority epoch (bumped only on elections);
- `epoch_seen_<cid>` - highest epoch ever observed (restarts in partition cannot reuse a stale number);
- `status_<cid>.json` - live state for UI/monitoring.

Status JSON fields: `node, role, lsn, leader, rebuild_active, parent, level, children, gen, graph, update_time`
(`gen` is the epoch; `graph` maps every known node to its parent; `level` is hops to root).

---

## Quorum, epochs and split-brain protection

1. **Election quorum:** a node starts an election only with `(N/2)+1` members reachable via TCP.
2. **Leader fencing:** every cycle the Leader re-checks quorum; isolated => PostgreSQL is stopped immediately. A fenced node stays down until it hears a leader or wins a new (quorate) election.
3. **Authority over volume:** leadership conflicts resolve by epoch first. Client writes accumulated on a partitioned old leader never convert into legitimacy.
4. **Startup gate:** with `pg_data` set, GFM owns the decision to start local PostgreSQL: standby data (`standby.signal`) starts freely; primary data waits for mesh warmup and defers to any higher-epoch leader by rebuilding as its standby instead. For the gate to be effective under systemd, manage PostgreSQL startup through GFM (unit `postgresql@...` set to manual, `gfm@` ordered before it).
5. **Witness:** vote-only node, no database, checked via its mesh port.

---

## Manual leadership assignment

Create a one-shot force flag on the node that should become leader (it must be a
healthy standby with data; the flag is consumed and removed by GFM itself; on the
current leader it is ignored):

```bash
touch /tmp/gfm_force_leader_<cluster_id>.flag
```

The target runs an immediate election at epoch `max+1`, wins, and broadcasts its
leadership; the previous Leader detects the higher-epoch status, fences itself and
rejoins as a standby via `pg_rewind`. Verify within ~30-45s:

```bash
grep '"role"' /etc/gorgona/status_<cluster_id>.json          # target: LEADER, others: STANDBY
sudo -u postgres psql -p 5432 -c "SELECT count(*) FROM pg_stat_replication"   # on the new leader
```

---

## PostgreSQL prerequisites (per cluster)

1. **Replication user** (on the leader; standbys inherit it):
   ```sql
   CREATE USER repuser WITH REPLICATION PASSWORD 'strong_password';
   ```
   `pg_rewind` connects as the same user and additionally needs read access on the
   source; without these grants every rewind silently degrades to a full basebackup:
   ```sql
   GRANT EXECUTE ON FUNCTION pg_catalog.pg_ls_dir(text, boolean, boolean) TO repuser;
   GRANT EXECUTE ON FUNCTION pg_catalog.pg_stat_file(text, boolean) TO repuser;
   GRANT EXECUTE ON FUNCTION pg_catalog.pg_read_binary_file(text) TO repuser;
   GRANT EXECUTE ON FUNCTION pg_catalog.pg_read_binary_file(text, bigint, bigint, boolean) TO repuser;
   ```
2. **`.pgpass`** in the postgres home (chmod 0600): `*:5432:*:repuser:strong_password`
3. **postgresql.conf:** `wal_level = replica`, `wal_log_hints = on` (or data checksums) for rewind self-healing, plus `listen_addresses`, `max_wal_senders`, `max_replication_slots`.
4. **pg_hba.conf** (rewind needs SQL access too):
   ```text
   host    postgres        postgres     <net>/24   scram-sha-256
   host    all             repuser      <net>/24   scram-sha-256
   host    replication     repuser      <net>/24   scram-sha-256
   ```
   then `SELECT pg_reload_conf();`
5. **Slots:** one physical slot per standby, named `replica_slot_<node>_<instance>` (dots/dashes -> underscores; over-long names keep a readable prefix plus a hash).

---

## Self-healing logic (`gfm_rebuild.sh`)

- Tries `pg_rewind` first (cheap for large volumes); falls back to full `pg_basebackup` when local data is missing or timelines diverged beyond rewind.
- Third argument `full` forces the basebackup path - GFM passes it automatically after 3+ rebuilds within 5 minutes (divergence rewind cannot repair, e.g. double promotion onto an identical timeline).
- Holds a flock for its whole run; service start/stop close the inherited lock fd (`9>&-`) so PostgreSQL never becomes the lock holder.
- Sweeps inactive `replica_slot_*` on the master except its own before resyncing.

---

## Deployment

```bash
./install.sh ./gfm_prod_5432.conf        # provisions PG instance, hosts entries, gfm@<cid> service
./uninstall.sh ./gfm.conf                # full removal including data
./uninstall.sh ./gfm.conf --exclude-db   # keep PostgreSQL
```

## Logs and monitoring

- Daemon: `journalctl -u gfm@<cluster_id> -f`
- Rebuild history: `/var/log/gorgona/rebuild_<cluster_id>.log`
- Live state: `/etc/gorgona/status_<cluster_id>.json` (role, lsn, epoch in `gen`, full `graph`)
- Mesh audit stream (any node with the channel private key):
  ```bash
  gorgona listen new <my_pub_hash>
  ```

## Failover testing

Simulate master isolation on the Leader (SSH stays up, auto-restores in 5 minutes):

```bash
iptables -A INPUT -p tcp --dport 22 -j ACCEPT && \
iptables -A OUTPUT -p tcp --sport 22 -j ACCEPT && \
iptables -P INPUT DROP && iptables -P OUTPUT DROP && \
echo isolated, rollback in 300s; sleep 300; \
iptables -P INPUT ACCEPT; iptables -P OUTPUT ACCEPT; iptables -F
```

Expected: Leader logs `QUORUM LOST` and self-fences; standbys elect a new leader after
`election_timeout`; the returning old master detects the higher-epoch leader, fences,
rewinds and rejoins as standby.

A reproducible 5-node Docker stand (gorgonad + PostgreSQL + gfm per node) with scripted
scenarios s1-s7 - replication, leader crash, zombie return under load, standby crash,
graph consistency, quorum sweep k=1..4 - lives in `test/docker/gfm/` (see its readme).
