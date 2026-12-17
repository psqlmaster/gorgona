/*
BSD 3-Clause License
Copyright (c) 2025, Alexander Shcheglov
All rights reserved.
*/
#ifndef GORGONA_UTILS_H
#define GORGONA_UTILS_H

#include <stdio.h>
#include <time.h>
#include <stdbool.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdint.h>
#include "encrypt.h"
#include "config.h"
#include "admin_mesh.h"

/* ============================================================
 * FORWARD DECLARATIONS
 * Разрываем циклическую зависимость с alert_chaining.h.
 * Поскольку Alert и Recipient используются только как указатели
 * в объявлениях функций ниже, полных определений не требуется.
 * ============================================================ */
typedef struct Alert Alert;
typedef struct Recipient Recipient;

#define MODE_LIVE 1
#define MODE_ALL 2
#define MODE_SINGLE 3
#define MODE_LOCK 4
#define MODE_LAST 5
#define MODE_NEW 6

#define INITIAL_RECIPIENT_CAPACITY 16
#define REPL_RING_SIZE 1000
#define PEER_RECONNECT_INTERVAL 10

/* Entity types in the subscribers/client_sockets array */
#define SUB_TYPE_CLIENT 0
#define SUB_TYPE_PEER   1

/* Handshake States */
#define AUTH_NONE       0
#define AUTH_SENT       1
#define AUTH_OK         2
#define STALE_THRESHOLD_SEC 120  /* Max allowed clock drift/staleness (2 minutes) */
#define REPL_EXPIRE_GRACE_SEC 60 /* Extra slack before dropping an expired replica */

extern int max_alerts;
extern int vacuum_threshold;
extern int max_alert_ttl;
/* Per-peer chain sync one-shot timeout (anti-storm) */
#define CHAIN_SYNC_TIMEOUT_SEC 90

/* Structure for outgoing buffer list (linked list for queue) */
typedef struct OutBuffer {
    char *data;
    size_t len;
    size_t pos;
    time_t expire_at;   /* 0 = no deadline; otherwise the block is dropped
                           instead of being sent after this timestamp */
    struct OutBuffer *next;
} OutBuffer;

/* Structure for subscribers */
typedef struct {
    int sock;
    char ip_address[64];   /* Increased for IPv6/resolved IP safety */
    int port;
    char pubkey_hash[64];
    int mode;
    time_t connect_time;
    int type;              /* SUB_TYPE_CLIENT или SUB_TYPE_PEER */
    int auth_state;        /* PSK verification status */
    uint64_t peer_max_id;  /* Highest alert id this peer reported via MGMT */
    /* Per-peer chain sync state: one sync per socket; AUTH arms a
     * one-shot the maintenance loop drains. */
    bool chain_sync_active;
    time_t chain_sync_started_at;
    bool chain_sync_pending;
    OutBuffer *out_head;
    OutBuffer *out_tail;
        enum { READ_LEN, READ_MSG } read_state;
    uint32_t expected_msg_len;
    char *in_buffer;
    size_t in_pos;
    size_t in_cap;          /* allocated size of in_buffer */
    /* Raw socket read buffer (RBUF_CAP), lazily allocated: one recv per
     * refill, frames and lines are parsed from memory back-to-back. */
    unsigned char *rb;
    size_t rb_len;
    size_t rb_pos;
    /* Assembled frame kept in in_buffer while the event queue is full
     * (backpressure: we stop consuming from this socket, never drop). */
    bool frame_pending;
    /* Last event mask registered with epoll for this fd (interest cache). */
    uint32_t ep_events;
    bool close_after_send;
    /* Core handlers ask for disconnect via flag; only the conn thread frees. */
    bool close_requested;
    struct MeshNode *node_ptr;
} Subscriber;

typedef struct {
    char addr[256];
    int port;
    int sd;             /* Outgoing connection descriptor */
    time_t last_try;    /* Time of the last reconnection attempt */
    bool active;
} PeerConfig;

/* Replication log element for the ring buffer */
typedef struct {
    uint64_t id;
    unsigned char pubkey_hash[32]; /* PUBKEY_HASH_LEN */
} ReplLogEntry;

/* Global variables */
extern FILE *log_file;

/* Storage state: recipient chains and the cluster max id.
 * One instance for now; sharded core workers get one per shard later. */
typedef struct {
    Recipient *recipients;
    int recipient_count;
    int recipient_capacity;
    uint64_t max_alert_id;
} StorageCtx;

/* Shard infrastructure (Phase 6). Each shard owns a full StorageCtx; a
 * recipient always lives in the shard selected by its pubkey hash, so all
 * mutations on one key serialize on that shard's queue without locks.
 * M is fixed at startup; changing M means restart + reload from disk. */
#define MAX_SHARDS 8
typedef struct {
    StorageCtx storage;
} ShardCtx;

extern ShardCtx g_shards[MAX_SHARDS];
extern int g_num_shards;              /* set once at startup (config) */
void shards_init(int num_shards);     /* clamps to [1, MAX_SHARDS] */
int shard_index_for_hash(const unsigned char *hash);

/* --- Phase 6b lock infrastructure ------------------------------------- */
/* Global order: SHARD(s) -> SRV. Never take a shard lock while holding SRV. */
extern pthread_mutex_t g_shard_locks[MAX_SHARDS];
static inline void shard_lock(int s)   { pthread_mutex_lock(&g_shard_locks[s]); }
static inline void shard_unlock(int s) { pthread_mutex_unlock(&g_shard_locks[s]); }

/* conn/mesh lock (recursive), exported from server_handler for self-locking
 * primitives and short critical sections in handlers. */
void srv_enter(void);
/* Re-arm the conn lock in a forked child (see server_install_postfork_reset). */
void srv_lock_reinit(void);
void srv_leave(void);

/* Queue routing: recipient-hash shard for storage commands, -1 for conn/mesh
 * slow-path frames (AUTH/MGMT/SYNC/LISTEN/...). */
int route_shard_for_frame(const char *buf, size_t len);

/* Handler view of the subscriber: a private shadow snapshot while dispatched
 * on a core worker, the live struct on the conn thread. Read-only by
 * convention; writes must go through srv_enter() on &g_conn.subscribers[i]. */
void sub_set_shadow(Subscriber *s);
Subscriber *sub_ctx(int i);

/* Deferred disconnect request from core handlers (conn thread performs it). */
void request_close(int i);

/* Max alert id across all shards (atomic CAS-max when shards go parallel). */
int storage_total_recipients(void);   /* sum across shards */
uint64_t storage_get_max_alert_id(void);

/* One pass over storage and connections, shared by the 'status' report and
 * the Prometheus exporter so both show the same numbers. Never call it with
 * a shard or conn lock held: it takes them itself (order SHARD -> SRV). */
typedef struct {
    int active_clients, auth_peers, pending_auth, slot_pool;
    long resident;            /* active records held in memory */
    long live_alerts;         /* not expired, not a tombstone */
    long expired_active;      /* past expire_at, purge pending */
    long tombstone_active;    /* revocation markers still held */
    long locked_cnt;          /* live but unlock_at is in the future */
    long total_waste;         /* dead records awaiting vacuum, all keys */
    long worst_key_waste;     /* same for the single worst key (vacuum trigger unit) */
    long keys_at_cap;
    long dirty_keys;          /* chain hashes stale after a removal */
    size_t total_bytes;
    time_t oldest_ts, last_vacuum;
    int max_per_key;
    uint64_t max_alert_id;
    uint64_t oq_msgs, oq_bytes;
    size_t event_queue;
    /* Per cluster node: chain sync phase and the highest id that peer reported */
    uint8_t sync_state[CLUSTER_MAX_NODES];   /* 0 none, 1 idle, 2 active, 3 queued */
    uint64_t peer_max_id[CLUSTER_MAX_NODES];
} NodeStats;

void node_stats_collect(NodeStats *st);

/* Arm the child-side lock reset required by the forked metrics exporter. */
void server_install_postfork_reset(void);
void storage_bump_max_alert_id(uint64_t id);
/* Connection state: sockets and their subscriber records.
 * Heap arrays sized at startup (config max_clients, capped by RLIMIT_NOFILE);
 * slots are handed out through a free-list stack. client_sockets[i]==0
 * still means "slot free" for every scanner in the codebase. */
typedef struct {
    int *client_sockets;
    Subscriber *subscribers;
    int capacity;          /* allocated array size, fixed at startup */
    int *slot_stack;       /* free slot indices (stack) */
    int slot_top;          /* number of entries in slot_stack */
    int next_fresh;        /* lowest never-used slot index */
    int *fd_slot;          /* fd -> slot reverse map, -1 when unknown */
    int fd_slot_cap;       /* size of fd_slot */
} ConnCtx;

extern ConnCtx g_conn;
extern int max_clients;    /* active limit (<= capacity), tunable at reload */

/* Allocate all connection arrays for `cap` slots. Call once at startup. */
void conn_ctx_init(int cap);
/* Take a free slot index, -1 when the pool is exhausted. */
int conn_slot_alloc(void);
/* Return a slot to the pool (does not touch its state). */
void conn_slot_release(int slot);
/* Slot owning fd, -1 unknown; O(1) via reverse map with scan fallback. */
int conn_find_slot_by_fd(int fd);
/* Maintain the fd -> slot reverse map (pass slot=-1 to unmap). */
void conn_fd_slot_map(int fd, int slot);
extern size_t max_log_size;
extern char log_level[32];
extern size_t max_message_size;
extern int verbose;
extern int use_disk_db;

/* Mesh state: known peers and the replication ring.
 * sync_psk/sync_interval stay config globals until ConfigCtx. */
typedef struct {
    PeerConfig remote_peers[MAX_PEERS];
    int remote_peer_count;
    ReplLogEntry repl_ring[REPL_RING_SIZE];
    int repl_ring_head;
} MeshCtx;

extern MeshCtx g_mesh;

extern char sync_psk[64];
extern int sync_interval;
extern int chain_audit_interval; /* 0 = auto: max(sync_interval*2, 10) */

/* Function declarations */
void trim_string(char *str);
void format_time(time_t timestamp, char *buffer, size_t buffer_size);
void free_alert(Alert *alert);
/* Read-only chain accessor for code outside this module; mutations go
 * through storage_add_alert/storage_revoke_victim only. */
const Recipient *storage_find_chain(const unsigned char *hash);
/* Recompute-if-dirty before reading/advertising chain hashes (see .c). */
void storage_chain_ensure_fresh(const unsigned char *pubkey_hash);
int storage_revoke_victim(const unsigned char *pubkey_hash, uint64_t victim_id);
/* Drop the whole local chain (used before full-sync download from a donor). */
void storage_reset_chain(const unsigned char *pubkey_hash);
Recipient *add_recipient(const unsigned char *hash);
void clean_expired_alerts(Recipient *rec);
void remove_oldest_alert(Recipient *rec);
int storage_add_alert(const unsigned char *pubkey_hash, time_t unlock_at, time_t expire_at,
              char *base64_text, char *base64_encrypted_key, char *base64_iv, char *base64_tag,
              int client_fd, uint64_t forced_id, time_t forced_create_at, int is_active,
              uint64_t remote_prev_hash, uint64_t remote_curr_hash);
void notify_subscribers(const unsigned char *pubkey_hash, Alert *new_alert);
void storage_snapshot_for_sub(int sub_index, int mode, const char *single_hash_b64, int count);
void rotate_log(void);
void run_server(int server_fd);

/* alert_db.c functions sync */
int alert_db_init(void);
int alert_db_load_recipients(void);
int alert_db_save_alert(Recipient *rec, Alert *alert);
int alert_db_sync(Recipient *rec);
void alert_db_deactivate_alert(Alert *alert);

/* for sort id */
int alert_cmp_asc(const void *a, const void *b);
int alert_cmp_desc(const void *a, const void *b);

/* Out queue */
void enqueue_message(int sub_index, const char *msg, size_t msg_len);
void enqueue_message_ttl(int sub_index, const char *msg, size_t msg_len, time_t expire_at);
void process_out(int sub_index, int sd);
int has_pending_data(int sub_index);
void free_out_queue(int sub_index);

/* log_event */
void log_event(const char *level, int fd, const char *ip, int port, const char *fmt, ...);

/* Repl */
void init_replication(void);
void add_to_repl_ring(uint64_t id, const unsigned char *hash);
void broadcast_replication(const unsigned char *pubkey_hash, Alert *alert, int exclude_fd);
void try_connect_peers(void);
uint64_t get_max_alert_id(void);
void send_alert_to_peer(int sub_index, const unsigned char *pubkey_hash, Alert *alert);

/* Binary search helpers for sorted alert arrays */
int find_insert_position(const Recipient *rec, uint64_t new_id);
int find_alert_index_by_id(const Recipient *rec, uint64_t target_id);

/* cleanup */
void cleanup_subscriber(int index);
void remove_recipient_at_index(StorageCtx *st, int index);
void run_global_maintenance(void);

#endif /* GORGONA_UTILS_H */
