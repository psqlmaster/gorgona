/* 
* BSD 3-Clause License
* Copyright (c) 2025, Alexander Shcheglov
* All rights reserved. 
*/

#define XXH_INLINE_ALL
#include "alert_chaining.h"
#include "xxhash.h"
#include "config.h"
#include "gorgona_utils.h"
#include <pthread.h>
#include "alert_db.h"
#include "snowflake.h"
#include "admin_mesh.h"
#include "common.h"
#include "commands.h"
#include "events.h"
#include "metrics.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <stdbool.h>
#include <inttypes.h>
#include <stdarg.h>
#include <strings.h> 
#include <sys/time.h>

FILE *log_file = NULL;
static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
ShardCtx g_shards[MAX_SHARDS] = {{{0}}};
int g_num_shards = 1;
pthread_mutex_t g_shard_locks[MAX_SHARDS];

void shards_init(int num_shards) {
    if (num_shards < 1) num_shards = 1;
    if (num_shards > MAX_SHARDS) num_shards = MAX_SHARDS;
    g_num_shards = num_shards;
    for (int i = 0; i < MAX_SHARDS; i++) {
        pthread_mutex_init(&g_shard_locks[i], NULL);
    }
}

int shard_index_for_hash(const unsigned char *hash) {
    if (!hash) return 0;
    uint64_t h = XXH3_64bits(hash, PUBKEY_HASH_LEN);
    return (int)(h % (unsigned)g_num_shards);
}

/* Extract the recipient-hash field position for known frame prefixes. */
static int frame_hash_field(const char *buf) {
    if (!strncmp(buf, "SEND|", 5)) return 2;
    if (!strncmp(buf, "SYNC_RANGE|", 11)) return 2;
    if (!strncmp(buf, "SYNC_REC|", 9)) return 2;
    if (!strncmp(buf, "SYNC_CHAIN|", 11)) return 2;
    if (!strncmp(buf, "GET_CHAIN_SAMPLE|", 17)) return 2;
    if (!strncmp(buf, "CHAIN_SAMPLE|", 13)) return 2;
    if (!strncmp(buf, "REVOKE|", 7)) return 3;
    if (!strncmp(buf, "REPL|", 5)) return 9;
    return -1;   /* conn/mesh slow path */
}

int route_shard_for_frame(const char *buf, size_t len) {
    (void)len;
    int field = frame_hash_field(buf);
    if (field < 0) return -1;
    const char *p = buf;
    int f = 1;
    while (f < field && *p) {
        if (*p == '|') f++;
        p++;
    }
    /* p is one past the delimiter preceding field `field` */
    const char *end = strchr(p, '|');
    size_t flen = end ? (size_t)(end - p) : strlen(p);
    if (flen == 0 || flen > 128) return 0;
    char tmp[129];
    memcpy(tmp, p, flen); tmp[flen] = '\0';
    size_t hl = 0;
    unsigned char *hash = base64_decode(tmp, &hl);
    int s = hash ? shard_index_for_hash(hash) : 0;
    free(hash);
    return s;
}

static __thread Subscriber *t_shadow = NULL;
void sub_set_shadow(Subscriber *s) { t_shadow = s; }
Subscriber *sub_ctx(int i) {
    return t_shadow ? t_shadow : &g_conn.subscribers[i];
}

int storage_total_recipients(void) {
    int n = 0;
    for (int s = 0; s < g_num_shards; s++) n += g_shards[s].storage.recipient_count;
    return n;
}

/* Revocation markers survive in the window until vacuum; both the plaintext
 * form and the base64 of the same marker occur in old records. */
static bool alert_is_tombstone(const Alert *al) {
    if (!al->text) return false;
    if (al->text_len >= 10 && strncmp((char *)al->text, "TOMBSTONE|", 10) == 0) return true;
    return al->text_len >= 14 && memcmp(al->text, "VE9NQlNUT05FfA", 14) == 0;
}

void node_stats_collect(NodeStats *st) {
    memset(st, 0, sizeof(*st));
    time_t logical_now = get_cluster_logical_time();

    /* Connection census plus per-node chain sync phase and reported MaxID.
     * Out queues are appended under the conn lock by the core workers. */
    srv_enter();
    st->slot_pool = g_conn.capacity;
    for (int j = 0; j < max_clients; j++) {
        if (g_conn.client_sockets[j] <= 0) continue;
        Subscriber *s = &g_conn.subscribers[j];
        if (s->auth_state != AUTH_OK)      st->pending_auth++;
        else if (s->type == SUB_TYPE_PEER) st->auth_peers++;
        else                               st->active_clients++;
        for (OutBuffer *b = s->out_head; b; b = b->next) {
            st->oq_msgs++;
            st->oq_bytes += b->len;
        }
        if (s->type == SUB_TYPE_PEER && s->auth_state == AUTH_OK && s->node_ptr) {
            int idx = (int)(s->node_ptr - cluster_nodes);
            if (idx >= 0 && idx < CLUSTER_MAX_NODES) {
                st->sync_state[idx] = s->chain_sync_active ? 2 : (s->chain_sync_pending ? 3 : 1);
                st->peer_max_id[idx] = s->peer_max_id;
            }
        }
    }
    srv_leave();

    /* Storage census from live memory, shard by shard */
    for (int sh = 0; sh < g_num_shards; sh++) {
        shard_lock(sh);
        StorageCtx *ctx = &g_shards[sh].storage;
        for (int r = 0; r < ctx->recipient_count; r++) {
            Recipient *rec = &ctx->recipients[r];
            st->total_waste += rec->waste_count;
            st->total_bytes += rec->used_size;
            if (rec->chain_dirty) st->dirty_keys++;
            if (rec->last_sync_time > st->last_vacuum) st->last_vacuum = rec->last_sync_time;
            if (rec->waste_count > st->worst_key_waste) st->worst_key_waste = rec->waste_count;
            for (int a = 0; a < rec->count; a++) {
                Alert *al = &rec->alerts[a];
                if (!al->active) continue;
                st->resident++;
                if (al->expire_at != 0 && al->expire_at <= logical_now) {
                    st->expired_active++;
                    continue;
                }
                if (alert_is_tombstone(al)) {
                    st->tombstone_active++;
                    continue;
                }
                if (al->unlock_at > logical_now) st->locked_cnt++;
                st->live_alerts++;
                if (st->oldest_ts == 0 || al->create_at < st->oldest_ts) st->oldest_ts = al->create_at;
            }
            if (rec->count > st->max_per_key) st->max_per_key = rec->count;
            if (rec->count >= max_alerts) st->keys_at_cap++;
        }
        shard_unlock(sh);
    }

    st->max_alert_id = get_max_alert_id();
    st->event_queue = evq_depth();
}

uint64_t storage_get_max_alert_id(void) {
    uint64_t m = 0;
    for (int s = 0; s < g_num_shards; s++) {
        uint64_t v = __atomic_load_n(&g_shards[s].storage.max_alert_id, __ATOMIC_ACQUIRE);
        if (v > m) m = v;
    }
    return m;
}

void storage_bump_max_alert_id(uint64_t id) {
    /* CAS-max on every shard watermark; safe from any worker thread. */
    for (int s = 0; s < g_num_shards; s++) {
        uint64_t cur = __atomic_load_n(&g_shards[s].storage.max_alert_id, __ATOMIC_RELAXED);
        while (id > cur &&
               !__atomic_compare_exchange_n(&g_shards[s].storage.max_alert_id, &cur, id,
                                           true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            /* cur refreshed by CAS */
        }
    }
}

/* Convenience alias: legacy code paths that operate on "the" storage in
 * single-shard mode. All recipient-iterating sites must use shard loops. */
#define g_storage (g_shards[0].storage)
ConnCtx g_conn = {0};

void conn_ctx_init(int cap) {
    if (cap < 16) cap = 16;
    g_conn.client_sockets = calloc(cap, sizeof(int));
    g_conn.subscribers    = calloc(cap, sizeof(Subscriber));
    g_conn.slot_stack     = malloc(cap * sizeof(int));
    g_conn.fd_slot_cap    = cap + 1024;   /* fds may exceed slot count */
    g_conn.fd_slot        = malloc(g_conn.fd_slot_cap * sizeof(int));
    for (int f = 0; f < g_conn.fd_slot_cap; f++) g_conn.fd_slot[f] = -1;
    /* Slots are minted lazily low-first via next_fresh; the stack only
     * holds released indices. Keeps allocation O(1) and never hands out
     * an index beyond the live max_clients limit. */
    g_conn.slot_top = 0;
    g_conn.next_fresh = 0;
    g_conn.capacity = cap;
}

int conn_slot_alloc(void) {
    if (g_conn.slot_top > 0)
        return g_conn.slot_stack[--g_conn.slot_top];
    int lim = (max_clients < g_conn.capacity) ? max_clients : g_conn.capacity;
    if (g_conn.next_fresh < lim)
        return g_conn.next_fresh++;
    return -1;
}

void conn_slot_release(int slot) {
    if (slot < 0 || slot >= g_conn.capacity) return;
    if (g_conn.slot_top >= g_conn.capacity) return;   /* double-release guard */
    g_conn.slot_stack[g_conn.slot_top++] = slot;
}

int conn_find_slot_by_fd(int fd) {
    if (fd > 0 && fd < g_conn.fd_slot_cap) {
        int s = g_conn.fd_slot[fd];
        if (s >= 0 && s < g_conn.capacity && g_conn.client_sockets[s] == fd)
            return s;
    }
    /* Fallback scan keeps correctness even if a registration point is missed. */
    for (int i = 0; i < max_clients; i++)
        if (g_conn.client_sockets[i] == fd) return i;
    return -1;
}

void conn_fd_slot_map(int fd, int slot) {
    if (fd >= 0 && fd < g_conn.fd_slot_cap) g_conn.fd_slot[fd] = slot;
}
MeshCtx g_mesh = {0};
int max_alerts = DEFAULT_MAX_ALERTS;
size_t max_log_size = DEFAULT_MAX_LOG_SIZE;
char log_level[32] = DEFAULT_LOG_LEVEL;
size_t max_message_size = DEFAULT_MAX_MESSAGE_SIZE;
int use_disk_db = 0;
static time_t last_rotation_check = 0;
char sync_psk[64] = DEFAULT_SYNC_PSK;
int max_alert_ttl = DEFAULT_MAX_ALERT_TTL;

/**
 * Main logging function.
 * Handles independent output to the log file (based on config level)
 * and the system console (based on the verbose flag).
 */
void log_event(const char *level, int fd, const char *ip, int port, const char *fmt, ...) {
    char time_str[32];
    char header[256];
    bool write_to_file = false;
    bool is_quiet_warn = false;
    /* Определяем "тихий" WARN — виден только в debug-режиме */
    if (strcasecmp(level, "WARN_QUIET") == 0) {
        is_quiet_warn = true;
    }
    get_utc_time_str(time_str, sizeof(time_str));
    /* Формируем префикс. Для WARN_QUIET в логе пишем обычный [WARN] */
    const char *display_level = is_quiet_warn ? "WARN" : level;
    /* 
     * Дескриптор [fd] выводим ТОЛЬКО при отладке (DEBUG в конфиге или флаг verbose).
     * В обычном режиме INFO/WARN/ERROR не засоряем лог внутренностями ядра.
     */
    bool show_fd = (strcasecmp(log_level, "debug") == 0 || verbose);
    if (ip != NULL && port > 0) {
        if (show_fd && fd > 0) {
            /* Полный отладочный вывод для DEBUG */
            snprintf(header, sizeof(header), "%s [%s] [fd:%d] [%s:%d] ", 
                     time_str, display_level, fd, ip, port);
        } else {
            /* Чистый продакшен-вывод для INFO (без fd и без бага [fd:-1]) */
            snprintf(header, sizeof(header), "%s [%s] [%s:%d] ", 
                     time_str, display_level, ip, port);
        }
    } else if (fd > 0) {
        /* Случай, когда IP неизвестен, но дескриптор реальный */
        snprintf(header, sizeof(header), "%s [%s] [fd:%d] ", 
                 time_str, display_level, fd);
    } else {
        /* Внутренние системные события демона (fd <= 0) */
        snprintf(header, sizeof(header), "%s [%s] [SERVER] ", 
                 time_str, display_level);
    }
    /* Логика фильтрации для записи в файл */
    if (strcasecmp(log_level, "debug") == 0) {
        /* В DEBUG выводим всё, включая WARN_QUIET */
        write_to_file = true;
    }
    else if (strcasecmp(log_level, "info") == 0) {
        /* В INFO выводим всё, КРОМЕ DEBUG и WARN_QUIET */
        if (strcmp(level, "DEBUG") != 0 && !is_quiet_warn) {
            write_to_file = true;
        }
    }
    else if (strcasecmp(log_level, "error") == 0) {
        /* В ERROR выводим только ERROR */
        if (strcmp(level, "ERROR") == 0) {
            write_to_file = true;
        }
    }
    /* Serialize logging across conn and core threads */
    pthread_mutex_lock(&g_log_lock);

    /* Запись в файл */
    if (log_file && write_to_file) {
        rotate_log();
        fprintf(log_file, "%s", header);
        va_list args_file;
        va_start(args_file, fmt);
        vfprintf(log_file, fmt, args_file);
        va_end(args_file);
        fprintf(log_file, "\n");
        fflush(log_file);
    }
    /* Вывод на консоль (только при verbose) */
    if (verbose) {
        printf("%s", header);
        va_list args_stdout;
        va_start(args_stdout, fmt);
        vfprintf(stdout, fmt, args_stdout);
        va_end(args_stdout);
        printf("\n");
        fflush(stdout);
    }
    pthread_mutex_unlock(&g_log_lock);
} 

/* 
 * Бинарный поиск алерта по ID в отсортированном массиве.
 * Возвращает индекс элемента или -1, если не найден.
 * O(log n) вместо O(n). Для 1000 элементов = 10 сравнений.
 */
int find_alert_index_by_id(const Recipient *rec, uint64_t target_id) {
    if (!rec || rec->count == 0) return -1;
    
    int left = 0;
    int right = rec->count - 1;
    
    while (left <= right) {
        int mid = left + (right - left) / 2;
        uint64_t mid_id = rec->alerts[mid].id;
        
        if (mid_id == target_id) {
            return mid;
        } else if (mid_id < target_id) {
            left = mid + 1;
        } else {
            right = mid - 1;
        }
    }
    return -1;
}

/*
 * Binary search for the insertion position of a new ID.
 * Returns the index where the new alert should be inserted,
 * in order to maintain ascending sort order by ID.
 */
int find_insert_position(const Recipient *rec, uint64_t new_id) {
    if (!rec || rec->count == 0) return 0;
    
    int left = 0;
    int right = rec->count;
    
    while (left < right) {
        int mid = left + (right - left) / 2;
        if (rec->alerts[mid].id < new_id) {
            left = mid + 1;
        } else {
            right = mid;
        }
    }
    return left;
}

void format_time(time_t timestamp, char *buffer, size_t buffer_size) {
    struct tm *tm_info = gmtime(&timestamp);
    strftime(buffer, buffer_size, "%Y-%m-%d %H:%M:%S UTC", tm_info);
}

void free_alert(Alert *alert) {
    if (!alert->is_mmaped) {
        free(alert->text);
        free(alert->encrypted_key);
        free(alert->iv);
    }
    alert->text = NULL;
    alert->encrypted_key = NULL;
    alert->iv = NULL;
    alert->active = 0;
    alert->active_ptr = NULL;
}

static Recipient *find_recipient(const unsigned char *hash) {
    if (!hash) return NULL;
    StorageCtx *st = &g_shards[shard_index_for_hash(hash)].storage;
    for (int i = 0; i < st->recipient_count; i++) {
        if (memcmp(st->recipients[i].hash, hash, PUBKEY_HASH_LEN) == 0) {
            return &st->recipients[i];
        }
    }
    return NULL;
}

const Recipient *storage_find_chain(const unsigned char *hash) {
    return find_recipient(hash);
}

/* Recompute a recipient's chain if an expired cleanup left it dirty, so any
 * caller about to read or advertise chain hashes sees a fresh tip. Without
 * this the coalesced re-anchor (one pass per maintenance cycle) lets a node
 * briefly expose a stale survivor hash while its set already matches a peer,
 * which the chain audit misreads as "hash mismatch without gaps" and answers
 * with a needless full reset + window re-pull. */
void storage_chain_ensure_fresh(const unsigned char *pubkey_hash) {
    Recipient *rec = find_recipient(pubkey_hash);
    if (rec && rec->chain_dirty) alert_chain_recompute_all(rec);
}

void storage_reset_chain(const unsigned char *pubkey_hash) {
    Recipient *rec = find_recipient(pubkey_hash);
    if (!rec) return;
    for (int j = 0; j < rec->count; j++) {
        free_alert(&rec->alerts[j]);
    }
    rec->count = 0;
    rec->last_hash = 0;
    rec->chain_dirty = false;
    rec->waste_count = 0;
    if (use_disk_db) {
        alert_db_sync(rec);
    }
}

/* Single mutation point for revokes: deactivate the victim alert in its
 * chain and on disk. Returns 1 when an active alert was deactivated. */
int storage_revoke_victim(const unsigned char *pubkey_hash, uint64_t victim_id) {
    Recipient *rec = find_recipient(pubkey_hash);
    if (!rec) return 0;
    for (int j = 0; j < rec->count; j++) {
        if (rec->alerts[j].id == victim_id && rec->alerts[j].active) {
            rec->alerts[j].active = 0;
            alert_db_deactivate_alert(&rec->alerts[j]);
            rec->waste_count++;
            return 1;
        }
    }
    return 0;
}

Recipient *add_recipient(const unsigned char *hash) {
    if (!hash) return NULL;
    Recipient *existing = find_recipient(hash);
    if (existing) return existing;

    StorageCtx *st = &g_shards[shard_index_for_hash(hash)].storage;
    if (st->recipient_count >= st->recipient_capacity) {
        int new_cap = st->recipient_capacity + INITIAL_RECIPIENT_CAPACITY;
        Recipient *new_recipients = realloc(st->recipients, sizeof(Recipient) * new_cap);
        if (!new_recipients) return NULL;
        st->recipients = new_recipients;
        st->recipient_capacity = new_cap;
    }

    Recipient *rec = &st->recipients[st->recipient_count];
    memset(rec, 0, sizeof(Recipient));
    memcpy(rec->hash, hash, PUBKEY_HASH_LEN);
    rec->fd = -1; /* Important: Initialize to -1, not 0 */
    rec->capacity = max_alerts;
    rec->alerts = malloc(sizeof(Alert) * rec->capacity);
    if (!rec->alerts) return NULL;

    st->recipient_count++;
    return rec;
}

/**
 * Removes a recipient from the global array using "Swap with Last" logic.
 * This is O(1) and safe for single-threaded event loops.
 */
void remove_recipient_at_index(StorageCtx *st, int index) {
    if (index < 0 || index >= st->recipient_count) return;
    /* We are clearing the alerts and the alert array for this recipient */
    for (int j = 0; j < st->recipients[index].count; j++) {
        free_alert(&st->recipients[index].alerts[j]);
    }
    free(st->recipients[index].alerts);

    if (index < st->recipient_count - 1) {
        memcpy(&st->recipients[index], &st->recipients[st->recipient_count - 1], sizeof(Recipient));
    }
    st->recipient_count--;
}

/**
 * Updated cleanup function. 
 * Note: Must handle index externally if called in a loop.
 */
void clean_expired_alerts_logic(Recipient *rec, time_t reference_time) {
    int changes_made = 0; /* We detect any data deletion from RAM */
    for (int i = 0; i < rec->count; ) {
        /* Delete if it is NO LONGER active (Revoke) OR if the time has expired */
        if (rec->alerts[i].expire_at <= reference_time && rec->alerts[i].expire_at != 0) { 
            if (use_disk_db && rec->alerts[i].active) {
                /* If an alert was active but has expired, we mark it as inactive in the database before removing it from memory */
                alert_db_deactivate_alert(&rec->alerts[i]);
                rec->waste_count++;
            }
            free_alert(&rec->alerts[i]);
            memmove(&rec->alerts[i], &rec->alerts[i + 1], sizeof(Alert) * (rec->count - i - 1));
            rec->count--;
            changes_made++; /* was deleted from RAM */
        } else {
            i++;
        }
    }
    if (changes_made > 0) rec->chain_dirty = true;
    if (use_disk_db && changes_made > 0) {
        int waste_limit = (max_alerts * vacuum_threshold) / 100;
         /* We call sync if: 
         * A lot of waste has accumulated (waste_count >= waste_limit) */ 
        if (rec->waste_count >= waste_limit) {
            alert_db_sync(rec);
        }
    }
}

void clean_expired_alerts(Recipient *rec) {
    clean_expired_alerts_logic(rec, time(NULL));
}

/* Byte-based compaction trigger with scaled floor and rewrite cooldown */
static bool storage_should_compact(Recipient *rec) {
    return alert_db_should_compact(rec);
}

/**
 * Removes the oldest alert and manages persistent storage compaction.
 */
void remove_oldest_alert(Recipient *rec) {
    if (rec->count == 0) return;
    int oldest_idx = 0;
    if (use_disk_db) {
        alert_db_deactivate_alert(&rec->alerts[oldest_idx]);
        rec->waste_count++;
    }
    free_alert(&rec->alerts[oldest_idx]);
    memmove(&rec->alerts[oldest_idx], &rec->alerts[oldest_idx + 1], 
            sizeof(Alert) * (rec->count - oldest_idx - 1));
    rec->count--;
    rec->chain_dirty = true; /* head moved: survivors need a re-anchor pass */
    int waste_limit = (max_alerts * vacuum_threshold) / 100;
    bool should_vacuum = false;
    if (use_disk_db) {
        if (rec->waste_count >= waste_limit && rec->waste_count >= 100) {
            should_vacuum = true;
        } else if (rec->waste_count > 50000) {
            should_vacuum = true;
        } else if (rec->count == 0 && rec->waste_count > 0) {
            should_vacuum = true;
        } else {
            if (storage_should_compact(rec)) {
                should_vacuum = true;
            }
        }
    }
    if (should_vacuum) {
        if (verbose) {
            fprintf(stderr, "Vacuum trigger (compaction): waste=%d (threshold=%d), count=%d\n", 
                    rec->waste_count, waste_limit, rec->count);
        }
        alert_db_sync(rec);
    }
}

/**
 * Adds a new encrypted alert to the recipient's record with XXH3-64 Hash Chaining.
 * 
 * Logic flow:
 * 1. Recipient Management: Find or create the recipient record.
 * 2. Logical Time: Derive cluster-wide time from Snowflake pulse to prevent drift.
 * 3. Housekeeping (CRITICAL): Clean expired and oldest alerts FIRST to ensure 
 *    accurate array indexing and respect max_alerts limit.
 * 4. Deduplication: Prevent duplicate IDs or identical payloads.
 * 5. Insertion: Find chronological position and perform Re-chaining if backfilling.
 * 6. Persistence: Atomic file rewrite for backfills, or append for new alerts.
 * 
 * @return insertion index on success, negative values on error.
 */
static int add_alert_impl(const unsigned char *pubkey_hash, time_t unlock_at, time_t expire_at,
              char *base64_text, char *base64_encrypted_key, char *base64_iv, char *base64_tag,
              int client_fd, uint64_t forced_id, time_t forced_create_at, int is_active,
              uint64_t remote_prev_hash, uint64_t remote_curr_hash) {

    /* 1. Recipient Management */
    Recipient *rec = find_recipient(pubkey_hash);
    if (!rec) rec = add_recipient(pubkey_hash);
    if (!rec) return -3;

    /* 2. Logical Time Derivation
     * Используем логическое время кластера (из max_id), но с защитой от "застывания".
     * Если лаг больше 120 секунд — переключаемся на системное время, чтобы не блокировать
     * обработку свежих алертов из-за устаревшего cluster_now.
     */
    uint64_t current_max = get_max_alert_id();
    time_t wall_clock = time(NULL);
    time_t cluster_now = wall_clock;  /* По умолчанию используем системное время */
    if (current_max > 0) {
        time_t logical_time = snowflake_to_timestamp(current_max);
        time_t lag = wall_clock - logical_time;
        /* Если лаг разумный (< 120 сек) — доверяем логическому времени */
        if (lag >= 0 && lag < 120) {
            cluster_now = logical_time;
        }
        /* Иначе остаёмся на wall_clock (защита от "застывшего" max_id) */
    }

    /* Enforce TTL Policy */
    time_t local_ttl_limit = cluster_now + max_alert_ttl;
    
    /* Защита от "вечных" алертов.
       Если клиент передал 0 или время уже истекло, применяем дефолтный TTL. */
    if (forced_id != 0) {
        /* Replicated insert: never resurrect an expired alert, a lagging
         * peer would revive a dead tail and fork the chains again */
        if (expire_at != 0 && expire_at <= (cluster_now - REPL_EXPIRE_GRACE_SEC)) {
            return -4;
        }
    } else if (expire_at == 0 || expire_at <= cluster_now) {
        expire_at = local_ttl_limit;
    } else if (expire_at > local_ttl_limit) {
        expire_at = local_ttl_limit;
    }

    /* Identity Assignment - Moved up for early duplicate check */
    uint64_t final_id = (forced_id > 0) ? forced_id : generate_snowflake_id();
    time_t final_create_at = (forced_id > 0) ? forced_create_at : time(NULL);

    /* Source identification for logging */
    const char *client_ip = NULL;
    int client_port = 0;
    srv_enter();
    for (int i = 0; i < max_clients; i++) {
        if (g_conn.subscribers[i].sock == client_fd) {
            client_ip = g_conn.subscribers[i].ip_address;
            client_port = g_conn.subscribers[i].port;
            break;
        }
    }
    srv_leave();

    /* --- ПРОВЕРКА НА ДУБЛИКАТЫ --- */
    int dup_idx = find_alert_index_by_id(rec, final_id);
    if (dup_idx != -1) {
        /* Алерт уже есть в базе — это штатный дубликат из gossip-сети */
        return -4; 
    }

    /* --- УМНОЕ ВЫТЕСНЕНИЕ -- */
    if (rec->count >= max_alerts && rec->count > 0) {
        /* Массив отсортирован по ID, поэтому самый старый ID всегда в начале массива */
        uint64_t min_id_in_db = rec->alerts[0].id;
        if (final_id < min_id_in_db) {
            /* Игнорируем алерт, так как он за пределами нашего текущего окна хранения */
            return -1;
        }
    }

    /* 3. DETERMINISTIC HOUSEKEEPING 
     *  Note: This is critical to perform BEFORE insertion to maintain array integrity. */
    /* clean_expired_alerts_logic(rec, cluster_now); */  /* Moved to run_global_maintenance() for cluster-wide consistency */
    /* Eviction must be identical for local-origin and replicated inserts.
     * The chain hash is a pure function of the retained set, so every node
     * has to keep exactly the same top-max_alerts by id. The old replica-only
     * soft_limit (max_alerts*1.1) let replicas hold more alerts than the
     * origin on a saturated window: different set size and membership meant
     * common ids carried different hashes forever, range sync could not fix
     * it (the sets genuinely differed) and full reset never triggered (there
     * were always missing ids). That was the production CW+DFHESGVw= churn. */
    while (rec->count >= max_alerts && rec->count > 0) {
        remove_oldest_alert(rec);
    }

    /* Anti-Replay Layer 1: Staleness Check (Local clients only) */
    if (forced_id == 0 && unlock_at < (cluster_now - STALE_THRESHOLD_SEC)) {
        log_event("WARN", client_fd, client_ip, client_port, "Rejected stale alert");
        return -1;
    }

    /* Grow the array when needed so the insertion shift stays in bounds. */
    if (rec->count + 1 > rec->capacity) {
        int new_cap = rec->capacity * 2;
        if (new_cap < rec->count + 1) new_cap = rec->count + 1;
        Alert *grown = realloc(rec->alerts, sizeof(Alert) * new_cap);
        if (!grown) return -3;
        rec->alerts = grown;
        rec->capacity = new_cap;
    }

    /* 4. Payload Decoding */
    size_t new_text_len;
    unsigned char *decoded_text = base64_decode(base64_text, &new_text_len);
    if (!decoded_text) return -3;

    size_t new_key_len, new_iv_len, new_tag_len;
    unsigned char *decoded_key = base64_decode(base64_encrypted_key, &new_key_len);
    unsigned char *decoded_iv  = base64_decode(base64_iv, &new_iv_len);
    unsigned char *decoded_tag = base64_decode(base64_tag, &new_tag_len);

    if (!decoded_key || !decoded_iv || !decoded_tag) {
        if (decoded_text) free(decoded_text);
        if (decoded_key) free(decoded_key);
        if (decoded_iv) free(decoded_iv);
        if (decoded_tag) free(decoded_tag);
        return -3;
    }

    /* 5. Chronological Insertion Logic (Binary Search) */
    int insert_pos = find_insert_position(rec, final_id);
    bool is_backfill = (insert_pos < rec->count);

    /* Shift memory to accommodate the new alert */
    if (insert_pos < rec->count) {
        memmove(&rec->alerts[insert_pos + 1], &rec->alerts[insert_pos], 
                sizeof(Alert) * (rec->count - insert_pos));
    }

    /* Initialize the new Alert slot */
    Alert *alert = &rec->alerts[insert_pos];
    memset(alert, 0, sizeof(Alert));
    
    alert->id = final_id;
    alert->create_at = final_create_at;
    alert->unlock_at = unlock_at;
    alert->expire_at = expire_at;
    alert->text = decoded_text;
    alert->text_len = new_text_len;
    alert->encrypted_key = decoded_key;
    alert->encrypted_key_len = new_key_len;
    alert->iv = decoded_iv;
    alert->iv_len = new_iv_len;
    memcpy(alert->tag, decoded_tag, (new_tag_len < 16) ? new_tag_len : 16);
    alert->active = is_active; 

    /* Refresh survivors' hashes if removals invalidated them, so the new
     * link continues a chain that is current for this exact set */
    if (rec->chain_dirty) alert_chain_recompute_all(rec);
    alert_chain_process_insertion(rec, alert, remote_prev_hash, remote_curr_hash);

    /* Finalize State */
    rec->count++;
    rec->last_hash = rec->alerts[rec->count - 1].curr_hash;

    add_to_repl_ring(alert->id, pubkey_hash);
    storage_bump_max_alert_id(alert->id);

    /* 6. PERSISTENCE */
    if (use_disk_db) {
        if (is_backfill) {
            /* При вставке в середину вся последующая цепочка была пересчитана в памяти,
             * поэтому атомарно синхронизируем весь recipient на диск */
            alert_db_sync(rec);
        } else {
            if (alert_db_save_alert(rec, alert) != 0) {
                log_event("ERROR", client_fd, client_ip, client_port, "Persistence failed");
            }
        }
    } else {
        alert->is_mmaped = false;
    }

    free(decoded_tag); 

    char *ph_b64 = base64_encode(pubkey_hash, PUBKEY_HASH_LEN);
    log_event("INFO", client_fd, client_ip, client_port, 
              "Alert %" PRIu64 " -> [%s] %s [pos:%d] [Hash: 0x%016" PRIx64 "]", 
              alert->id, 
              ph_b64 ? ph_b64 : "UNKNOWN",
              is_backfill ? "backfilled" : "appended",
              insert_pos, 
              /* Log the window-independent content hash, not the chain link: 
               * curr_hash depends on which alerts each node happened to hold at
               * append time, so the same id logged different hashes across nodes
               * (and kept them in history) even after the live chain converged. 
               * content_hash = f(id, payload) is identical everywhere. */
              alert->content_hash); 
    if (ph_b64) free(ph_b64);

    return insert_pos;
}

/* Public entry point: times the insertion and tracks ingest outcomes */
int storage_add_alert(const unsigned char *pubkey_hash, time_t unlock_at, time_t expire_at,
              char *base64_text, char *base64_encrypted_key, char *base64_iv, char *base64_tag,
              int client_fd, uint64_t forced_id, time_t forced_create_at, int is_active,
              uint64_t remote_prev_hash, uint64_t remote_curr_hash) {
    uint64_t t0 = metrics_now_us();
    int res = add_alert_impl(pubkey_hash, unlock_at, expire_at, base64_text,
                             base64_encrypted_key, base64_iv, base64_tag,
                             client_fd, forced_id, forced_create_at, is_active,
                             remote_prev_hash, remote_curr_hash);
    metrics_record(&m_add_alert_count, &m_add_alert_us_total, &m_add_alert_us_max, metrics_now_us() - t0);
    if (res >= 0) m_alerts_ingested++;
    else if (res == -4) m_alerts_duplicate++;
    else m_alerts_rejected++;
    return res;
}

static void notify_subscribers_locked(const unsigned char *pubkey_hash, Alert *new_alert);
static void broadcast_replication_locked(const unsigned char *pubkey_hash, Alert *alert, int exclude_fd);

void notify_subscribers(const unsigned char *pubkey_hash, Alert *new_alert) {
    srv_enter();
    notify_subscribers_locked(pubkey_hash, new_alert);
    srv_leave();
}
static void notify_subscribers_locked(const unsigned char *pubkey_hash, Alert *new_alert) {
    if (!new_alert || !new_alert->active) return;
    /* --- не шлем tombstone клиентам как новое сообщение --- */
    if (new_alert->text && new_alert->text_len >= 10 && memcmp(new_alert->text, "TOMBSTONE|", 10) == 0) {
        return;
    }
    /* Never push already-expired alerts to live subscribers: gossip relay
     * can deliver short-TTL messages after expire_at. History modes last/all
     * go through storage_snapshot_for_sub and still show them */
    {
        uint64_t m_id_gate = get_max_alert_id();
        time_t cluster_time_gate = (m_id_gate > 0) ? snowflake_to_timestamp(m_id_gate) : time(NULL);
        if (new_alert->expire_at && new_alert->expire_at <= cluster_time_gate) {
            return;
        }
    }
    char *pubkey_hash_b64 = base64_encode(pubkey_hash, PUBKEY_HASH_LEN);
    char *bt = base64_encode(new_alert->text, new_alert->text_len);
    char *bk = base64_encode(new_alert->encrypted_key, new_alert->encrypted_key_len);
    char *bi = base64_encode(new_alert->iv, new_alert->iv_len);
    char *bg = base64_encode(new_alert->tag, GCM_TAG_LEN);

    if (!pubkey_hash_b64 || !bt || !bk || !bi || !bg) {
        free(pubkey_hash_b64); free(bt); free(bk); free(bi); free(bg);
        return;
    }
    size_t needed_len = strlen("ALERT|") + strlen(pubkey_hash_b64) + 1024 + 
                        strlen(bt) + strlen(bk) + strlen(bi) + strlen(bg);
    char *response = malloc(needed_len);
    if (response) {
        int len = snprintf(response, needed_len, "ALERT|%s|%" PRIu64 "|%" PRIu64 "|%ld|%ld|%s|%s|%s|%s",
                   pubkey_hash_b64, new_alert->id, new_alert->curr_hash,
                   (long)new_alert->unlock_at, (long)new_alert->expire_at, 
                   bt, bk, bi, bg);
        if (len > 0) {
            size_t actual_len = (size_t)len;
            for (int j = 0; j < max_clients; j++) {
                if (g_conn.client_sockets[j] > 0 && g_conn.subscribers[j].mode != 0) {
                    bool match_hash = (g_conn.subscribers[j].pubkey_hash[0] == '\0' || 
                                       strcmp(g_conn.subscribers[j].pubkey_hash, pubkey_hash_b64) == 0);
                    if (!match_hash) continue;
                    bool send_it = false;
                    int mode = g_conn.subscribers[j].mode;
                    uint64_t m_id = get_max_alert_id();
                    time_t cluster_time = (m_id > 0) ? snowflake_to_timestamp(m_id) : time(NULL);
                    bool is_locked = (new_alert->unlock_at > cluster_time); 
                    if (mode == MODE_LIVE || mode == MODE_ALL || mode == MODE_NEW) {
                        send_it = true;
                    } 
                    else if (mode == MODE_LOCK && is_locked) {
                        send_it = true;
                    } else if (mode == MODE_SINGLE && !is_locked) {
                        send_it = true;
                    }
                    if (send_it) {
                        /* Queue-level TTL: never send a block that expired
                         * while waiting for its turn on the socket */
                        enqueue_message_ttl(j, response, actual_len, new_alert->expire_at);
                    }
                }
            }
        }
        free(response);
    }
    free(pubkey_hash_b64); free(bt); free(bk); free(bi); free(bg);
} 

/**
 * Iterates through all g_storage.recipients and sends relevant encrypted alerts to a subscriber.
 * 
 * This function handles various listening modes (LIVE, ALL, LOCK, LAST, SINGLE)
 * and applies filters based on recipient public key hashes. It also performs
 * proactive maintenance by cleaning expired alerts before transmission.
 *
 * For MODE_ALL, an optional 'count' can be provided to send the 'N' most
 * recent historical alerts before entering the live subscription state.
 * 
 * @param sub_index Index of the client in the global g_conn.subscribers array.
 * @param mode The subscription mode (determines which alerts are sent).
 * @param pubkey_hash_b64_filter Optional filter for a specific recipient.
 * @param count Maximum number of historical alerts to send (used in MODE_LAST and counted MODE_ALL).
 */
void storage_snapshot_for_sub(int sub_index, int mode, const char *pubkey_hash_b64_filter, int count) {
    time_t now = time(NULL);
    for (int sh = 0; sh < g_num_shards; sh++) {
    shard_lock(sh);
    for (int r = 0; r < g_shards[sh].storage.recipient_count; ) {
        StorageCtx *st = &g_shards[sh].storage;
        Recipient *rec = &st->recipients[r];
        clean_expired_alerts(rec);
        if (rec->count == 0 && use_disk_db) {
            if (alert_db_sync(rec) == 1) {
                remove_recipient_at_index(st, r);
                continue; 
            }
        }
        char *pubkey_hash_b64 = base64_encode(rec->hash, PUBKEY_HASH_LEN);
        if (!pubkey_hash_b64) {
            r++;
            continue;
        }
        if (pubkey_hash_b64_filter && strlen(pubkey_hash_b64_filter) > 0) {
            if (strcmp(pubkey_hash_b64, pubkey_hash_b64_filter) != 0) {
                free(pubkey_hash_b64);
                r++;
                continue;
            }
        }
        /* 
         * Массив rec->alerts ДОЛЖЕН ВСЕГДА оставаться отсортированным по возрастанию (ASC).
         */
        int limit = (count > 0) ? count : rec->count;
        int sent_count = 0;
        bool reverse_order = (mode == MODE_LAST || mode == MODE_SINGLE || (mode == MODE_ALL && count > 0) || count > 0);
        int start_idx = reverse_order ? (rec->count - 1) : 0;
        int step = reverse_order ? -1 : 1;
        for (int i = start_idx; (reverse_order ? i >= 0 : i < rec->count) && sent_count < limit; i += step) {
            Alert *a = &rec->alerts[i];
            if (!a->active || a->expire_at <= now) continue;
            /* --- не отдаем служебные tombstone клиентам в истории --- */
            if (a->text && a->text_len >= 10 && memcmp(a->text, "TOMBSTONE|", 10) == 0) {
                continue;
            }
            /* -------------------------------------------------------- */
            bool is_locked = (a->unlock_at > now);
            bool send_it = false;
            if (mode == MODE_ALL || mode == MODE_LAST) {
                send_it = true;
            } else if (mode == MODE_LIVE || mode == MODE_SINGLE) {
                send_it = !is_locked;
            } else if (mode == MODE_LOCK) {
                send_it = is_locked;
            }
            if (send_it) {
                char *bt = base64_encode(a->text, a->text_len);
                char *bk = base64_encode(a->encrypted_key, a->encrypted_key_len);
                char *bi = base64_encode(a->iv, a->iv_len);
                char *bg = base64_encode(a->tag, GCM_TAG_LEN);
                if (bt && bk && bi && bg) {
                    size_t resp_len = 2048 + strlen(bt) + strlen(bk) + strlen(bi) + strlen(bg);
                    char *resp = malloc(resp_len);
                    if (resp) {
                        int l = snprintf(resp, resp_len, "ALERT|%s|%" PRIu64 "|%" PRIu64 "|%ld|%ld|%s|%s|%s|%s",
                                         pubkey_hash_b64, 
                                         a->id, 
                                         a->curr_hash,
                                         (long)a->unlock_at, 
                                         (long)a->expire_at, 
                                         bt, bk, bi, bg);
                        if (l > 0) {
                            enqueue_message(sub_index, resp, (size_t)l);
                        }
                        free(resp);
                    }
                }
                free(bt); free(bk); free(bi); free(bg);
                sent_count++;
            }
        }
        free(pubkey_hash_b64); 
        r++;
    }
    shard_unlock(sh);
    }
    if (mode == MODE_LAST || mode == MODE_SINGLE) {
        srv_enter();
        g_conn.subscribers[sub_index].close_after_send = true;
        srv_leave();
    }
}

void rotate_log() {
    if (log_file == stdout || log_file == stderr || log_file == NULL) {
        return;
    }
    static bool is_rotating = false;
    if (is_rotating) return;
    is_rotating = true;
    time_t now = time(NULL);
    if (now - last_rotation_check < 5) {
        is_rotating = false;
        return;
    }
    last_rotation_check = now;
    char path[512];
    if (gorgona_log_file[0] != '\0') {
        strncpy(path, gorgona_log_file, sizeof(path) - 1);
        path[sizeof(path) - 1] = '\0';
    } else {
        snprintf(path, sizeof(path), "%s/gorgonad.log", gorgona_data_dir);
    }
    struct stat st;
    if (stat(path, &st) == 0 && (size_t)st.st_size > max_log_size) {
        FILE *old_log = log_file;
        fclose(old_log);
        char rotated[514];
        snprintf(rotated, sizeof(rotated), "%s.1", path);
        rename(path, rotated);
        FILE *new_log = fopen(path, "a");
        if (new_log) {
            log_file = new_log;
            setvbuf(log_file, NULL, _IOLBF, 0);
            /* Direct write: our caller (log_event) already holds the log lock,
             * re-entering it deadlocks the non-recursive mutex */
            char ts[32];
            struct tm tm_now;
            gmtime_r(&now, &tm_now);
            strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S UTC", &tm_now);
            fprintf(log_file, "%s [INFO] Log rotated internally. Limit: %zu MB\n",
                    ts, max_log_size / (1024*1024));
        } else {
            log_file = stdout;
            fprintf(stderr, "CRITICAL: Failed to reopen log file after rotation!\n");
        }
    }
    is_rotating = false;
}

int alert_cmp_asc(const void *a, const void *b) {
    uint64_t id_a = ((Alert *)a)->id;
    uint64_t id_b = ((Alert *)b)->id;
    if (id_a < id_b) return -1;
    if (id_a > id_b) return 1;
    return 0;
}

int alert_cmp_desc(const void *a, const void *b) {
    return alert_cmp_asc(b, a);
}

/*
 * Adds an entry for a new alert to the circular log. 
 */
void add_to_repl_ring(uint64_t id, const unsigned char *hash) {
    srv_enter();
    g_mesh.repl_ring[g_mesh.repl_ring_head].id = id;
    memcpy(g_mesh.repl_ring[g_mesh.repl_ring_head].pubkey_hash, hash, PUBKEY_HASH_LEN);
    
    g_mesh.repl_ring_head = (g_mesh.repl_ring_head + 1) % REPL_RING_SIZE;
    srv_leave();
}

/**
 * Broadcasts a new alert to all authorized peers.
 * Now includes the 'active' status to propagate revocations (tombstones).
 */
void broadcast_replication(const unsigned char *pubkey_hash, Alert *alert, int exclude_fd) {
    srv_enter();
    broadcast_replication_locked(pubkey_hash, alert, exclude_fd);
    srv_leave();
}
static void broadcast_replication_locked(const unsigned char *pubkey_hash, Alert *alert, int exclude_fd) {
    char *ph_b64 = base64_encode(pubkey_hash, PUBKEY_HASH_LEN);
    char *bt     = base64_encode(alert->text, alert->text_len);
    char *bk     = base64_encode(alert->encrypted_key, alert->encrypted_key_len);
    char *bi     = base64_encode(alert->iv, alert->iv_len);
    char *bg     = base64_encode(alert->tag, GCM_TAG_LEN);

    if (!ph_b64 || !bt || !bk || !bi || !bg) {
        free(ph_b64); free(bt); free(bk); free(bi); free(bg);
        return;
    }

    size_t msg_capacity = max_message_size + 2048; 
    char *repl_msg = malloc(msg_capacity);
    if (!repl_msg) {
        free(ph_b64); free(bt); free(bk); free(bi); free(bg);
        return;
    }

    int len = snprintf(repl_msg, msg_capacity, 
        "REPL|%" PRIu64 "|%ld|%ld|%ld|%d|%" PRIu64 "|%" PRIu64 "|%s|%s|%s|%s|%s",
        alert->id, (long)alert->create_at, (long)alert->unlock_at, (long)alert->expire_at,
        alert->active, 
        alert->prev_hash, alert->curr_hash,
        ph_b64, bt, bk, bi, bg);

    if (len > 0) {
        char sender_ip[64] = "";
        MeshNode *sender_node = NULL;

        if (exclude_fd > 0) {
            for (int k = 0; k < max_clients; k++) {
                if (g_conn.client_sockets[k] == exclude_fd) {
                    strncpy(sender_ip, g_conn.subscribers[k].ip_address, sizeof(sender_ip)-1);
                    sender_node = g_conn.subscribers[k].node_ptr;
                    break;
                }
            }
        }

        for (int i = 0; i < max_clients; i++) {
            if (g_conn.client_sockets[i] > 0 && 
                g_conn.subscribers[i].type == SUB_TYPE_PEER && 
                g_conn.subscribers[i].auth_state == AUTH_OK && 
                g_conn.client_sockets[i] != exclude_fd) {
                
                /* ПРАВКА 3: УМНОЕ СРАВНЕНИЕ АДРЕСОВ ЧЕРЕЗ L2 ТАБЛИЦУ */
                if (sender_node && g_conn.subscribers[i].node_ptr == sender_node) continue;
                
                // Если мы знаем IP отправителя, проверяем через mesh_addr_compare,
                // не является ли целевой пир тем же самым узлом (по всем его IP)
                if (sender_ip[0] != '\0') {
                    if (mesh_addr_compare(g_conn.subscribers[i].node_ptr, sender_ip)) continue;
                }
                
                // Защита от "самого себя" (если нода подключилась к своему внешнему IP)
                if (is_local_ip(g_conn.subscribers[i].ip_address)) continue;

                enqueue_message(i, repl_msg, (size_t)len);
            }
        }
    }

    free(repl_msg);
    free(ph_b64); free(bt); free(bk); free(bi); free(bg);
}

/*
 * Finds the largest Snowflake ID in the entire database.
 * Returns 0 if the database is empty.
 */
uint64_t get_max_alert_id() {
    return storage_get_max_alert_id();
}

/* 
 * Sends a specific alert to a specific peer including its active status.
 */
void send_alert_to_peer(int sub_index, const unsigned char *pubkey_hash, Alert *alert) {
    char *ph_b64 = base64_encode(pubkey_hash, PUBKEY_HASH_LEN);
    char *bt     = base64_encode(alert->text, alert->text_len);
    char *bk     = base64_encode(alert->encrypted_key, alert->encrypted_key_len);
    char *bi     = base64_encode(alert->iv, alert->iv_len);
    char *bg     = base64_encode(alert->tag, GCM_TAG_LEN);

    if (!ph_b64 || !bt || !bk || !bi || !bg) {
        free(ph_b64); free(bt); free(bk); free(bi); free(bg);
        return;
    }

    size_t msg_capacity = max_message_size + 2048;
    char *repl_msg = malloc(msg_capacity);
    if (repl_msg) {
        /* Protocol Update: Added |%d| for alert->active status after expire_at */
        int len = snprintf(repl_msg, msg_capacity, 
            "REPL|%" PRIu64 "|%ld|%ld|%ld|%d|%" PRIu64 "|%" PRIu64 "|%s|%s|%s|%s|%s",
            alert->id, (long)alert->create_at, (long)alert->unlock_at, (long)alert->expire_at,
            alert->active, 
            alert->prev_hash, alert->curr_hash,
            ph_b64, bt, bk, bi, bg);
        if (len > 0) {
            enqueue_message(sub_index, repl_msg, (size_t)len);
        }
        free(repl_msg);
    }
    free(ph_b64); free(bt); free(bk); free(bi); free(bg);
}

/**
 * Global Maintenance Cycle
 * Handles Layer 1 (Storage cleanup) and Layer 2 (Aggressive Mesh Sync).
 */
void run_global_maintenance(void) {
    time_t now = time(NULL); /* Системное время для сетевых таймаутов */
    
    /* 1. Определяем "Логическое время кластера" по Pulse, с фоллбэком на системное время при простое */
    time_t cluster_now = get_cluster_logical_time_guarded();
    
    /* --- LAYER 1: Storage & Memory Cleanup --- */
    for (int sh = 0; sh < g_num_shards; sh++) {
    shard_lock(sh);
    for (int i = 0; i < g_shards[sh].storage.recipient_count; ) {
        StorageCtx *st = &g_shards[sh].storage;
        Recipient *rec = &st->recipients[i];
        /* Снять expired из RAM + увеличить waste_count */
        clean_expired_alerts_logic(rec, cluster_now);
        /* Лимит числа алертов на ключ */
        while (rec->count > max_alerts && rec->count > 0)
            remove_oldest_alert(rec);
        /* Vacuum: по числу waste ИЛИ по раздутому файлу на диске */
        int waste_limit = (max_alerts * vacuum_threshold) / 100;
        if (waste_limit < 1)
            waste_limit = 1;
        bool need_sync = false;
        if (rec->count == 0)
            need_sync = true;
        else if (rec->waste_count >= waste_limit)
            need_sync = true;
        else if (use_disk_db && storage_should_compact(rec))
            need_sync = true;
        if (need_sync && use_disk_db) {
            size_t disk = 0;
            size_t reclaimable = alert_db_reclaimable_bytes(rec, &disk);
            if (reclaimable >= VACUUM_MIN_RECLAIM_BYTES) {
                log_event("INFO", -1, NULL, 0,
                          "[VACUUM] Maintenance compaction: reclaimable=%.2f MB of %.2f MB, count=%d",
                          reclaimable / (1024.0 * 1024.0), disk / (1024.0 * 1024.0), rec->count);
            }
            if (alert_db_sync(rec) == 1) {
                /* файл пуст > recipient удалён с диска */
                remove_recipient_at_index(st, i);
                continue;
            }
        }
        /* Coalesced chain refresh: one re-anchor pass per cycle regardless of
         * how many alerts expired or were evicted from this window */
        if (rec->chain_dirty) alert_chain_recompute_all(rec);
        i++;
    }
    shard_unlock(sh);
    }

    /* --- LAYER 2: Administrative Mesh Maintenance --- */
    static time_t last_mesh_task = 0;

    /* We use the system ‘now’ function, since this involves working with sockets */
    if (now - last_mesh_task >= sync_interval) { 
        last_mesh_task = now;
        
        /* 1. Recalculate scores and evict dead nodes: conn-lock domain */
        srv_enter();
        mesh_run_garbage_collector();
        srv_leave();

        extern int port;
        
        /* 2. Build Peer Exchange (PEX) list */
        char pex_payload[2048];
        int p_len = snprintf(pex_payload, sizeof(pex_payload), "PEX_LIST|%d|", port);
        
        int neighbors_count = 0;
        srv_enter();   /* mesh tables + subscriber scan below are conn-lock domain */
        for (int n = 0; n < cluster_node_count; n++) {
            /* Проверка таймаута ноды по системному времени */
            if (cluster_nodes[n].status == PEER_STATUS_AUTHENTICATED && cluster_nodes[n].last_seen > (now - 300)) {
                if (p_len < (int)sizeof(pex_payload) - 64) {
                    /* Advertise the resolved address when known: consumers
                     * without DNS for our names can still reach the node */
                    const char *adv = cluster_nodes[n].resolved_ip[0] != '\0'
                                      ? cluster_nodes[n].resolved_ip : cluster_nodes[n].addr;
                    p_len += snprintf(pex_payload + p_len, sizeof(pex_payload) - p_len,
                                     "%s:%d|", adv, cluster_nodes[n].port);
                    neighbors_count++;
                }
            }
        }

        /* 3. Anti-Entropy: Get our highest Alert ID to share with cluster */
        uint64_t my_max_id = get_max_alert_id();

        /* 4. Disseminate management data to all authorized entities */
        for (int i = 0; i < max_clients; i++) {
            /* 
             * CRITICAL CHANGE: We check for AUTH_OK only. 
             * This allows both Peers (Servers) and Authorized Clients to receive L2 updates.
             */
            if (g_conn.client_sockets[i] > 0 && g_conn.subscribers[i].auth_state == AUTH_OK) {
                
                /* [PING / HEARTBEAT] 
                 * We send PINGs only to other Nodes (Peers) to calculate RTT/Score. 
                 * Standard clients don't need their latency measured by the server.
                 */
                if (g_conn.subscribers[i].type == SUB_TYPE_PEER) {
                    struct timeval tv;
                    gettimeofday(&tv, NULL);
                    uint64_t ts = (uint64_t)tv.tv_sec * 1000 + (tv.tv_usec / 1000);
                    
                    char ping_cmd[128];
                    /* Format: CMD | TS | PORT | MAX_ID */
                    snprintf(ping_cmd, sizeof(ping_cmd), "PING|%" PRIu64 "|%d|%" PRIu64, ts, port, my_max_id);
                    send_mgmt_command(i, ping_cmd);
                }

                /* [PEX / GOSSIP] 
                 * Send the cluster map to anyone who knows the sync_psk.
                 * This allows the Client to update its /var/lib/gorgona/peers.cache file.
                 */
                if (neighbors_count > 0) {
                    send_mgmt_command(i, pex_payload);
                }
            }
        }

        if (verbose) {
            log_event("DEBUG", -1, NULL, 0, 
                      "L2 Mesh: Sync cycle complete (Interval: %ds, Neighbors: %d, MaxID: %" PRIu64 ")", 
                      sync_interval, neighbors_count, my_max_id);
        }
        srv_leave();
    }
    static time_t last_cache_dump = 0;
    /* We save the best peers to peers.cache every 60 minutes */
    if (now - last_cache_dump >= 3600) { 
        mesh_save_peers_cache();
        last_cache_dump = now;
    }
    /* One-shot chain syncs armed at peer AUTH, drained here so the
     * handlers never take shard locks. */
    for (int i = 0; i < max_clients; i++) {
        srv_enter();
        bool want = g_conn.client_sockets[i] > 0 &&
            g_conn.subscribers[i].type == SUB_TYPE_PEER &&
            g_conn.subscribers[i].auth_state == AUTH_OK &&
            g_conn.subscribers[i].chain_sync_pending;
        srv_leave();
        if (want) mesh_request_chain_sync(i);
    }
    /* Periodic chain audit; follows sync_interval unless configured */
    int audit_sec = chain_audit_interval > 0 ? chain_audit_interval
                                             : (sync_interval * 2 < 10 ? 10 : sync_interval * 2);
    static time_t last_periodic_chain_sync = 0;
    if (now - last_periodic_chain_sync >= audit_sec) {
        last_periodic_chain_sync = now;
        for (int i = 0; i < max_clients; i++) {
            srv_enter();
            bool want = g_conn.client_sockets[i] > 0 &&
                g_conn.subscribers[i].type == SUB_TYPE_PEER &&
                g_conn.subscribers[i].auth_state == AUTH_OK;
            srv_leave();
            if (want) mesh_request_chain_sync(i);   /* self-locking */
        }
    }
    /* Drop stale per-peer sync flags */
    srv_enter();
    time_t timeout_now = time(NULL);
    for (int i = 0; i < max_clients; i++) {
        Subscriber *s = &g_conn.subscribers[i];
        if (s->chain_sync_active &&
            (timeout_now - s->chain_sync_started_at > CHAIN_SYNC_TIMEOUT_SEC)) {
            s->chain_sync_active = false;
            if (verbose) log_event("DEBUG", -1, NULL, 0,
                                   "Chain sync flag reset by timeout slot=%d", i);
        }
    }
    srv_leave();
}

/* The HTTPS metrics exporter runs in a forked child. Only the forking thread
 * survives a fork, so every mutex owned by another thread at that instant
 * would stay locked forever in the child; re-initialize them there before the
 * payload build touches them. */
static void postfork_child_reset(void) {
    for (int i = 0; i < MAX_SHARDS; i++) pthread_mutex_init(&g_shard_locks[i], NULL);
    pthread_mutex_init(&g_log_lock, NULL);
    evq_reinit_locks();
    srv_lock_reinit();
}

void server_install_postfork_reset(void) {
    pthread_atfork(NULL, NULL, postfork_child_reset);
}
