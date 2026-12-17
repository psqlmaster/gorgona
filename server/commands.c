/* 
* BSD 3-Clause License
* Copyright (c) 2025, Alexander Shcheglov
* All rights reserved. 
*/

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>
#include <inttypes.h>
#include <sys/time.h> 
#include "gorgona_utils.h"
#include "commands.h"
#include "admin_mesh.h"
#include "alert_chaining.h"   /* full Recipient/Alert definitions */
#include "snowflake.h"


static void chain_sync_done_peer(int i);

/* SYNC anti-flood state, one entry per socket slot; cleared when the
 * slot dies so a reconnecting peer is not muted by its predecessor. */
static uint64_t *last_sync_id = NULL;
static time_t *last_sync_time = NULL;

void sync_antiflood_reset(int slot) {
    if (last_sync_id && slot >= 0 && slot < g_conn.capacity) {
        last_sync_id[slot] = 0;
        last_sync_time[slot] = 0;
    }
}

/* Remember the live socket address for a name-keyed entry so PEX can
 * advertise something reachable even before lazy DNS fills resolved_ip */
static void mesh_note_ip(MeshNode *n, const char *ip) {
    if (n && ip && n->resolved_ip[0] == '\0' && strchr(ip, '.') && strcmp(n->addr, ip) != 0)
        snprintf(n->resolved_ip, sizeof(n->resolved_ip), "%s", ip);
}

/* When an authorization packet (AUTH or AUTH_SUCCESS) arrives, we need to find the best entry in the table for that IP address */
MeshNode* mesh_find_and_merge(const char *ip) {
    int best_idx = -1;
    int seed_idx = -1;
    for (int i = 0; i < cluster_node_count; i++) {
        if (!mesh_addr_compare(&cluster_nodes[i], ip))
            continue;
        if (cluster_nodes[i].is_seed) {
            if (seed_idx == -1)
                seed_idx = i;
            else {
                /* Второй SEED с тем же IP > убиваем дубль */
                cluster_nodes[i].status = PEER_STATUS_BANNED;
                cluster_nodes[i].metrics.gorgona_score = -1.0;
            }
        } else {
            if (best_idx == -1)
                best_idx = i;
            else {
                /* Лишний PEX/CACHE > тоже баним */
                cluster_nodes[i].status = PEER_STATUS_BANNED;
                cluster_nodes[i].metrics.gorgona_score = -1.0;
            }
        }
    }
    if (seed_idx != -1) {
        /* Если был PEX рядом с SEED > баним PEX */
        if (best_idx != -1) {
            cluster_nodes[best_idx].status = PEER_STATUS_BANNED;
            cluster_nodes[best_idx].metrics.gorgona_score = -1.0;
        }
        mesh_note_ip(&cluster_nodes[seed_idx], ip);
        return &cluster_nodes[seed_idx];
    }
    if (best_idx != -1) {
        mesh_note_ip(&cluster_nodes[best_idx], ip);
        return &cluster_nodes[best_idx];
    }
    return NULL;
}

static void process_get_chain_sample(int i, char *buffer) {
    char *copy = strdup(buffer + 17); /* Skip "GET_CHAIN_SAMPLE|" */
    char *hash_b64 = strtok(copy, "|");
    char *offset_str = strtok(NULL, "|");
    char *limit_str = strtok(NULL, "|");

    if (!hash_b64 || !offset_str || !limit_str) { free(copy); return; }

    int offset = atoi(offset_str);
    int limit = atoi(limit_str);
    size_t hlen;
    unsigned char *raw_hash = base64_decode(hash_b64, &hlen);
    if (raw_hash) storage_chain_ensure_fresh(raw_hash);
    const Recipient *rec = storage_find_chain(raw_hash);

    if (rec && rec->count > 0) {
        char resp[4096]; /* 4 KB is enough for ~100 hashes */
        int pos = snprintf(resp, sizeof(resp), "CHAIN_SAMPLE|%s|%d|%d|", hash_b64, offset, limit);
        
        int end_idx = rec->count - 1 - offset;
        int start_idx = end_idx - limit + 1;
        if (start_idx < 0) start_idx = 0;

        for (int j = end_idx; j >= start_idx; j--) {
            if (pos > (int)sizeof(resp) - 64) break;
            pos += snprintf(resp + pos, sizeof(resp) - pos, "%" PRIu64 ":%" PRIx64 "|", 
                           rec->alerts[j].id, rec->alerts[j].curr_hash);
        }
        enqueue_message(i, resp, (size_t)pos);
    }
    free(raw_hash); free(copy);
}

/* Cooldown-guarded chain reset + full re-pull for one recipient. Shared by
 * the window-exhausted and hash-mismatch paths of process_chain_sample. */
static void request_full_sync(int i, Subscriber *sub, const unsigned char *raw_hash,
                              const char *hash_b64, time_t logical_now, const char *reason) {
    static time_t last_full_sync[64] = {0};
    static unsigned char last_full_hashes[64][PUBKEY_HASH_LEN];
    static int full_sync_idx = 0;
    bool allow_full = true;
    for (int k = 0; k < 64; k++) {
        if (memcmp(last_full_hashes[k], raw_hash, PUBKEY_HASH_LEN) == 0) {
            if (logical_now - last_full_sync[k] < 45) {
                allow_full = false;
            }
            break;
        }
    }
    if (!allow_full) return;
    memcpy(last_full_hashes[full_sync_idx], raw_hash, PUBKEY_HASH_LEN);
    last_full_sync[full_sync_idx] = logical_now;
    full_sync_idx = (full_sync_idx + 1) % 64;
    /* Wipe the local branch before re-pulling so donor alerts are not
     * dropped as duplicates by the id dedup */
    storage_reset_chain(raw_hash);
    char req[512];
    int req_len = snprintf(req, sizeof(req), "SYNC_REC|%s", hash_b64);
    enqueue_message(i, req, (size_t)req_len);
    log_event("WARN", sub->sock, sub->ip_address, sub->port,
              "Chain Sync: %s for %s. Resetting local chain and requesting Full Sync.",
              reason, hash_b64);
}

/* === ИЗМЕНЕНО: защита от Full Sync storm ===
 * Добавлен static cooldown на SYNC_REC для каждого recipient.
 * Full Sync разрешён не чаще 1 раза в 45 секунд на один ключ.
 * Также увеличена глубина поиска ancestor.
 */
static void process_chain_sample(int i, char *buffer) {
    Subscriber *sub = sub_ctx(i);
    char *rest = strdup(buffer + 13);
    if (!rest) return;
    char *hash_b64   = strtok(rest, "|");
    char *offset_str = strtok(NULL, "|");
    char *limit_str  = strtok(NULL, "|");
    if (!hash_b64 || !offset_str || !limit_str) {
        free(rest);
        return;
    }
    int current_offset = atoi(offset_str);
    int current_limit  = atoi(limit_str);
    size_t hlen;
    unsigned char *raw_hash = base64_decode(hash_b64, &hlen);
    if (!raw_hash || hlen != PUBKEY_HASH_LEN) {
        if (raw_hash) free(raw_hash);
        free(rest);
        return;
    }
    storage_chain_ensure_fresh(raw_hash);
    const Recipient *rec = storage_find_chain(raw_hash);
    if (!rec || rec->count == 0) { 
        free(raw_hash); 
        free(rest); 
        return; 
    }
    uint64_t ancestor_id = 0;
    char *pair;
    int received_pairs = 0;
    int seen_mismatch = 0; /* same id present locally with a different hash */
    int seen_missing  = 0; /* sample id not present in our window */
    /* Поиск общего предка + классификация расхождения сэмпла */
    while ((pair = strtok(NULL, "|")) != NULL) {
        char *colon = strchr(pair, ':');
        if (!colon) continue;
        *colon = '\0';
        uint64_t r_id   = strtoull(pair, NULL, 10);
        uint64_t r_hash = strtoull(colon + 1, NULL, 16);
        received_pairs++;
        int local_idx = find_alert_index_by_id(rec, r_id);
        if (local_idx != -1) {
            if (rec->alerts[local_idx].curr_hash == r_hash) {
                if (ancestor_id == 0) ancestor_id = r_id;
            } else {
                seen_mismatch++;
            }
        } else {
            seen_missing = 1;
        }
    }
//    time_t now = time(NULL);
    time_t logical_now = get_cluster_logical_time();
    if (seen_mismatch >= 2 && !seen_missing && ancestor_id == 0) {
        /* Only escalate to a destructive full reset when the divergence is
         * strongly corroborated: at least two sampled ids disagree, none are
         * missing, and not even one common ancestor matched. With hashes kept
         * fresh (storage_chain_ensure_fresh) equal sets can no longer differ,
         * so a lone mismatch is treated as a transient or set difference and
         * left to range sync instead of wiping and re-pulling the whole window. */
        request_full_sync(i, sub, raw_hash, hash_b64, logical_now,
                          "hash mismatch without gaps");
    } else if (ancestor_id > 0) {
        /* Общий предок найден -> Range Sync */
        static time_t last_range_sync[64] = {0};
        static unsigned char last_range_hashes[64][PUBKEY_HASH_LEN];
        static int range_idx = 0;
        bool allow_range = true;
        for (int k = 0; k < 64; k++) {
            if (memcmp(last_range_hashes[k], raw_hash, PUBKEY_HASH_LEN) == 0) {
                if (logical_now - last_range_sync[k] < 3) {
                    allow_range = false;
                }
                break;
            }
        }
        if (allow_range) {
            memcpy(last_range_hashes[range_idx], raw_hash, PUBKEY_HASH_LEN);
            last_range_sync[range_idx] = logical_now;
            range_idx = (range_idx + 1) % 64;
            /* просим Range Sync. Дедупликация по ID
              (return -4 в storage_add_alert) и backfill-логика сами разберутся.  */
            char req[512];
            int req_len = snprintf(req, sizeof(req), "SYNC_RANGE|%s|%" PRIu64, hash_b64, ancestor_id);
            enqueue_message(i, req, (size_t)req_len);
            if (verbose) {
                log_event("DEBUG", sub->sock, sub->ip_address, sub->port,
                          "Chain Sync: Ancestor found at ID %" PRIu64 " for %s. "
                          "Requesting Range Sync (no local truncate).",
                          ancestor_id, hash_b64);
            }
        }
    } else {
        /* Предок не найден: сдвигаемся строго на то число пар, которое реально получили */
        int step = (received_pairs > 0) ? received_pairs : current_limit;
        int next_offset = current_offset + step;
        /* Размер порции держим 80 штук, чтобы 100% влезать в 4KB буфер пира */
        int next_limit = 80; 
        /* Листаем вглубь вплоть до границы окна max_alerts */
        if (next_offset < max_alerts && received_pairs > 0) {
            char req[512];
            int req_len = snprintf(req, sizeof(req), "GET_CHAIN_SAMPLE|%s|%d|%d", 
                                   hash_b64, next_offset, next_limit);
            enqueue_message(i, req, (size_t)req_len);
            if (verbose) {
                log_event("DEBUG", sub->sock, sub->ip_address, sub->port, 
                          "Chain Sync: Widening search for %s (offset %d, limit %d, window %d)", 
                          hash_b64, next_offset, next_limit, max_alerts);
            }
        } else {
            /* Пролистали всё окно max_alerts, предка нет -> Full Sync */
            request_full_sync(i, sub, raw_hash, hash_b64, logical_now,
                              "divergence exceeds window");
        }
    }
    free(raw_hash);
    free(rest);
}

static void process_sync_range(int i, char *buffer) {
    char *rest = strdup(buffer + 11);
    char *hash_b64 = strtok(rest, "|");
    char *id_str = strtok(NULL, "|");
    if (!hash_b64 || !id_str) { free(rest); return; }

    uint64_t start_id = strtoull(id_str, NULL, 10);
    size_t hlen;
    unsigned char *raw_hash = base64_decode(hash_b64, &hlen);
    const Recipient *rec = storage_find_chain(raw_hash);

    if (rec) {
        int sent = 0;
        for (int j = 0; j < rec->count; j++) {
            if (rec->alerts[j].id > start_id) {
                send_alert_to_peer(i, rec->hash, &rec->alerts[j]);
                sent++;
            }
        }
        if (verbose) log_event("DEBUG", -1, NULL, 0, "Range Sync: Sent %d alerts after ID %" PRIu64, sent, start_id);
    }
    free(raw_hash); free(rest);
    chain_sync_done_peer(i);
}

/**
 * Sends all alerts for a specific recipient.
 * Used for chain healing when a fork/gap is detected.
 */
static void process_sync_rec(int i, char *buffer) {
    char *hash_b64 = buffer + 9; /* Skip "SYNC_REC|" */
    if (!hash_b64) return;
    size_t hlen;
    unsigned char *raw_hash = base64_decode(hash_b64, &hlen);
    if (!raw_hash) return;
    const Recipient *rec = storage_find_chain(raw_hash);
    if (rec) {
        for (int j = 0; j < rec->count; j++) {
            send_alert_to_peer(i, rec->hash, &rec->alerts[j]);
        }
    }
    free(raw_hash);
    chain_sync_done_peer(i);
}

/* Clear the per-peer sync flag once an exchange with this peer completed */
static void chain_sync_done_peer(int i) {
    srv_enter();
    g_conn.subscribers[i].chain_sync_active = false;
    srv_leave();
}

void mesh_request_chain_sync(int sub_index) {
    time_t now = time(NULL);
    srv_enter();
    Subscriber *live = &g_conn.subscribers[sub_index];
    if (live->sock <= 0 || live->auth_state != AUTH_OK) {
        srv_leave();
        return;
    }
    live->chain_sync_pending = false;
    /* Sync with this peer is still running: skip until it finishes or times out */
    if (live->chain_sync_active && (now - live->chain_sync_started_at < CHAIN_SYNC_TIMEOUT_SEC)) {
        srv_leave();
        return;
    }
    /* An empty node sends only SYNC|0 and the donor answers with a plain
     * REPL dump that carries no completion marker, so do not arm the flag. */
    if (storage_total_recipients() > 0) {
        live->chain_sync_active = true;
        live->chain_sync_started_at = now;
    }
    srv_leave();
    for (int sh = 0; sh < g_num_shards; sh++) {
    shard_lock(sh);
    for (int r = 0; r < g_shards[sh].storage.recipient_count; r++) {
        StorageCtx *st = &g_shards[sh].storage;
        Recipient *rec = &st->recipients[r];
        if (rec->count == 0) continue;
        storage_chain_ensure_fresh(rec->hash);
        char *hash_b64 = base64_encode(rec->hash, PUBKEY_HASH_LEN);
        if (!hash_b64) continue;
        char sync_cmd[512];
        int len = snprintf(sync_cmd, sizeof(sync_cmd), "SYNC_CHAIN|%s|%" PRIu64 "|%" PRIu64 "|%d",
                           hash_b64,
                           rec->alerts[rec->count - 1].id,
                           rec->last_hash,
                           rec->count);
        enqueue_message(sub_index, sync_cmd, (size_t)len);
        free(hash_b64);
    }
    shard_unlock(sh);
    }
    /* Global MaxID Nudge */
    uint64_t my_max = get_max_alert_id();
    char nudge[64];
    int n_len = snprintf(nudge, sizeof(nudge), "SYNC|%" PRIu64, my_max);
    enqueue_message(sub_index, nudge, (size_t)n_len);
}

/*
 * Handles the "SEND|" command logic.
 * Updated to use the insertion index from storage_add_alert for precise notification.
 */
static void process_send(int i, char *buffer) {
    Subscriber *sub = sub_ctx(i);
    int sd = sub->sock;

    char *rest = strdup(buffer + 5);
    if (!rest) {
        char *error_msg = "Error: Memory allocation failed";
        enqueue_message(i, error_msg, strlen(error_msg));
        return;
    }

    char *pubkey_hash_b64 = strtok(rest, "|");
    char *unlock_at_str = strtok(NULL, "|");
    char *expire_at_str = strtok(NULL, "|");
    char *base64_text = strtok(NULL, "|");
    char *base64_encrypted_key = strtok(NULL, "|");
    char *base64_iv = strtok(NULL, "|");
    char *base64_tag = strtok(NULL, "|");

    if (!pubkey_hash_b64 || !unlock_at_str || !expire_at_str || !base64_text || !base64_encrypted_key || !base64_iv || !base64_tag) {
        char *error_msg = "Error: Incomplete data in SEND";
        enqueue_message(i, error_msg, strlen(error_msg));
        log_event("WARN", sd, sub->ip_address, sub->port, "Incomplete SEND data received");
        free(rest);
        return;
    }

    trim_string(pubkey_hash_b64);
    size_t pubkey_hash_len;
    unsigned char *pubkey_hash = base64_decode(pubkey_hash_b64, &pubkey_hash_len);
    if (!pubkey_hash || pubkey_hash_len != PUBKEY_HASH_LEN) {
        char *error_msg = "Error: Invalid pubkey hash";
        enqueue_message(i, error_msg, strlen(error_msg));
        if (pubkey_hash) free(pubkey_hash);
        free(rest);
        return;
    }

    time_t unlock_at = atol(unlock_at_str);
    time_t expire_at = atol(expire_at_str);

    /* Capture insertion index (res >= 0) */
    int res = storage_add_alert(pubkey_hash, unlock_at, expire_at, base64_text,
                        base64_encrypted_key, base64_iv, base64_tag,
                        sd, 0, 0, 1, 0, 0); // <-- 0, 0 для remote хешей

    if (res >= 0) {
        const Recipient *rec = storage_find_chain(pubkey_hash);
        if (rec && res < rec->count) {
            Alert *new_a = &rec->alerts[res];
            uint64_t assigned_id = new_a->id;

            /* 1. Confirm to sender */
            char success_msg[128];
            int s_len = snprintf(success_msg, sizeof(success_msg), 
                                 "Alert ID: %" PRIu64 " added successfully", assigned_id);
            enqueue_message(i, success_msg, (size_t)s_len);
            
            /* 2. Notify other g_conn.subscribers and peers using the CORRECT index */
            notify_subscribers(pubkey_hash, new_a);
            broadcast_replication(pubkey_hash, new_a, sd);

            /* 3. Anti-Entropy Push (Nudge) */
            uint64_t my_new_max = get_max_alert_id();
            char nudge[64];
            snprintf(nudge, sizeof(nudge), "MAXID_NUDGE|%" PRIu64, my_new_max);
            
            srv_enter();
            for (int p = 0; p < max_clients; p++) {
                if (g_conn.client_sockets[p] > 0 && 
                    g_conn.subscribers[p].type == SUB_TYPE_PEER && 
                    g_conn.subscribers[p].auth_state == AUTH_OK &&
                    g_conn.client_sockets[p] != sd) {
                    send_mgmt_command(p, nudge);
                }
            }
            srv_leave();
        }
    } else if (res == -1) {
        char *err = "Error: Stale alert (unlock_at time is too old)";
        enqueue_message(i, err, strlen(err));
    } else if (res == -2) {
        char *err = "Error: Replay attack detected (duplicate payload)";
        enqueue_message(i, err, strlen(err));
    } else if (res == -4) {
        char *err = "Error: Alert already exists (Duplicate ID)";
        enqueue_message(i, err, strlen(err));
    } else {
        char *err = "Error: Failed to add alert";
        enqueue_message(i, err, strlen(err));
    }

    free(pubkey_hash);
    free(rest);
}

/*
 * Handles the "LISTEN|" command logic
 */
static void process_listen(int i, char *buffer) {
    Subscriber *sub = sub_ctx(i);
    char *rest = strdup(buffer + 7);
    if (!rest) return;

    char *pubkey_hash_b64 = rest;
    char *mode_str = NULL;
    char *count_str = NULL;

    char *p1 = strchr(pubkey_hash_b64, '|');
    if (p1) {
        *p1 = '\0';
        mode_str = p1 + 1;
        char *p2 = strchr(mode_str, '|');
        if (p2) {
            *p2 = '\0';
            count_str = p2 + 1;
        }
    }

    int sub_mode = MODE_SINGLE;
    if (mode_str && strlen(mode_str) > 0) {
        trim_string(mode_str);
        char upper_mode[16];
        strncpy(upper_mode, mode_str, sizeof(upper_mode) - 1);
        upper_mode[sizeof(upper_mode) - 1] = '\0';
        for (char *p = upper_mode; *p; p++) *p = toupper(*p);
        if (strcmp(upper_mode, "LAST") == 0) sub_mode = MODE_LAST;
        else if (strcmp(upper_mode, "NEW") == 0) sub_mode = MODE_NEW;
    }

    int count = 1;
    if (count_str && strlen(count_str) > 0) {
        count = atoi(count_str);
        if (count <= 0) count = 1;
    }

    if (pubkey_hash_b64 && strlen(pubkey_hash_b64) > 0) {
        trim_string(pubkey_hash_b64);
        srv_enter();
        strncpy(g_conn.subscribers[i].pubkey_hash, pubkey_hash_b64, sizeof(sub->pubkey_hash) - 1);
        srv_leave();
        strncpy(sub->pubkey_hash, pubkey_hash_b64, sizeof(sub->pubkey_hash) - 1);
    } else {
        srv_enter(); g_conn.subscribers[i].pubkey_hash[0] = '\0'; srv_leave();
        sub->pubkey_hash[0] = '\0';
    }

    srv_enter(); g_conn.subscribers[i].mode = sub_mode; srv_leave();
    sub->mode = sub_mode;   /* shadow copy for the snapshot below */
    if (sub_mode != MODE_NEW) {
        storage_snapshot_for_sub(i, sub_mode, sub->pubkey_hash, count);
    }
    
    char sub_msg[256];
    snprintf(sub_msg, sizeof(sub_msg), "Subscribed to [%s] mode", 
             (sub->pubkey_hash[0] != '\0') ? sub->pubkey_hash : "ALL");
    enqueue_message(i, sub_msg, strlen(sub_msg));
    free(rest);
}

/*
 * Handles the legacy "SUBSCRIBE " command logic
 */
static void process_subscribe(int i, char *buffer) {
    Subscriber *sub = sub_ctx(i);
    char *rest = strdup(buffer + 10);
    if (!rest) return;

    /* Надежный парсинг полей mode|hash|count */
    char *mode_str = rest;
    char *pubkey_hash_b64 = NULL;
    char *count_str = NULL;

    char *first_delim = strchr(mode_str, '|');
    if (first_delim) {
        *first_delim = '\0';
        pubkey_hash_b64 = first_delim + 1;
        
        char *second_delim = strchr(pubkey_hash_b64, '|');
        if (second_delim) {
            *second_delim = '\0';
            count_str = second_delim + 1;
        }
    }

    if (!mode_str || strlen(mode_str) == 0) {
        enqueue_message(i, "Error: Missing mode in SUBSCRIBE", 31);
        free(rest);
        return;
    }

    int count = 0;
    if (count_str && strlen(count_str) > 0) {
        count = atoi(count_str);
    }

    trim_string(mode_str);
    int sub_mode = 0;
    char upper_mode[16];
    strncpy(upper_mode, mode_str, sizeof(upper_mode) - 1);
    upper_mode[sizeof(upper_mode) - 1] = '\0';
    for (char *p = upper_mode; *p; p++) *p = toupper(*p);

    if (strcmp(upper_mode, "LIVE") == 0) sub_mode = MODE_LIVE;
    else if (strcmp(upper_mode, "ALL") == 0) sub_mode = MODE_ALL;
    else if (strcmp(upper_mode, "LOCK") == 0) sub_mode = MODE_LOCK;
    else if (strcmp(upper_mode, "LAST") == 0) sub_mode = MODE_LAST;
    else if (strcmp(upper_mode, "NEW") == 0) sub_mode = MODE_NEW;
    else {
        enqueue_message(i, "Error: Unknown mode", 18);
        free(rest);
        return;
    }

    srv_enter(); g_conn.subscribers[i].mode = sub_mode; srv_leave();
    sub->mode = sub_mode;
    
    /* If the hash is empty (between ||), the subscription applies to all keys */
    if (pubkey_hash_b64 && strlen(pubkey_hash_b64) > 0) {
        trim_string(pubkey_hash_b64);
        srv_enter();
        strncpy(g_conn.subscribers[i].pubkey_hash, pubkey_hash_b64, sizeof(sub->pubkey_hash) - 1);
        srv_leave();
        strncpy(sub->pubkey_hash, pubkey_hash_b64, sizeof(sub->pubkey_hash) - 1);
    } else {
        srv_enter(); g_conn.subscribers[i].pubkey_hash[0] = '\0'; srv_leave();
        sub->pubkey_hash[0] = '\0';
    }

    if (sub_mode != MODE_NEW) {
        storage_snapshot_for_sub(i, sub_mode, sub->pubkey_hash, count);
    }
    
    enqueue_message(i, "Subscription updated", 20);
    free(rest);
}

/**
 * Processes the AUTH|psk handshake command.
 * Called when a remote entity (Client or Peer) attempts to join the Mesh.
 * Updated to trigger Hash Chain Sync immediately for Peers.
 */
static void process_auth(int i, char *buffer) {
    Subscriber *sub = sub_ctx(i);
    char *copy = strdup(buffer + 5); /* Skip "AUTH|" */
    if (!copy) return;

    /* Strict tokenization: all 4 fields must be present */
    char *psk             = strtok(copy, "|");
    char *max_alerts_str  = strtok(NULL, "|");
    char *max_ttl_str     = strtok(NULL, "|");
    char *port_str        = strtok(NULL, "|");

    /* 1. Protocol Integrity Check */
    if (!psk || !max_alerts_str || !max_ttl_str || !port_str) {
        log_event("WARN", sub->sock, sub->ip_address, sub->port, "Auth failed: Truncated handshake");
        cleanup_subscriber(i);
        free(copy);
        return;
    }

    int peer_max_alerts = atoi(max_alerts_str);
    int peer_max_ttl    = atoi(max_ttl_str);
    int peer_port       = atoi(port_str);

    /* 2. PSK Verification (Management Plane Security) */
    if (strcmp(psk, sync_psk) != 0) {
        log_event("ERROR", sub->sock, sub->ip_address, sub->port, "Auth failed: Invalid PSK");
        enqueue_message(i, "Error: Wrong PSK", 15);
        sub->close_after_send = true;
    } 
    /* 3. Cluster Consistency Check (Only for Peers) */
    else if (peer_max_alerts > 0 && peer_max_alerts != max_alerts) {
        log_event("ERROR", sub->sock, sub->ip_address, sub->port, 
                  "Cluster capacity mismatch! Peer: %d, Local: %d", peer_max_alerts, max_alerts);
        enqueue_message(i, "Error: max_alerts mismatch", 26);
        sub->close_after_send = true;
    } 
    else {
        /* Authentication Success Path */
        if (peer_max_alerts == 0) {
            /* Standard Binary Client: keep the real source port in logs,
             * the logical peer port is only meaningful for SUB_TYPE_PEER. */
            sub->type = SUB_TYPE_CLIENT;
        } else {
            /* Full Mesh Peer (Server) */
            sub->type = SUB_TYPE_PEER;
            
            /* Mandatory port sync for replication routing */
            if (peer_port > 0 && peer_port < 65535) {
                sub->port = peer_port;
                if (sub->node_ptr) {
                    sub->node_ptr->port = peer_port;
                }
            }
            mesh_note_ip(sub->node_ptr, sub->ip_address);

            if (peer_max_ttl != max_alert_ttl) {
                log_event("INFO", sub->sock, sub->ip_address, sub->port, 
                          "Policy Notice: Peer TTL (%d) differs from Local TTL (%d)", 
                          peer_max_ttl, max_alert_ttl);
            }
            /* Arm a one-shot chain sync for this socket; the maintenance
             * loop runs it outside of the handler. */
            sub->chain_sync_pending = true;
        }
        
        sub->auth_state = AUTH_OK;
        sub->close_after_send = false; /* клиент будет слать SEND на том же сокете */

        /* Direct contact proven: clear the bath for authenticated peers only */
        if (sub->type == SUB_TYPE_PEER) {
            mesh_mark_node_good(sub->ip_address);
        }
        
        /* Peer auth is a topology event (INFO); routine client AUTH happens
         * on every listener reconnect and stays at DEBUG. */
        if (sub->type == SUB_TYPE_PEER) {
            log_event("INFO", sub->sock, sub->ip_address, sub->port, "Auth OK [Mesh Peer]");
        } else {
            log_event("DEBUG", sub->sock, sub->ip_address, sub->port, "Auth OK [Binary Client]");
        }
        
        /* Symmetric strictly-formatted response */
        char resp[128];
        int r_len = snprintf(resp, sizeof(resp), "AUTH_SUCCESS|%d|%d", max_alerts, max_alert_ttl);
        enqueue_message(i, resp, (size_t)r_len);
    }

    free(copy);
}

/**
 * Handles the "REPL|" command for alert replication between peers.
 * 
 * ANTI-STORM LOGIC:
 * 1. Freshness Gate: Only gossip alerts created within the last 120 seconds.
 * 2. Append-Only Gossip: Only broadcast new alerts if they are at the tip of the chain.
 * 3. State-Change Revocation: Only broadcast revocations if the 'active' status actually changes.
 */
static void process_repl(int i, char *buffer) {
    struct timeval start_tv;
    gettimeofday(&start_tv, NULL);
    Subscriber *sub = sub_ctx(i);
    if (sub->auth_state != AUTH_OK) return;
    size_t repl_bytes = strlen(buffer);
    char *rest = strdup(buffer + 5);
    if (!rest) return;

    /* Tokenization */
    char *id_str            = strtok(rest, "|");
    char *create_str        = strtok(NULL, "|");
    char *unlock_str        = strtok(NULL, "|");
    char *expire_str        = strtok(NULL, "|");
    char *active_str        = strtok(NULL, "|");
    char *remote_prev_h_str = strtok(NULL, "|");
    char *remote_curr_h_str = strtok(NULL, "|");
    char *hash_b64          = strtok(NULL, "|");
    char *text_b64          = strtok(NULL, "|");
    char *key_b64           = strtok(NULL, "|");
    char *iv_b64            = strtok(NULL, "|");
    char *tag_b64           = strtok(NULL, "|");

    if (tag_b64 && remote_prev_h_str && remote_curr_h_str) {
        uint64_t original_id = strtoull(id_str, NULL, 10);
        uint64_t remote_prev_hash = strtoull(remote_prev_h_str, NULL, 10);
        uint64_t remote_curr_hash = strtoull(remote_curr_h_str, NULL, 10);
        time_t c_at = (time_t)atol(create_str);
        int incoming_active = atoi(active_str);

        size_t h_len;
        unsigned char *ph = base64_decode(hash_b64, &h_len);
        if (ph && h_len == PUBKEY_HASH_LEN) {
            
            int res = storage_add_alert(ph, atol(unlock_str), atol(expire_str), text_b64, key_b64, iv_b64, tag_b64, 
                                sub->sock, original_id, c_at, incoming_active, 
                                remote_prev_hash, remote_curr_hash);
            /* ====== ОБНОВЛЕНИЕ СКОРОСТИ МЕША ====== */
            /* Если алерт успешно принят (res >= 0), учитываем объем репликации.
             * admin_mesh с window_start сам замерит время окна. delta передаем 0.0 */
            if (res >= 0) {
                mesh_update_speed(sub->ip_address, repl_bytes, 0.0);
            }
            /* ====================================== */
            const Recipient *rec = storage_find_chain(ph);
            if (rec) {
                for (int j = 0; j < rec->count; j++) {
                    if (rec->alerts[j].id == original_id) {
                        Alert *a = &rec->alerts[j];
                        /* --- EVENT-SOURCING TOMBSTONE --- */
                        size_t dec_len;
                        unsigned char *plain_payload = base64_decode(text_b64, &dec_len);
                        if (plain_payload) {
                            if (dec_len > 10 && memcmp(plain_payload, "TOMBSTONE|", 10) == 0) {
                                /* Безопасное выделение с гарантированным нуль-терминатором */
                                char *t_copy = malloc(dec_len - 10 + 1);
                                if (t_copy) {
                                    memcpy(t_copy, plain_payload + 10, dec_len - 10);
                                    t_copy[dec_len - 10] = '\0';
                                    char *t_target_str = strtok(t_copy, "|");
                                    char *t_pub_b64    = strtok(NULL, "|");
                                    char *t_sig_b64    = strtok(NULL, "|");
                                    if (t_target_str && t_pub_b64 && t_sig_b64) {
                                        uint64_t victim_id = strtoull(t_target_str, NULL, 10);
                                        size_t t_pub_len;
                                        unsigned char *t_pub = base64_decode(t_pub_b64, &t_pub_len);
                                        if (t_pub && verify_id_signature(victim_id, t_pub, t_pub_len, t_sig_b64) == 0) {
                                            /* Подпись верна! Гасим жертву в локальной памяти и на диске */
                                            if (storage_revoke_victim(ph, victim_id)) {
                                                log_event("INFO", sub->sock, sub->ip_address, sub->port, 
                                                          "P2P: Alert %" PRIu64 " killed by tombstone %" PRIu64, 
                                                          victim_id, original_id);
                                                /* оповещаем клиентов */
                                                char notify_cmd[64];
                                                int n_len = snprintf(notify_cmd, sizeof(notify_cmd), "REVOKE|%" PRIu64, victim_id);
                                                for (int s = 0; s < max_clients; s++) {
                                                    if (g_conn.client_sockets[s] > 0 && g_conn.subscribers[s].type == SUB_TYPE_CLIENT) {
                                                        if (g_conn.subscribers[s].pubkey_hash[0] == '\0' || strcmp(g_conn.subscribers[s].pubkey_hash, hash_b64) == 0) {
                                                            enqueue_message(s, notify_cmd, (size_t)n_len);
                                                        }
                                                    }
                                                }
                                            }
                                        } else {
                                            log_event("WARN", sub->sock, sub->ip_address, sub->port,
                                                      "P2P: Tombstone signature check FAILED for victim %" PRIu64, victim_id);
                                        }
                                        if (t_pub) free(t_pub);
                                    }
                                    free(t_copy);
                                }
                            }
                            free(plain_payload);
                        }

                        if (res >= 0 && incoming_active) {
                            /*    Оповещаем локальных подписчиков (клиентов gorgona listen),
                             *    так как алерт успешно валидирован и добавлен в память */
                            notify_subscribers(ph, a);
                            time_t now = time(NULL);
                            /*    Защита от репликационного шторма (Gossip Freshness Gate):
                             *    Реплицируем дальше по P2P-сети ТОЛЬКО живые события, созданные
                             *    не более 120 секунд назад. Исторические алерты, приходящие 
                             *    пачками при начальной синхронизации ноды, имеют старый c_at 
                             *    и дальше бродкаститься не будут. */
                            bool is_fresh = (abs((int)(now - c_at)) < 120);
                            /*    я убрал проверку "bool is_append = (res == rec->count - 1)".
                             *    Причина: если в одну секунду приходит пачка из 2-3 алертов,
                             *    из-за миллисекундных таймстемпов Snowflake более ранний алерт 
                             *    может встать на позицию (count - 2) или (count - 3) в отсортированном 
                             *    массиве (backfill). Он обязан быть отреплицирован соседям, 
                             *    так как является абсолютно свежим (is_fresh == true). */
                            if (is_fresh) {
                                broadcast_replication(ph, a, sub->sock);
                            }
                        }
                        
                        if (res >= 0 || res == -4) {
                            if (!incoming_active && a->active) {
                                storage_revoke_victim(ph, original_id);
                                if (abs((int)(time(NULL) - c_at)) < 120) {
                                    broadcast_replication(ph, a, sub->sock);
                                }
                                char notify_cmd[64];
                                int n_len = snprintf(notify_cmd, sizeof(notify_cmd), "REVOKE|%" PRIu64, original_id);
                                for (int s = 0; s < max_clients; s++) {
                                    if (g_conn.client_sockets[s] > 0 && g_conn.subscribers[s].type == SUB_TYPE_CLIENT) {
                                        if (g_conn.subscribers[s].pubkey_hash[0] == '\0' || strcmp(g_conn.subscribers[s].pubkey_hash, hash_b64) == 0) {
                                            enqueue_message(s, notify_cmd, (size_t)n_len);
                                        }
                                    }
                                }
                            }
                        }
                        break;
                    }
                }
            }
            free(ph);
        }
    }
    free(rest);
}

/**
 * Handles the "SYNC|last_id" command.
 * Updated to transfer both active and inactive alerts to ensure MaxID consistency.
 */
static void process_sync(int i, char *buffer) {
    Subscriber *sub = sub_ctx(i);
    if (sub->auth_state != AUTH_OK) return;
    uint64_t last_id = strtoull(buffer + 5, NULL, 10);
    /* [FIX] Защита от дублирования SYNC-запросов (Anti-Flood) */
    if (!last_sync_id) {
        last_sync_id  = calloc(g_conn.capacity, sizeof(uint64_t));
        last_sync_time = calloc(g_conn.capacity, sizeof(time_t));
        if (!last_sync_id || !last_sync_time) { free(last_sync_id); last_sync_id = NULL; }
    }
    time_t now = time(NULL);
    if (last_sync_id && last_sync_id[i] == last_id && (now - last_sync_time[i]) < 5) {
        if (verbose) {
            log_event("DEBUG", sub->sock, sub->ip_address, sub->port,
                      "Ignoring duplicate SYNC for ID %" PRIu64 " (cooldown)", last_id);
        }
        return;
    }
    if (last_sync_id) {
        last_sync_id[i] = last_id;
        last_sync_time[i] = now;
    }
    int count = 0;
    for (int sh = 0; sh < g_num_shards; sh++) {
    shard_lock(sh);
    for (int r = 0; r < g_shards[sh].storage.recipient_count; r++) {
        StorageCtx *st = &g_shards[sh].storage;
        Recipient *rec = &st->recipients[r];
        for (int a = 0; a < rec->count; a++) {
            /* 
             * We send ALL alerts with ID > last_id, regardless of 'active' status.
             * This ensures the peer's MaxID moves forward even if messages were revoked.
             */
            if (rec->alerts[a].id > last_id) {
                send_alert_to_peer(i, rec->hash, &rec->alerts[a]);
                count++;
            }
        }
    }
    shard_unlock(sh);
    }
    log_event("INFO", sub->sock, sub->ip_address, sub->port, 
              "Sync completed: %d alerts transferred to peer (ID > %" PRIu64 ")", 
              count, last_id);
}

void send_mgmt_command(int sub_index, const char *cmd_plain) {
    uint8_t cipher[2048], iv[12], tag[16];
    int len = mesh_encrypt((uint8_t*)cmd_plain, strlen(cmd_plain), cipher, iv, tag);
    
    char *c_b64 = base64_encode(cipher, len);
    char *i_b64 = base64_encode(iv, 12);
    char *t_b64 = base64_encode(tag, 16);
    
    char frame[4096];
    int f_len = snprintf(frame, sizeof(frame), "MGMT|%s|%s|%s", i_b64, t_b64, c_b64);
    
    enqueue_message(sub_index, frame, f_len);
    
    free(c_b64); free(i_b64); free(t_b64);
}

/**
 * Handles decrypted Management Plane (Layer 2) frames.
 * Features: Silent Auto-discovery, Port Correction, and Continuous Anti-Entropy.
 */
static void process_mgmt_frame(int sub_index, char *frame) {
    Subscriber *sub = sub_ctx(sub_index);
    
    char *iv_b64 = strtok(frame, "|");
    char *tag_b64 = strtok(NULL, "|");
    char *payload_b64 = strtok(NULL, "|");
    
    if (!iv_b64 || !tag_b64 || !payload_b64) return;
    
    size_t iv_len, tag_len, p_len;
    uint8_t *iv = base64_decode(iv_b64, &iv_len);
    uint8_t *tag = base64_decode(tag_b64, &tag_len);
    uint8_t *payload = base64_decode(payload_b64, &p_len);
    
    int decrypted_len;
    uint8_t *plain = mesh_decrypt(payload, (int)p_len, iv, tag, &decrypted_len);
    
    if (plain) {
        char *plain_copy = strdup((char*)plain);
        if (!plain_copy) { free(plain); goto cleanup_dec; }

        char *cmd = strtok(plain_copy, "|");
        if (!cmd) { free(plain_copy); free(plain); goto cleanup_dec; }

        char *val1 = strtok(NULL, "|");
        char *val2 = strtok(NULL, "|");
        char *val3 = strtok(NULL, "|");

        int reported_port = 0;
        uint64_t remote_max_id = 0;

        /* [FIX] Правильное распределение полей для разных команд */
        if (strcmp(cmd, "PING") == 0 || strcmp(cmd, "PONG") == 0) {
            if (val2) reported_port = atoi(val2);    /* В PING/PONG порт во 2-м поле */
            if (val3) remote_max_id = strtoull(val3, NULL, 10);
        } 
        else if (strcmp(cmd, "PEX_LIST") == 0) {
            if (val1) reported_port = atoi(val1);    /* В PEX_LIST порт в 1-м поле */
        }
        else if (strcmp(cmd, "MAXID_NUDGE") == 0) {
            if (val1) remote_max_id = strtoull(val1, NULL, 10);
        }

        /* [ANTI-ENTROPY] */
        uint64_t my_max_id = get_max_alert_id();
        static time_t *last_sync_sent_time = NULL;
        if (!last_sync_sent_time)
            last_sync_sent_time = calloc(g_conn.capacity, sizeof(time_t));
        time_t now_ae = time(NULL);
        
        /* Отправляем SYNC не чаще одного раза в 2 секунды на одного пира */
        if (remote_max_id > my_max_id && (!last_sync_sent_time || (now_ae - last_sync_sent_time[sub_index]) > 2)) {
            char sync_req[64];
            snprintf(sync_req, sizeof(sync_req), "SYNC|%" PRIu64, my_max_id);
            enqueue_message(sub_index, sync_req, strlen(sync_req));
            if (last_sync_sent_time) last_sync_sent_time[sub_index] = now_ae;
        }

        /* [MESH TOPOLOGY UPDATE]
         * cluster_nodes and subscriber bindings are conn-lock domain. */
        srv_enter();
        bool exists = false;
        /* Let's use smart search with merging */
        MeshNode *target = mesh_find_and_merge(sub->ip_address);
        if (target) {
            exists = true;
            if (reported_port > 0 && reported_port < 65535) {
                target->port = reported_port;
                srv_enter(); g_conn.subscribers[sub_index].port = reported_port; srv_leave();
                sub->port = reported_port; 
            }
            target->last_seen = time(NULL);
            target->status = PEER_STATUS_AUTHENTICATED;
            mesh_mark_node_good(sub->ip_address);  /* own MGMT frame clears the bath */
            sub->node_ptr = target;
        }

        /* If the node doesn't exist, create it */
        if (!exists && cluster_node_count < CLUSTER_MAX_NODES) {
            MeshNode *n = &cluster_nodes[cluster_node_count++];
            memset(n, 0, sizeof(MeshNode));
            strncpy(n->addr, sub->ip_address, sizeof(n->addr) - 1);
            n->port = (reported_port > 0) ? reported_port : sub->port;
            mesh_resolve_node(n);
            n->status = PEER_STATUS_AUTHENTICATED;
            n->last_seen = time(NULL);
            sub->node_ptr = n;
        }

        /* Highest id the peer claims to hold: feeds the per-node replication
         * lag in the status report. Written under SRV; handlers see a shadow. */
        if (remote_max_id > g_conn.subscribers[sub_index].peer_max_id)
            g_conn.subscribers[sub_index].peer_max_id = remote_max_id;

        /* [DISPATCH COMMANDS] */
        if (strcmp(cmd, "PING") == 0) {
            char pong[128]; extern int port;
            snprintf(pong, sizeof(pong), "PONG|%s|%d|%" PRIu64, val1 ? val1 : "0", port, my_max_id);
            send_mgmt_command(sub_index, pong);
        }
        else if (strcmp(cmd, "PONG") == 0 && val1) {
            struct timeval now_tv; gettimeofday(&now_tv, NULL);
            uint64_t now_ms = (uint64_t)now_tv.tv_sec * 1000 + (now_tv.tv_usec / 1000);
            mesh_update_rtt(sub->ip_address, (double)(now_ms - strtoull(val1, NULL, 10)));
        }
        else if (strcmp(cmd, "PEX_LIST") == 0) {
            /* Передаем только часть со списком IP:PORT */
            /* Т.к. мы уже сделали strtok для cmd и val1, нужно найти начало списка */
            char *list_ptr = (char*)plain + strlen(cmd) + 1;
            if (val1) list_ptr += strlen(val1) + 1;
            mesh_discover_nodes(list_ptr, sub->ip_address);
        }

        srv_leave();   /* end of mesh topology / dispatch region */
        free(plain_copy);
        free(plain);
    }

cleanup_dec:
    if (iv) free(iv);
    if (tag) free(tag);
    if (payload) free(payload);
}

/**
 * Processing the initial cancellation request from the client.
 * EVENT-SOURCING: Creates a new Tombstone Alert in the chain.
 */
static void process_revoke(int i, char *buffer) {
    Subscriber *sub = sub_ctx(i);
    char *rest = strdup(buffer + 7);
    if (!rest) return;
    char *id_str     = strtok(rest, "|");
    char *hash_b64   = strtok(NULL, "|");
    char *pubkey_b64 = strtok(NULL, "|");
    char *sig_b64    = strtok(NULL, "|");
    if (!id_str || !hash_b64 || !pubkey_b64 || !sig_b64) {
        enqueue_message(i, "Error: Incomplete REVOKE data", 28);
        free(rest); return;
    }
    uint64_t target_id = strtoull(id_str, NULL, 10);
    size_t pub_len;
    unsigned char *pub_raw = base64_decode(pubkey_b64, &pub_len);
    if (!pub_raw) {
        enqueue_message(i, "Error: Invalid PubKey encoding", 28);
        free(rest); return;
    }
    /* 1. Проверяем соответствие публичного ключа и хэша получателя */
    unsigned char calculated_hash[PUBKEY_HASH_LEN];
    compute_raw_pubkey_hash(pub_raw, pub_len, calculated_hash);
    char *calc_hash_b64 = base64_encode(calculated_hash, PUBKEY_HASH_LEN);
    if (strcmp(calc_hash_b64, hash_b64) != 0) {
        enqueue_message(i, "Error: Key ownership mismatch", 28);
        free(pub_raw); free(calc_hash_b64); free(rest); return;
    }
    /* 2. Криптографическая проверка: действительно ли владелец подписал удаление */
    if (verify_id_signature(target_id, pub_raw, pub_len, sig_b64) != 0) {
        enqueue_message(i, "Error: Invalid signature", 23);
        free(pub_raw); free(calc_hash_b64); free(rest); return;
    }
    const Recipient *rec = storage_find_chain(calculated_hash);
    if (!rec) {
        enqueue_message(i, "Error: Alert history not found", 30);
        free(pub_raw); free(calc_hash_b64); free(rest); return;
    }
    /* 3. Гасим целевой алерт локально (если он есть в памяти) */
    storage_revoke_victim(calculated_hash, target_id);
    /* 4. EVENT-SOURCING: Упаковываем открытое доказательство отзыва в полезную нагрузку Tombstone */
    char tombstone_payload[2048]; 
    snprintf(tombstone_payload, sizeof(tombstone_payload), "TOMBSTONE|%" PRIu64 "|%s|%s", 
             target_id, pubkey_b64, sig_b64);
    char *b64_text = base64_encode((unsigned char*)tombstone_payload, strlen(tombstone_payload));
    char *dummy_key = base64_encode((unsigned char*)"TOMBSTONE_KEY", 13);
    char *dummy_iv  = base64_encode((unsigned char*)"000000000000", 12);
    char *dummy_tag = base64_encode((unsigned char*)"0000000000000000", 16);
    uint64_t tombstone_id = generate_snowflake_id();
    // time_t now = time(NULL);
    time_t logical_now = get_cluster_logical_time();
    /* 5. Вставляем Tombstone в САМЫЙ ХВОСТ ЦЕПИ как новое событие!
     * Это меняет last_hash и гарантирует синхронизацию даже после выхода из офлайна */
    int res = storage_add_alert(calculated_hash, logical_now, logical_now + max_alert_ttl, 
                        b64_text, dummy_key, dummy_iv, dummy_tag,
                        sub->sock, tombstone_id, logical_now, 1, 0, 0);
    if (res >= 0 && res < rec->count) {
        Alert *tomb_alert = &rec->alerts[res];
        /* Рассылаем Tombstone пирам (если в онлайне) */
        broadcast_replication(calculated_hash, tomb_alert, sub->sock);
        /* Локальный пуш клиентам (gorgona listen) */
        char notify_cmd[64];
        int n_len = snprintf(notify_cmd, sizeof(notify_cmd), "REVOKE|%" PRIu64, target_id);
        for (int s = 0; s < max_clients; s++) {
            if (g_conn.client_sockets[s] > 0 && g_conn.subscribers[s].type == SUB_TYPE_CLIENT) {
                if (g_conn.subscribers[s].pubkey_hash[0] == '\0' || strcmp(g_conn.subscribers[s].pubkey_hash, hash_b64) == 0) {
                    enqueue_message(s, notify_cmd, (size_t)n_len);
                }
            }
        }
    }
    enqueue_message(i, "OK: Alert revoked (tombstone appended)", 38);
    log_event("INFO", sub->sock, sub->ip_address, sub->port, 
              "Tombstone %" PRIu64 " appended for target ID %" PRIu64, tombstone_id, target_id);
    free(b64_text); free(dummy_key); free(dummy_iv); free(dummy_tag);
    free(pub_raw); free(calc_hash_b64); free(rest);
}

/**
 * Processes incoming SYNC_CHAIN command.
 * Analyzes the Tip of the remote chain.
 *
 * Smart count-mismatch logic:
 * - First time (or after cooldown) any difference (diff >= 1) triggers a sample.
 * - While in cooldown — uses dynamic threshold (5–30) to avoid storms.
 */
static void process_sync_chain(int i, char *buffer) {
    Subscriber *sub = sub_ctx(i);
    char *rest = strdup(buffer + 11);
    if (!rest) return;
    char *hash_b64   = strtok(rest, "|");
    char *id_str     = strtok(NULL, "|");
    char *hash_str   = strtok(NULL, "|");
    char *count_str  = strtok(NULL, "|");   /* optional, sent by modern peers */
    if (!hash_b64 || !id_str || !hash_str) {
        free(rest);
        return;
    }
    size_t hlen;
    unsigned char *raw_hash = base64_decode(hash_b64, &hlen);
    if (!raw_hash) {
        free(rest);
        return;
    }
    uint64_t remote_last_id   = strtoull(id_str, NULL, 10);
    uint64_t remote_last_hash = strtoull(hash_str, NULL, 10);
    int remote_count = (count_str) ? atoi(count_str) : -1;
    storage_chain_ensure_fresh(raw_hash);
    const Recipient *rec = storage_find_chain(raw_hash);
    if (rec && rec->count > 0) {
        Alert *my_last = &rec->alerts[rec->count - 1];
        /* 1. Tip matches */
        if (my_last->id == remote_last_id && my_last->curr_hash == remote_last_hash) {
            /* Даже при одинаковом tip — если count сильно отличается,
             * в середине цепочки есть дыры (после старого truncate или разного vacuum). Запрашиваем sample. */
            bool count_mismatch = false;
            if (remote_count >= 0) {
                int diff = abs(rec->count - remote_count);
                /* Статический кэш на 64 ключа: когда последний раз делали sample из-за count */
                static time_t last_count_check[64] = {0};
                static unsigned char last_count_hashes[64][PUBKEY_HASH_LEN];
                static int count_check_idx = 0;
                time_t now = time(NULL);
                bool recently_checked = false;
                int slot = -1;
                for (int k = 0; k < 64; k++) {
                    if (memcmp(last_count_hashes[k], raw_hash, PUBKEY_HASH_LEN) == 0) {
                        slot = k;
                        if (now - last_count_check[k] < 75) {   // 75 сек cooldown
                            recently_checked = true;
                        }
                        break;
                    }
                }
                if (!recently_checked) {
                    /* Первый раз (или cooldown прошёл) — реагируем даже на diff == 1 */
                    if (diff >= 1) {
                        count_mismatch = true;
                        /* Запоминаем, что только что проверили этот ключ */
                        if (slot == -1) {
                            slot = count_check_idx;
                            count_check_idx = (count_check_idx + 1) % 64;
                            memcpy(last_count_hashes[slot], raw_hash, PUBKEY_HASH_LEN);
                        }
                        last_count_check[slot] = now;
                    }
                } else {
                    /* Уже недавно проверяли — используем обычный динамический порог */
                    int threshold = rec->count / 20;      // 5 %
                    if (threshold < 5)  threshold = 5;
                    if (threshold > 30) threshold = 30;
                    if (diff > threshold) {
                        count_mismatch = true;
                        /* Обновляем время, чтобы не дёргать слишком часто */
                        if (slot != -1) last_count_check[slot] = now;
                    }
                }
            }
            if (!count_mismatch) {
                /* Полное совпадение — считаем синхронным */
                chain_sync_done_peer(i);
                free(raw_hash);
                free(rest);
                return;
            }
            /* count сильно отличается → копаем глубже */
            if (verbose) {
                log_event("DEBUG", sub->sock, sub->ip_address, sub->port,
                          "Chain tip matches for %s but count differs "
                          "(local=%d remote=%d). Requesting sample to heal gap.",
                          hash_b64, rec->count, remote_count);
            }
            char req[512];
            snprintf(req, sizeof(req), "GET_CHAIN_SAMPLE|%s|0|40", hash_b64);
            enqueue_message(i, req, strlen(req));
            free(raw_hash);
            free(rest);
            return;
        }
        /* 2. Мы впереди — досылаем пиру недостающие свежие алерты */
        if (my_last->id > remote_last_id) {
            int sent_gap = 0;
            for (int j = 0; j < rec->count; j++) {
                if (rec->alerts[j].id > remote_last_id && rec->alerts[j].active) {
                    send_alert_to_peer(i, rec->hash, &rec->alerts[j]);
                    sent_gap++;
                }
            }
            if (sent_gap > 0) {
                chain_sync_done_peer(i);
                free(raw_hash);
                free(rest);
                return;
            }
        }
        /* 3. Верхушки разные — ищем общего предка через сэмплы */
        char req[512];
        snprintf(req, sizeof(req), "GET_CHAIN_SAMPLE|%s|0|40", hash_b64);
        enqueue_message(i, req, strlen(req));
        if (verbose) {
            log_event("DEBUG", sub->sock, sub->ip_address, sub->port,
                      "Chain divergence for %s. Local tip: 0x%" PRIx64
                      ", Remote tip: 0x%" PRIx64 ". Requesting sample...",
                      hash_b64, my_last->curr_hash, remote_last_hash);
        }
    } else {
        /* Cold start */
        static time_t last_empty_sync[64] = {0};
        static unsigned char last_empty_hashes[64][PUBKEY_HASH_LEN];
        static int empty_sync_idx = 0;
        time_t now = time(NULL);
        bool allowed = true;
        for (int k = 0; k < 64; k++) {
            if (memcmp(last_empty_hashes[k], raw_hash, PUBKEY_HASH_LEN) == 0) {
                if (now - last_empty_sync[k] < 20) allowed = false;
                break;
            }
        }
        if (allowed) {
            memcpy(last_empty_hashes[empty_sync_idx], raw_hash, PUBKEY_HASH_LEN);
            last_empty_sync[empty_sync_idx] = now;
            empty_sync_idx = (empty_sync_idx + 1) % 64;
            char heal_cmd[512];
            int h_len = snprintf(heal_cmd, sizeof(heal_cmd), "SYNC_REC|%s", hash_b64);
            enqueue_message(i, heal_cmd, (size_t)h_len);
        }
    }
    free(raw_hash);
    free(rest);
}

/**
 * THE DISPATCHER
 * Routes received messages to appropriate command handlers.
 * FIXED: Combined all conditions into a single if-else-if chain.
 */
void handle_command(int sub_index, char *buffer) {
    Subscriber *sub = sub_ctx(sub_index);

    /* 0. MGMT DISPATCHER (Layer 2 High Priority) */
    if (strncmp(buffer, "MGMT|", 5) == 0) {
        process_mgmt_frame(sub_index, buffer + 5);
        return;
    }

    /* 1. PEER RESPONSES */
    if (strncmp(buffer, "AUTH_SUCCESS|", 13) == 0) {
        int peer_max = atoi(buffer + 13);
        if (peer_max != max_alerts) {
            log_event("ERROR", sub->sock, sub->ip_address, sub->port, "Cluster capacity mismatch!");
            request_close(sub_index);
            return;
        }
        log_event("INFO", sub->sock, sub->ip_address, sub->port, "Remote peer confirmed auth");
        srv_enter();
        g_conn.subscribers[sub_index].auth_state = AUTH_OK;
        sub->auth_state = AUTH_OK;
        /* Let's use smart search with merging */
        MeshNode *best = mesh_find_and_merge(sub->ip_address);
        if (best) {
            best->status = PEER_STATUS_AUTHENTICATED;
            best->last_seen = time(NULL);
            mesh_mark_node_good(sub->ip_address);
            g_conn.subscribers[sub_index].node_ptr = best;
            sub->node_ptr = best;
        }
        g_conn.subscribers[sub_index].chain_sync_pending = true;
        srv_leave();
        return;
    }
    
    if (strcmp(buffer, "AUTH_FAILED") == 0) {
        log_event("ERROR", sub->sock, sub->ip_address, sub->port, "Remote peer rejected PSK!");
        request_close(sub_index);
        return;
    }

    if (strncmp(buffer, "Error:", 6) == 0) {
        log_event("WARN", sub->sock, sub->ip_address, sub->port, "Peer returned: %s", buffer);
        return; 
    }

    if (strncmp(buffer, "Alert added successfully", 24) == 0 || 
        strncmp(buffer, "Subscribed to", 13) == 0 ||
        strncmp(buffer, "Subscription updated", 20) == 0) {
        return;
    }

    /* 2. INBOUND COMMANDS - Consolidated Chain */
    if (verbose) {
        log_event("DEBUG", sub->sock, sub->ip_address, sub->port, "Processing command: %.32s...", buffer);
    }

    if (strncmp(buffer, "SYNC_CHAIN|", 11) == 0) {
        process_sync_chain(sub_index, buffer);
    }
    else if (strncmp(buffer, "GET_CHAIN_SAMPLE|", 17) == 0) {
        process_get_chain_sample(sub_index, buffer);
    }
    else if (strncmp(buffer, "CHAIN_SAMPLE|", 13) == 0) {
        process_chain_sample(sub_index, buffer);
    }
    else if (strncmp(buffer, "SYNC_RANGE|", 11) == 0) {
        process_sync_range(sub_index, buffer);
    }
    else if (strncmp(buffer, "SYNC_REC|", 9) == 0) {
        process_sync_rec(sub_index, buffer);
    }
    else if (strncmp(buffer, "SYNC|", 5) == 0) {
        process_sync(sub_index, buffer);
    }
    else if (strncmp(buffer, "REPL|", 5) == 0) {
        process_repl(sub_index, buffer);
    }
    else if (strncmp(buffer, "AUTH|", 5) == 0) {
        process_auth(sub_index, buffer);
        if (sub->auth_state == AUTH_OK && sub->type == SUB_TYPE_PEER) {
            srv_enter();
            for (int n = 0; n < cluster_node_count; n++) {
                if (mesh_addr_compare(&cluster_nodes[n], sub->ip_address)) {
                    cluster_nodes[n].status = PEER_STATUS_AUTHENTICATED;
                    sub->node_ptr = &cluster_nodes[n];
                    break;
                }
            }
            srv_leave();
        }
    }
    else if (strncmp(buffer, "SEND|", 5) == 0) {
        process_send(sub_index, buffer);
    } 
    else if (strncmp(buffer, "REVOKE|", 7) == 0) { 
        process_revoke(sub_index, buffer);
    }
    else if (strncmp(buffer, "LISTEN|", 7) == 0) {
        process_listen(sub_index, buffer);
    } 
    else if (strncmp(buffer, "SUBSCRIBE ", 10) == 0) {
        process_subscribe(sub_index, buffer);
    } 
    else {
        /* Protocol Violation */
        char *error_msg = "Error: Unknown command";
        enqueue_message(sub_index, error_msg, strlen(error_msg));
        log_event("WARN", sub->sock, sub->ip_address, sub->port, "Unknown command: %.64s", buffer);
    }
}


