/* 
 * admin_mesh.c - Synchronized Progressive Layer 2
 * BSD 3-Clause License
 * Copyright (c) 2025, Alexander Shcheglov
 */
#define _GNU_SOURCE
#define MAX_CACHE_PEERS 10
/* Кольцевой буфер событий для расчёта скорости (time-windowed) */
#define SPEED_WINDOW_SEC     60     /* Окно усреднения: 60 секунд */
#define SPEED_EVENTS_MAX     256    /* Максимум событий в буфере на ноду */
#include "admin_mesh.h"

/* Conn-lock perimeter for mesh tables; the client build is single-threaded */
#ifdef GORGONA_CLIENT
    #define MESH_SRV_ENTER() ((void)0)
    #define MESH_SRV_LEAVE() ((void)0)
#else
    void srv_enter(void);
    void srv_leave(void);
    #define MESH_SRV_ENTER() srv_enter()
    #define MESH_SRV_LEAVE() srv_leave()
#endif
#include "common.h" 
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netdb.h>

static uint8_t mgmt_key[MGMT_K_LEN];
MeshNode cluster_nodes[MAX_PEERS * 4];
int cluster_node_count = 0;
bool mesh_force_save = false; 

typedef struct {
    uint64_t timestamps[SPEED_EVENTS_MAX];
    uint64_t bytes[SPEED_EVENTS_MAX];
    int head;
    int count;
    double last_reported_speed;  /* Для деградации при простое */
    uint64_t last_update_time;
} SpeedTracker;

/* Статический трекер на каждую ноду (по индексу в cluster_nodes) */
static SpeedTracker speed_trackers[CLUSTER_MAX_NODES];
static bool trackers_initialized = false;

/* Backoff for failed lookups of the same name: 10s, 20s, 40s ... capped.
 * A dead name must not cost a full resolver timeout on every pass. */
#define RESOLVE_BACKOFF_BASE 10
#define RESOLVE_BACKOFF_MAX 300

/**
 * Вспомогательная функция для обновления кэша IP узла.
 * Вызывается при добавлении узла или периодически.
 *
 * БЛОКИРУЮЩАЯ: getaddrinfo() может встать на секунды-минуты (resolver
 * таймауты), поэтому вызывать её можно только из maintenance/connect путей,
 * но не из разбора входящих кадров. Для непроверяемых имён работает
 * экспоненциальный бэкофф (см. last_resolve_try / resolve_fails).
 */
void mesh_resolve_node(MeshNode *n) {
    if (!n || n->addr[0] == '\0') return;

    /* [FIX] inet_pton ОБЯЗАТЕЛЬНО требует буфер для записи результата */
    struct in_addr tmp_addr;
    if (inet_pton(AF_INET, n->addr, &tmp_addr) == 1) {
        /* Если это IP, просто копируем его в кэш и выходим */
        strncpy(n->resolved_ip, n->addr, sizeof(n->resolved_ip) - 1);
        n->last_resolve_try = 0;
        n->resolve_fails = 0;
        return;
    }

    /* Already resolved and fresh enough for our purposes: keep the cache. */
    if (n->resolved_ip[0] != '\0') return;

    /* Negative cache: skip the lookup while the backoff window is open. */
    if (n->resolve_fails > 0 && n->last_resolve_try != 0) {
        int shift = n->resolve_fails - 1;
        if (shift > 5) shift = 5;   /* 10,20,40,80,160,320 -> capped below */
        int window = RESOLVE_BACKOFF_BASE << shift;
        if (window > RESOLVE_BACKOFF_MAX) window = RESOLVE_BACKOFF_MAX;
        if (time(NULL) - n->last_resolve_try < window) return;
    }

    n->last_resolve_try = time(NULL);

    /* Если это не IP, значит это FQDN (DNS имя) — идем в getaddrinfo */
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(n->addr, NULL, &hints, &res) == 0) {
        if (res && res->ai_addr) {
            getnameinfo(res->ai_addr, res->ai_addrlen, n->resolved_ip, 
                        sizeof(n->resolved_ip), NULL, 0, NI_NUMERICHOST);
        }
        freeaddrinfo(res);
    }

    if (n->resolved_ip[0] == '\0') {
        n->resolve_fails++;
    } else {
        n->resolve_fails = 0;
    }
}

/**
 * Теперь это МГНОВЕННАЯ функция без сетевых запросов.
 */
bool mesh_addr_compare(MeshNode *n, const char *phys_ip) {
    if (!n || !phys_ip) return false;
    /* 1. Сравнение с логическим адресом */
    if (strcmp(n->addr, phys_ip) == 0) return true;
    /* 2. Сравнение с закэшированным IP */
    if (n->resolved_ip[0] != '\0' && strcmp(n->resolved_ip, phys_ip) == 0) return true;
    return false;
}

void mesh_init(const char *psk) {
    SHA256((const unsigned char*)psk, strlen(psk), mgmt_key);
    /* Резолвим все статические ноды из конфига при старте */
    for (int i = 0; i < cluster_node_count; i++) {
        mesh_resolve_node(&cluster_nodes[i]);
    }
    log_event(MESH_LOG_LEVEL, -1, NULL, 0, "Layer 2 Mesh: Init successful");
}

void mesh_get_hmac(const uint8_t *nonce, uint8_t *out_hmac) {
    unsigned int len;
    HMAC(EVP_sha256(), mgmt_key, MGMT_K_LEN, nonce, CHALLENGE_LEN, out_hmac, &len);
}

static void init_speed_trackers(void);

void mesh_recalculate_scores() {
    time_t now = time(NULL);
    extern int sync_interval;
    static time_t last_dns_retry = 0;

    /* Decay the stored speed metric itself (stepwise from the last decay),
     * so status Spd tells the truth for nodes silent for hours */
    init_speed_trackers();
    for (int i = 0; i < cluster_node_count && i < CLUSTER_MAX_NODES; i++) {
        SpeedTracker *t = &speed_trackers[i];
        if (t->last_update_time == 0) continue;
        uint64_t idle_sec = (uint64_t)now - t->last_update_time;
        if (idle_sec > 5) {
            double decayed = t->last_reported_speed * pow(0.5, (double)idle_sec / 10.0);
            t->last_reported_speed = decayed;
            cluster_nodes[i].metrics.rolling_avg_speed = decayed;
            t->last_update_time = (uint64_t)now;
        }
    }
    bool should_retry_dns = (now - last_dns_retry > 10);
    /* One blocking lookup per pass: this runs from the conn thread main loop
     * (try_connect_peers) and from mesh_get_best_peer_ip(), so a whole table
     * of dead names must not stall it for count * resolver_timeout. */
    bool dns_budget_left = should_retry_dns;
    for (int i = 0; i < cluster_node_count; i++) {
        MeshNode *n = &cluster_nodes[i];
        /* Lazy DNS resolution */
        if (n->resolved_ip[0] == '\0' || n->status == PEER_STATUS_OFFLINE) {
            if (dns_budget_left) {
                mesh_resolve_node(n);
                if (n->last_resolve_try == now) dns_budget_left = false;
                /* A name that turned out to be us is not a peer. */
                if (n->resolved_ip[0] != '\0' && is_local_ip(n->resolved_ip)) {
                    n->status = PEER_STATUS_BANNED;
                }
            }
        }
        /* If the node is offline or stale */
        if (n->status == PEER_STATUS_OFFLINE || (now - n->last_seen > sync_interval * 2)) {
            if (n->is_seed) {
                n->metrics.gorgona_score = 0.01;
            } else {
                n->metrics.gorgona_score = 0.0;
            }
            continue;
        }
        /* Normal scoring for alive nodes */
        double effective_speed = n->metrics.rolling_avg_speed;
        time_t idle_time = now - n->metrics.last_success;
        if (idle_time > 30) {
            effective_speed *= exp(-(double)(idle_time - 30) / 60.0);
        }
        double s_score = effective_speed / (10.0 * 1024.0 * 1024.0);
        if (s_score > 1.0) s_score = 1.0;
        double l_score = 0.0;
        if (n->metrics.last_rtt > 0.1) {
            l_score = exp(-n->metrics.last_rtt / 100.0);
        }
        double seed_bonus = n->is_seed ? 0.7 : 0.0;
        n->metrics.gorgona_score = (s_score * WEIGHT_SPEED) + (l_score * WEIGHT_LATENCY) + seed_bonus;
    }
    if (should_retry_dns) last_dns_retry = now;
}

/* Cached-lookup helper for the hot paths: never calls the resolver, only
 * uses what mesh_resolve_node() has already put in the table. Returns a
 * numeric IP string for addr (or an equivalent known entry), NULL if the
 * name is not resolved yet. */
static const char *mesh_cached_ip_for_addr(const MeshNode *tbl, int count, const char *addr) {
    struct in_addr tmp;
    if (!addr || addr[0] == '\0') return NULL;
    if (inet_pton(AF_INET, addr, &tmp) == 1) return addr;
    for (int i = 0; i < count; i++) {
        if (strcmp(tbl[i].addr, addr) != 0) continue;
        if (tbl[i].resolved_ip[0] != '\0') return tbl[i].resolved_ip;
        return NULL;
    }
    return NULL;
}

static void init_speed_trackers(void) {
    if (trackers_initialized) return;
    memset(speed_trackers, 0, sizeof(speed_trackers));
    trackers_initialized = true;
}

/* Находит индекс ноды по IP для привязки трекера */
static int find_node_index_by_ip(const char *ip) {
    for (int i = 0; i < cluster_node_count; i++) {
        if (mesh_addr_compare(&cluster_nodes[i], ip)) {
            return i;
        }
    }
    return -1;
}

/**
 * Updates the rolling average speed for a peer using a TIME-WINDOWED approach.
 * 
 * Unlike naive EMA (which is event-driven and distorts during bursts/idle),
 * this method maintains a ring buffer of (timestamp, bytes) events and
 * calculates speed as: sum(bytes_in_window) / window_duration.
 * 
 * This gives accurate bytes/second regardless of event frequency.
 * 
 * @param ip      Peer IP address
 * @param bytes   Number of bytes transferred in this event
 * @param delta   Unused (kept for API compatibility)
 */
void mesh_update_speed(const char *ip, size_t bytes, double delta) {
    (void)delta;
    init_speed_trackers();
    
    MESH_SRV_ENTER();
    int node_idx = find_node_index_by_ip(ip);
    if (node_idx < 0 || node_idx >= CLUSTER_MAX_NODES) { MESH_SRV_LEAVE(); return; }
    
    SpeedTracker *t = &speed_trackers[node_idx];
    uint64_t now_sec = (uint64_t)time(NULL);
    
    /* 1. Add new event to ring buffer */
    t->timestamps[t->head] = now_sec;
    t->bytes[t->head] = (uint64_t)bytes;
    t->head = (t->head + 1) % SPEED_EVENTS_MAX;
    if (t->count < SPEED_EVENTS_MAX) t->count++;
    t->last_update_time = now_sec;
    
    /* 2. Calculate speed over the time window */
    uint64_t window_start = (now_sec > SPEED_WINDOW_SEC) ? (now_sec - SPEED_WINDOW_SEC) : 0;
    uint64_t total_bytes = 0;
    uint64_t oldest_in_window = now_sec;
    uint64_t newest_in_window = 0;
    int events_in_window = 0;
    
    for (int i = 0; i < t->count; i++) {
        uint64_t ts = t->timestamps[i];
        if (ts >= window_start && ts <= now_sec) {
            total_bytes += t->bytes[i];
            if (ts < oldest_in_window) oldest_in_window = ts;
            if (ts > newest_in_window) newest_in_window = ts;
            events_in_window++;
        }
    }
    
    /* 3. Compute bytes/second */
    double speed_bps = 0.0;
    if (events_in_window > 0 && newest_in_window > oldest_in_window) {
        double duration_sec = (double)(newest_in_window - oldest_in_window);
        if (duration_sec > 0.0) {
            speed_bps = (double)total_bytes / duration_sec;
        }
    } else if (events_in_window == 1) {
        /* Single event: assume it happened within 1 second */
        speed_bps = (double)total_bytes;
    }
    
    /* 4. Idle degradation: if no data for a while, decay speed toward 0 */
    uint64_t idle_sec = now_sec - t->last_update_time;
    if (idle_sec > 5) {
        /* Exponential decay: halve speed every 10 seconds of idle */
        double decay = pow(0.5, (double)idle_sec / 10.0);
        speed_bps = t->last_reported_speed * decay;
    }
    
    /* 5. Smooth with EMA (alpha=0.3) to avoid jitter */
    double alpha = 0.3;
    double smoothed = (alpha * speed_bps) + ((1.0 - alpha) * t->last_reported_speed);
    t->last_reported_speed = smoothed;
    
    /* 6. Write to MeshNode metrics */
    cluster_nodes[node_idx].metrics.rolling_avg_speed = smoothed;
    MESH_SRV_LEAVE();
}

void mesh_update_rtt(const char *ip, double rtt_ms) {
    MESH_SRV_ENTER();
    for (int i = 0; i < cluster_node_count; i++) {
        if (mesh_addr_compare(&cluster_nodes[i], ip)) {
            cluster_nodes[i].metrics.last_rtt = rtt_ms;
            cluster_nodes[i].last_seen = time(NULL);
            cluster_nodes[i].metrics.last_success = time(NULL);
            cluster_nodes[i].metrics.fail_count = 0;
            cluster_nodes[i].status = PEER_STATUS_AUTHENTICATED;
        }
    }
    MESH_SRV_LEAVE();
}

void mesh_run_garbage_collector() {
    time_t now = time(NULL);
    extern int sync_interval;
    mesh_recalculate_scores();
    /* Remove duplicate entries (same addr:port) */
    for (int i = 0; i < cluster_node_count; i++) {
        for (int j = i + 1; j < cluster_node_count; j++) {
            if (cluster_nodes[i].port == cluster_nodes[j].port && 
                strcmp(cluster_nodes[i].addr, cluster_nodes[j].addr) == 0) {
                log_event(MESH_LOG_LEVEL, -1, cluster_nodes[i].addr, cluster_nodes[i].port,
                          "Layer 2 GC: Removing duplicate entry %d", j);
                if (j < cluster_node_count - 1) {
                    memcpy(&cluster_nodes[j], &cluster_nodes[cluster_node_count - 1], sizeof(MeshNode));
                }
                cluster_node_count--;
                j--; 
            }
        }
    }
    for (int i = 0; i < cluster_node_count; ) {
        MeshNode *n = &cluster_nodes[i];
        bool evict = false;
        /* SEED nodes have COMPLETE IMMUNITY — never evict */
        if (n->is_seed) {
            /* Just reset score if offline, but KEEP the entry and its bath */
            if (now - n->last_seen > sync_interval * 3) {
                n->status = PEER_STATUS_OFFLINE;
                n->metrics.gorgona_score = 0.01;  /* Keep minimal score */
                long age = (long)(now - n->last_seen);
                if (age > 86400 && (age % 3600) < sync_interval) {
                    log_event("WARN", -1, n->addr, n->port,
                              "L2 Mesh: seed unreachable for %ld days", age / 86400);
                }
            }
            i++;
            continue;
        }
        /* ... rest of GC logic for non-seed nodes ... */
        if (now - n->last_seen > PEER_TTL) {
            evict = true;
        } else if (n->metrics.fail_count > (n->is_cached ? 20 : 5)) {
            evict = true;
        } else if (now - n->discovered_at > 600 && n->metrics.gorgona_score < 0.01) {
            evict = true;
        }
        if (evict) {
            log_event(MESH_LOG_LEVEL, -1, n->addr, n->port,
                     "Layer 2 GC: Removing %s node from memory",
                     n->is_cached ? "stale CACHED" : "unresponsive PEX");
            if (i < cluster_node_count - 1)
                memcpy(&cluster_nodes[i], &cluster_nodes[cluster_node_count - 1], sizeof(MeshNode));
            cluster_node_count--;
        } else {
            i++;
        }
    }
}

/**
 * Helper: Checks if the given IP address is assigned to any local network interface.
 * Prevents the node from adding itself to the Mesh topology table.
 */
bool is_local_ip(const char *ip) {
    if (!ip || ip[0] == '\0') return true;
    if (strcmp(ip, "127.0.0.1") == 0 || strcmp(ip, "localhost") == 0) return true;

    struct ifaddrs *ifaddr, *ifa;
    if (getifaddrs(&ifaddr) == -1) return false;

    bool found = false;
    for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != AF_INET) continue;

        char host[NI_MAXHOST];
        if (getnameinfo(ifa->ifa_addr, sizeof(struct sockaddr_in), 
                        host, NI_MAXHOST, NULL, 0, NI_NUMERICHOST) == 0) {
            if (strcmp(host, ip) == 0) {
                found = true;
                break;
            }
        }
    }
    freeifaddrs(ifaddr);
    return found;
}

/**
 * Ingests cluster topology lists from neighbors (Peer Exchange - PEX).
 * Now with symmetric resolution to prevent name/IP shadowing.
 */
void mesh_discover_nodes(const char *payload, const char *sender_ip) {
    (void)sender_ip;   /* kept in the signature for caller symmetry and future ACLs */
    if (!payload || *payload == '\0') return;
    char *copy = strdup(payload);
    if (!copy) return;
    char *token = strtok(copy, "|");
    while (token) {
        trim_string(token);
        if (strlen(token) == 0) {
            token = strtok(NULL, "|");
            continue;
        }
        char *colon = strchr(token, ':');
        if (!colon) { 
            token = strtok(NULL, "|"); 
            continue; 
        }
        *colon = '\0';
        char *incoming_addr = token; 
        int incoming_port = atoi(colon + 1);
        /* 1. Preliminary check for local address (names or literal IPs) */
        if (is_local_ip(incoming_addr)) {
            token = strtok(NULL, "|");
            continue;
        }
        /* 2. NO DNS here: this runs on the receive path of every PEX frame
         * (client listen loop, server mgmt handler). A blocking getaddrinfo
         * for an unresolvable name stalls reading the socket for seconds,
         * the kernel Recv-Q grows and short-TTL alerts reach subscribers
         * already expired. Match against whatever is cached; unknown names
         * are resolved lazily by mesh_recalculate_scores(). */
        const char *cached = mesh_cached_ip_for_addr(cluster_nodes, cluster_node_count, incoming_addr);
        char incoming_resolved[64] = "";
        if (cached) {
            strncpy(incoming_resolved, cached, sizeof(incoming_resolved) - 1);
            incoming_resolved[sizeof(incoming_resolved) - 1] = '\0';
        }
        /* 3. Re-check if resolved IP is local */
        if (incoming_resolved[0] != '\0' && is_local_ip(incoming_resolved)) {
            token = strtok(NULL, "|");
            continue;
        }
        /* 4. Strict Deduplication Loop */
        int i;
        for (i = 0; i < cluster_node_count; i++) {
            MeshNode *n = &cluster_nodes[i];
            
            /* Match by logic: ... (ваша логика сравнения без изменений) */
            bool match = (strcmp(n->addr, incoming_addr) == 0);
            if (!match && incoming_resolved[0] != '\0') {
                if (strcmp(n->resolved_ip, incoming_resolved) == 0) match = true;
                if (strcmp(n->addr, incoming_resolved) == 0) match = true;
            }
            if (!match && n->resolved_ip[0] != '\0') {
                if (strcmp(n->resolved_ip, incoming_addr) == 0) match = true;
            }
            
            if (match) {
                /* Gossip mention is not direct contact: keep last_seen intact,
                 * liveness is proven only by the node's own MGMT frames */
                if (n->resolved_ip[0] == '\0' && incoming_resolved[0] != '\0') {
                    strncpy(n->resolved_ip, incoming_resolved, sizeof(n->resolved_ip) - 1);
                }
                break; // Выходим из цикла, i < cluster_node_count
            }
        }
        /* 5. Add only if truly unique (i reached the end of the array) */
        if (i == cluster_node_count && cluster_node_count < CLUSTER_MAX_NODES) {
            MeshNode *n = &cluster_nodes[cluster_node_count++];
            memset(n, 0, sizeof(MeshNode));
            strncpy(n->addr, incoming_addr, sizeof(n->addr) - 1);
            if (incoming_resolved[0] != '\0') {
                strncpy(n->resolved_ip, incoming_resolved, sizeof(n->resolved_ip) - 1);
            }
            n->port = incoming_port;
            n->discovered_at = time(NULL);
            n->last_seen = time(NULL);
            n->status = PEER_STATUS_OFFLINE;
            log_event(MESH_LOG_LEVEL, -1, n->addr, n->port, "L2 Mesh: New neighbor discovered");
        }
        token = strtok(NULL, "|");
    }
    free(copy);
}

int mesh_encrypt(const uint8_t *plain, int len, uint8_t *out_cipher, uint8_t *out_iv, uint8_t *out_tag) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outlen, final_len;
    RAND_bytes(out_iv, MGMT_IV_LEN);
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, mgmt_key, out_iv);
    EVP_EncryptUpdate(ctx, out_cipher, &outlen, plain, len);
    EVP_EncryptFinal_ex(ctx, out_cipher + outlen, &final_len);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, MGMT_TAG_LEN, out_tag);
    EVP_CIPHER_CTX_free(ctx);
    return outlen + final_len;
}

uint8_t* mesh_decrypt(const uint8_t *cipher, int len, const uint8_t *iv, const uint8_t *tag, int *out_len) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    uint8_t *out = malloc(len + 1);
    int dlen, final_len;
    EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, mgmt_key, iv);
    EVP_DecryptUpdate(ctx, out, &dlen, cipher, len);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, MGMT_TAG_LEN, (void*)tag);
    if (EVP_DecryptFinal_ex(ctx, out + dlen, &final_len) <= 0) {
        free(out); EVP_CIPHER_CTX_free(ctx); return NULL;
    }
    *out_len = dlen + final_len;
    out[*out_len] = '\0';
    EVP_CIPHER_CTX_free(ctx);
    return out;
}

/* Error logging function (to be called if connect/auth fails) */
void mesh_mark_node_bad(const char *ip) {
    for (int i = 0; i < cluster_node_count; i++) {
        if (mesh_addr_compare(&cluster_nodes[i], ip)) {
            /* 
             * SEED IMMUNITY: Seed nodes do not lose AUTHENTICATED status on transient errors.
             * Their "death" is determined solely by mesh_run_garbage_collector based on
             * real absence duration (sync_interval * 3), preventing DEAD/UP flapping.
             */
            if (!cluster_nodes[i].is_seed) {
                cluster_nodes[i].status = PEER_STATUS_OFFLINE;
            }
            cluster_nodes[i].consecutive_fails++;
            int shift = cluster_nodes[i].consecutive_fails - 1;
            if (shift > 7) shift = 7;   /* keep the shift defined, cap below */
            int delay = 30 * (1 << shift);
            if (delay > 3600) delay = 3600; 
            cluster_nodes[i].penalty_until = time(NULL) + delay;
        }
    }
}

/* Penalty Waived in Case of Success */
void mesh_mark_node_good(const char *ip) {
    for (int i = 0; i < cluster_node_count; i++) {
        if (mesh_addr_compare(&cluster_nodes[i], ip)) {
            cluster_nodes[i].consecutive_fails = 0;
            cluster_nodes[i].penalty_until = 0;
            cluster_nodes[i].status = PEER_STATUS_AUTHENTICATED;
            cluster_nodes[i].metrics.fail_count = 0;
            cluster_nodes[i].last_seen = time(NULL);
        }
    }
}

/* Choosing the Best Node */
const char* mesh_get_best_peer_ip() {
    double top_score = -1.0;
    int best_idx = -1;
    int seed_offline_idx = -1;
    time_t now = time(NULL);
    mesh_recalculate_scores();
    for (int i = 0; i < cluster_node_count; i++) {
        /* Skip local IPs */
        if (is_local_ip(cluster_nodes[i].addr) || is_local_ip(cluster_nodes[i].resolved_ip)) {
            cluster_nodes[i].status = PEER_STATUS_BANNED;
            continue;
        }
        /* Skip nodes in penalty box */
        if (cluster_nodes[i].penalty_until > now) continue;
        /* Primary path: authenticated nodes with good score */
        if (cluster_nodes[i].status == PEER_STATUS_AUTHENTICATED) {
            if (cluster_nodes[i].metrics.gorgona_score > top_score) {
                top_score = cluster_nodes[i].metrics.gorgona_score;
                best_idx = i;
            }
        }
        /* Fallback: remember the first offline SEED node */
        if (seed_offline_idx == -1 && 
            cluster_nodes[i].is_seed && 
            cluster_nodes[i].status == PEER_STATUS_OFFLINE) {
            seed_offline_idx = i;
        }
    }
    /* If we found an authenticated peer, use it */
    if (best_idx != -1) {
        return cluster_nodes[best_idx].addr;
    }
    /* DEADLOCK PREVENTION: If no authenticated peers, but we have offline seeds,
     * give them a chance to reconnect. Seeds are bootstrap nodes — they MUST work. */
    if (seed_offline_idx != -1) {
        if (verbose) {
            log_event("DEBUG", -1, cluster_nodes[seed_offline_idx].addr, 
                     cluster_nodes[seed_offline_idx].port,
                     "Mesh: No authenticated peers available. Attempting reconnect to seed %s",
                     cluster_nodes[seed_offline_idx].addr);
        }
        return cluster_nodes[seed_offline_idx].addr;
    }
    return NULL;
}

/**
 * Persists the mesh topology to the cache file.
 * Logic differs between Client (force save everything) and Server (save high-quality peers).
 */
void mesh_save_peers_cache() {
    MESH_SRV_ENTER();
    int nodes_to_save = 0;
    
    /* 1. Count nodes based on role */
    for (int i = 0; i < cluster_node_count; i++) {
        if (mesh_force_save) {
            /* CLIENT ROLE: Save every node discovered via PEX (we trust the server's encryption) */
            nodes_to_save++;
        } else {
            /* SERVER ROLE: Save only stable, performant peers to avoid cache pollution */
            if (cluster_nodes[i].status == PEER_STATUS_AUTHENTICATED && 
                cluster_nodes[i].metrics.gorgona_score > 0.05) {
                nodes_to_save++;
            }
        }
    }

    /* 2. Guard: If no valid nodes found, skip file I/O to protect existing cache */
    if (nodes_to_save == 0) {
        if (verbose) {
            log_event("DEBUG", -1, NULL, 0, "Mesh: Peer cache save skipped (Table empty)");
        }
        MESH_SRV_LEAVE();
        return;
    }

    /* 3. Write to file */
    char cache_path[512];
    snprintf(cache_path, sizeof(cache_path), "%s/peers.cache", gorgona_data_dir);
    
    FILE *fp = fopen(cache_path, "w");
    if (!fp) {
        log_event("ERROR", -1, NULL, 0, "Mesh: Failed to open %s for writing", cache_path);
        MESH_SRV_LEAVE();
        return;
    }

    int saved = 0;
    for (int i = 0; i < cluster_node_count && saved < MAX_CACHE_PEERS; i++) {
        MeshNode *n = &cluster_nodes[i];
        
        bool should_write = false;
        if (mesh_force_save) {
            /* Client saves everyone we know */
            should_write = true;
        } else if (n->status == PEER_STATUS_AUTHENTICATED) {
            /* Server saves only those who are alive right now */
            should_write = true;
        }

        if (should_write) {
            fprintf(fp, "%s:%d\n", n->addr, n->port);
            saved++;
        }
    }

    fclose(fp);
    if (verbose) {
        log_event(MESH_LOG_LEVEL, -1, NULL, 0, "Mesh: Cache file updated (%d nodes saved)", saved);
    }
    MESH_SRV_LEAVE();
}

/**
 * Loads previously cached peers into the mesh table.
 * Returns the number of successfully loaded peers.
 * [FIX] Added symmetric resolution to prevent domain/IP shadowing duplicates.
 */
int mesh_load_peers_cache(void) {
    char cache_path[512];
    snprintf(cache_path, sizeof(cache_path), "%s/peers.cache", gorgona_data_dir);
    FILE *fp = fopen(cache_path, "r");
    if (!fp) return 0;
    char line[128];
    int loaded = 0;
    while (fgets(line, sizeof(line), fp)) {
        trim_string(line);
        if (strlen(line) == 0) continue;
        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = '\0';
        char *addr_str = line;
        int port = atoi(colon + 1);
        if (port <= 0 || port > 65535) continue;
        /* No DNS at load time: a cache full of dead names would block the
         * startup path for count * resolver_timeout. Names are resolved
         * lazily (one per maintenance pass) after they land in the table. */
        char incoming_resolved[64] = "";
        struct in_addr tmp;
        if (inet_pton(AF_INET, addr_str, &tmp) == 1) {
            strncpy(incoming_resolved, addr_str, sizeof(incoming_resolved) - 1);
        }
        if (incoming_resolved[0] && is_local_ip(incoming_resolved))
            continue;
        if (is_local_ip(addr_str))
            continue;
        /* Dedup: addr/resolved + port */
        bool exists = false;
        for (int i = 0; i < cluster_node_count; i++) {
            MeshNode *n = &cluster_nodes[i];
            if (n->port != port) continue;
            bool match = (strcmp(n->addr, addr_str) == 0);
            if (!match && incoming_resolved[0]) {
                if (n->resolved_ip[0] && strcmp(n->resolved_ip, incoming_resolved) == 0)
                    match = true;
                if (strcmp(n->addr, incoming_resolved) == 0)
                    match = true;
            }
            if (!match && n->resolved_ip[0] && strcmp(n->resolved_ip, addr_str) == 0)
                match = true;
            if (match) {
                exists = true;
                n->last_seen = time(NULL);
                if (n->resolved_ip[0] == '\0' && incoming_resolved[0])
                    strncpy(n->resolved_ip, incoming_resolved, sizeof(n->resolved_ip) - 1);
                break;
            }
        }
        if (!exists && cluster_node_count < CLUSTER_MAX_NODES) {
            MeshNode *n = &cluster_nodes[cluster_node_count++];
            memset(n, 0, sizeof(*n));
            strncpy(n->addr, addr_str, sizeof(n->addr) - 1);
            n->port = port;
            if (incoming_resolved[0])
                strncpy(n->resolved_ip, incoming_resolved, sizeof(n->resolved_ip) - 1);
            n->status = PEER_STATUS_OFFLINE;
            n->is_cached = true;
            n->last_seen = time(NULL);
            n->discovered_at = time(NULL);
            loaded++;
        }
    }
    fclose(fp);
    return loaded;
}

int mesh_get_logical_port_by_ip(const char *ip) {
    for (int n = 0; n < cluster_node_count; n++) {
        if (mesh_addr_compare(&cluster_nodes[n], ip)) {
            return cluster_nodes[n].port;
        }
    }
    return 0;
}

/* 
 * Возвращает массив индексов, отсортированных по Score (по убыванию).
 */
int* mesh_get_sorted_indices(void) {
    int *indices = malloc(sizeof(int) * cluster_node_count);
    if (!indices) return NULL;
    for (int i = 0; i < cluster_node_count; i++) {
        indices[i] = i;
    }
    for (int i = 1; i < cluster_node_count; i++) {
        int key = indices[i];
        double key_score = cluster_nodes[key].metrics.gorgona_score;
        int j = i - 1;
        while (j >= 0 && cluster_nodes[indices[j]].metrics.gorgona_score < key_score) {
            indices[j + 1] = indices[j];
            j--;
        }
        indices[j + 1] = key;
    }
    return indices;
}
