/* 
* BSD 3-Clause License
* Copyright (c) 2025, Alexander Shcheglov
* All rights reserved. 
*/

#include "commands.h"
#include "events.h"
#include "gorgona_utils.h"
#include <pthread.h>
#ifdef __linux__
#include <sys/eventfd.h>
#include <sys/epoll.h>
#else
/* BSD: epoll/eventfd reactor primitives provided over kqueue and AF_UNIX. */
#include "bsd_compat.h"
#endif
#include "alert_chaining.h"
#include "admin_mesh.h" 
#include "snowflake.h"
#include "metrics.h"
#include "alert_db.h"
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <errno.h>
#include <time.h>
#include <stdbool.h>
#include <fcntl.h>
#include <fcntl.h>
#include <netdb.h>
#include <signal.h>

extern volatile sig_atomic_t reload_cfg_requested;
extern volatile sig_atomic_t shutdown_requested;
void perform_graceful_shutdown(void);
extern int verbose;
extern FILE *log_file;
extern int max_clients;
extern int port;
extern size_t max_message_size;
extern char log_level[32];
extern int vacuum_check_interval;
extern int vacuum_threshold;
extern int use_disk_db;

time_t server_start_time = 0;

/*
 * Configures TCP Keepalive to maintain connection stability
 * and detect “dead” nodes. 
 */
static void set_tcp_keepalive(int fd) {
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &opt, sizeof(opt));
    /* Увеличиваем буфер отправки и приема до 512 КБ для плавной репликации */
    int buf_size = 512 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_size, sizeof(buf_size));
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_size, sizeof(buf_size));
    /* Отключаем задержку Nagle для мгновенной доставки пакетов */
    int flag = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (char *)&flag, sizeof(int));
#ifdef __linux__
    int idle = 30;     /* Start the check after 30 seconds of inactivity */ 
    int interval = 5;  /* The interval between samples is 5 seconds */ 
    int keep_count = 3; /* 3 failed attempts = failure */
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval, sizeof(interval));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &keep_count, sizeof(keep_count));
#endif
}

/*
 * Completely clear the client/peer state upon disconnection. 
 */
/* Server state lock: guards g_conn, g_mesh and storage access shared by the
 * conn (select/framing) thread and the core (event dispatch) thread.
 * Recursive: dispatch holds it while enqueue/cleanup run inside. */
static pthread_mutex_t g_srv_lock;
static int g_wake_fd = -1;              /* eventfd: core wakes conn to flush output */
static pthread_t core_tid[MAX_SHARDS];
static int core_n = 1;
static pthread_t conn_tid;

#define SRV_LOCK()   pthread_mutex_lock(&g_srv_lock)
#define SRV_UNLOCK() pthread_mutex_unlock(&g_srv_lock)

static void srv_lock_init(void) {
    pthread_mutexattr_t a;
    pthread_mutexattr_init(&a);
    pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&g_srv_lock, &a);
    pthread_mutexattr_destroy(&a);
}

static void core_wake_conn_if_needed(void) {
    if (g_wake_fd >= 0 && !pthread_equal(pthread_self(), conn_tid)) {
        uint64_t one = 1;
        ssize_t w = write(g_wake_fd, &one, sizeof(one));
        (void)w; /* EAGAIN is fine: a pending wake already arms select */
    }
}

void srv_enter(void) { SRV_LOCK(); }
void srv_leave(void) { SRV_UNLOCK(); }

void request_close(int i) {
    if (i < 0 || i >= max_clients) return;
    SRV_LOCK();
    if (g_conn.client_sockets[i] > 0)
        g_conn.subscribers[i].close_requested = true;
    SRV_UNLOCK();
}

/* Phase 6b dispatch: validate the slot generation and snapshot the subscriber
 * under SRV, then run the handler with NO conn lock held. Storage-scoped
 * frames additionally hold their shard mutex (order SHARD -> SRV). Handlers
 * read the shadow via sub_ctx(); writes go through srv_enter() sections. */
static void core_dispatch_locked(int slot, int fd, char *data) {
    Subscriber shadow;
    SRV_LOCK();
    if (slot < 0 || slot >= max_clients || g_conn.client_sockets[slot] != fd) {
        /* Slot recycled between framing and dispatch: stale event. */
        log_event("DEBUG", -1, NULL, 0, "stale event dropped slot=%d fd=%d", slot, fd);
        SRV_UNLOCK();
        return;
    }
    shadow = g_conn.subscribers[slot];
    SRV_UNLOCK();

    int s = route_shard_for_frame(data, strlen(data));
    sub_set_shadow(&shadow);
    if (s >= 0) shard_lock(s);
    handle_command(slot, data);
    if (s >= 0) shard_unlock(s);
    sub_set_shadow(NULL);
}

void cleanup_subscriber(int index) {
    SRV_LOCK();
    int sd = g_conn.client_sockets[index];
    if (sd <= 0) { SRV_UNLOCK(); return; }   /* never leak the lock on early exit */
    log_event("DEBUG", sd, g_conn.subscribers[index].ip_address, g_conn.subscribers[index].port,
              "cleanup_subscriber: type=%d auth=%d",
              g_conn.subscribers[index].type, g_conn.subscribers[index].auth_state);
    Subscriber *sub = &g_conn.subscribers[index];
    /* Sync the logical port for peers only; clients keep their real source port */
    if (sub->type == SUB_TYPE_PEER && sub->node_ptr && sub->node_ptr->port > 0) {
        sub->port = sub->node_ptr->port;
    }
    /* [LAYER 2 INTEGRATION] 
     * Identify the peer IP before clearing metadata.
     */
    char disconnected_ip[64];
    strncpy(disconnected_ip, g_conn.subscribers[index].ip_address, sizeof(disconnected_ip) - 1);

    /* If it was an outgoing party, mark it as inactive in the global list */
    for (int p = 0; p < g_mesh.remote_peer_count; p++) {
        if (g_mesh.remote_peers[p].sd == sd) {
            g_mesh.remote_peers[p].active = false;
            g_mesh.remote_peers[p].sd = -1;
            break;
        }
    }

    /* [MESH TABLE UPDATE]
     * Find the node in the cluster table and mark it as OFFLINE.
     * This ensures the Score/Status updates immediately.
     */
    for (int n = 0; n < cluster_node_count; n++) {
        if (mesh_addr_compare(&cluster_nodes[n], disconnected_ip)) {
            cluster_nodes[n].status = PEER_STATUS_OFFLINE;
            cluster_nodes[n].metrics.last_rtt = 0.0;
            /* Bath only handshakes that never authenticated: a drop of an
             * established peer is transient and must not start a penalty */
            if (sub->type == SUB_TYPE_PEER && sub->auth_state != AUTH_OK) {
                cluster_nodes[n].metrics.fail_count++;
                mesh_mark_node_bad(disconnected_ip);
            }
            if (cluster_nodes[n].is_seed) {
                /* Seed: штраф, но не обнуление. Score пересчитает recalculate. */
                cluster_nodes[n].metrics.gorgona_score = 0.01;
            } else {
                cluster_nodes[n].metrics.gorgona_score = 0.0;
            }
            break;
        }
    }

    close(sd);
    conn_fd_slot_map(sd, -1);
    g_conn.client_sockets[index] = 0;
    conn_slot_release(index);
    g_conn.subscribers[index].sock = 0;
    g_conn.subscribers[index].type = SUB_TYPE_CLIENT;
    g_conn.subscribers[index].auth_state = AUTH_NONE;
    g_conn.subscribers[index].last_repl_id = 0;
    g_conn.subscribers[index].chain_sync_active = false;
    g_conn.subscribers[index].chain_sync_started_at = 0;
    g_conn.subscribers[index].chain_sync_pending = false;
    sync_antiflood_reset(index);
    g_conn.subscribers[index].mode = 0;
    g_conn.subscribers[index].pubkey_hash[0] = '\0';
    g_conn.subscribers[index].close_after_send = false;
    
    free_out_queue(index);
    if (g_conn.subscribers[index].in_buffer) free(g_conn.subscribers[index].in_buffer);
    g_conn.subscribers[index].in_buffer = NULL;
    g_conn.subscribers[index].in_pos = 0;
    free(g_conn.subscribers[index].rb);
    g_conn.subscribers[index].rb = NULL;
    g_conn.subscribers[index].rb_len = g_conn.subscribers[index].rb_pos = 0;
    SRV_UNLOCK();
}

/**
 * Merged Binary Enqueue (Fixes 40ms Nagle/Delayed ACK delay)
 * We pack [length:4] + [payload:N] into a single contiguous memory block.
 */
void enqueue_message(int sub_index, const char *msg, size_t msg_len) {
    enqueue_message_ttl(sub_index, msg, msg_len, 0);
}

void enqueue_message_ttl(int sub_index, const char *msg, size_t msg_len, time_t expire_at) {
    if (!msg || msg_len == 0) return;
    /* Never queue for a dead slot: the index may be reused by a new
     * connection and the stale payload would be flushed to it. */
    if (sub_index < 0 || sub_index >= max_clients || g_conn.client_sockets[sub_index] <= 0) return;
    SRV_LOCK();
    /* Performance Logging */
    if (verbose || log_level[0] == 'd' || log_level[0] == 'D') {
        char cmd_hint[32] = {0};
        const char *sep = strpbrk(msg, "| ");
        if (sep) {
            size_t n = (size_t)(sep - msg);
            if (n > sizeof(cmd_hint) - 1) n = sizeof(cmd_hint) - 1;
            memcpy(cmd_hint, msg, n);
        } else {
            strncpy(cmd_hint, msg, sizeof(cmd_hint) - 1);
        }

        log_event("DEBUG", g_conn.subscribers[sub_index].sock, g_conn.subscribers[sub_index].ip_address, 
                  g_conn.subscribers[sub_index].port, "TX [%s] (%zu bytes payload)", 
                  cmd_hint, msg_len);
    }
    /* Allocate one block for everything: 4 bytes for header + N bytes for payload */
    size_t total_payload_size = sizeof(uint32_t) + msg_len;
    
    OutBuffer *new_buf = malloc(sizeof(OutBuffer));
    if (!new_buf) { SRV_UNLOCK(); return; }

    new_buf->data = malloc(total_payload_size);
    if (!new_buf->data) {
        free(new_buf);
        SRV_UNLOCK();
        return;
    }

    /* 1. Pack the 4-byte big-endian length header at the beginning */
    uint32_t len_net = htonl((uint32_t)msg_len);
    memcpy(new_buf->data, &len_net, sizeof(uint32_t));

    /* 2. Pack the actual message data right after the header */
    memcpy(new_buf->data + sizeof(uint32_t), msg, msg_len);

    new_buf->len = total_payload_size;
    new_buf->pos = 0;
    new_buf->expire_at = expire_at;
    new_buf->next = NULL;

    /* 3. Add this SINGLE atomic packet to the outgoing queue */
    if (g_conn.subscribers[sub_index].out_tail) {
        g_conn.subscribers[sub_index].out_tail->next = new_buf;
        g_conn.subscribers[sub_index].out_tail = new_buf;
    } else {
        g_conn.subscribers[sub_index].out_head = g_conn.subscribers[sub_index].out_tail = new_buf;
    }
    core_wake_conn_if_needed();
    SRV_UNLOCK();
}

/**
 * Queue plain text for sending (used for info/version commands).
 */
void enqueue_text_only(int sub_index, const char *msg, size_t msg_len) {
    if (sub_index < 0 || sub_index >= max_clients || g_conn.client_sockets[sub_index] <= 0) return;
    SRV_LOCK();
    OutBuffer *new_buf = malloc(sizeof(OutBuffer));
    if (!new_buf) { SRV_UNLOCK(); return; }
    new_buf->data = malloc(msg_len);
    if (!new_buf->data) { free(new_buf); SRV_UNLOCK(); return; }
    memcpy(new_buf->data, msg, msg_len);
    new_buf->len = msg_len;
    new_buf->pos = 0;
    new_buf->expire_at = 0;
    new_buf->next = NULL;
    if (g_conn.subscribers[sub_index].out_tail) {
        g_conn.subscribers[sub_index].out_tail->next = new_buf;
        g_conn.subscribers[sub_index].out_tail = new_buf;
    } else {
        g_conn.subscribers[sub_index].out_head = g_conn.subscribers[sub_index].out_tail = new_buf;
    }
    core_wake_conn_if_needed();
    SRV_UNLOCK();
}

/**
 * Handle outgoing data for a specific client.
 */
static void process_out_locked(int sub_index, int sd);

void process_out(int sub_index, int sd) {
    SRV_LOCK();
    process_out_locked(sub_index, sd);
    SRV_UNLOCK();
}

static void process_out_locked(int sub_index, int sd) {
    OutBuffer *head = g_conn.subscribers[sub_index].out_head;
    Subscriber *sub = &g_conn.subscribers[sub_index];

    while (head) {
        /* Drop queued pushes that expired while waiting for the socket;
         * history snapshots filter their own expired entries elsewhere */
        if (head->expire_at && head->expire_at <= time(NULL)) {
            OutBuffer *dead = head;
            g_conn.subscribers[sub_index].out_head = head->next;
            if (!g_conn.subscribers[sub_index].out_head) g_conn.subscribers[sub_index].out_tail = NULL;
            free(dead->data);
            free(dead);
            head = g_conn.subscribers[sub_index].out_head;
            continue;
        }
        ssize_t sent = send(sd, head->data + head->pos, head->len - head->pos, 0);
        if (sent > 0) {
            head->pos += sent;
            if (head->pos == head->len) {
                OutBuffer *tmp = head;
                g_conn.subscribers[sub_index].out_head = head->next;
                if (g_conn.subscribers[sub_index].out_head == NULL) g_conn.subscribers[sub_index].out_tail = NULL;
                free(tmp->data);
                free(tmp);
                head = g_conn.subscribers[sub_index].out_head;
            }
        } else if (sent == 0) {
            /* Client closed connection while we were sending */
            log_event("INFO", sd, sub->ip_address, sub->port, "Connection closed by client during send");
            cleanup_subscriber(sub_index);
            break;
        } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;  /* Socket buffer full, wait for next select */
            } else {
                log_event("ERROR", sd, sub->ip_address, sub->port, "Send error: %s", strerror(errno));
                cleanup_subscriber(sub_index);
                break;
            }
        }
    }

    /* Handle graceful shutdown after sending requested info (like 'info' or 'version') */
    if (g_conn.subscribers[sub_index].out_head == NULL && g_conn.subscribers[sub_index].close_after_send) {
        if (sub->type == SUB_TYPE_PEER && sub->node_ptr && sub->node_ptr->port > 0) {
            sub->port = sub->node_ptr->port;
        }
        if (verbose) {
            log_event("DEBUG", sd, sub->ip_address, sub->port, "Session finished");
        }
        cleanup_subscriber(sub_index);
    }
}

int has_pending_data(int sub_index) {
    return g_conn.subscribers[sub_index].out_head != NULL || g_conn.subscribers[sub_index].close_after_send;
}

void free_out_queue(int sub_index) {
    OutBuffer *current = g_conn.subscribers[sub_index].out_head;
    while (current) {
        OutBuffer *tmp = current;
        current = current->next;
        free(tmp->data);
        free(tmp);
    }
    g_conn.subscribers[sub_index].out_head = NULL;
    g_conn.subscribers[sub_index].out_tail = NULL;
}

void try_connect_peers() {
    static time_t last_check = 0;
    time_t logical_now = get_cluster_logical_time();
    /* Базовый интервал + лёгкий jitter ±25%, чтобы ноды не били в одну фазу */
    int base = PEER_RECONNECT_INTERVAL;
    int jitter = (base / 4) > 0 ? (rand() % (base / 2 + 1)) - (base / 4) : 0;
    int interval = base + jitter;
    if (interval < 1) interval = 1;
    if (logical_now - last_check < interval) return;
    last_check = logical_now;
    /* Mesh tables and subscriber scans below are conn-lock domain.
     * DNS calls under the lock are accepted latency debt, not a race. */
    srv_enter();
    mesh_recalculate_scores();
    int *sorted = mesh_get_sorted_indices();
    if (!sorted) { srv_leave(); return; }
    /* Сколько уже живых AUTHENTICATED пиров */
    int auth_count = 0;
    for (int i = 0; i < max_clients; i++) {
        if (g_conn.client_sockets[i] > 0 &&
            g_conn.subscribers[i].type == SUB_TYPE_PEER &&
            g_conn.subscribers[i].auth_state == AUTH_OK) {
            auth_count++;
        }
    }
    /* Anti-lockout: penalties use wall clock; if every candidate is in the
     * bath and no live peer exists, ignore penalties this tick so a healed
     * network reconnects immediately instead of waiting out the worst bath */
    time_t now_wall = time(NULL);
    bool all_bathed = (cluster_node_count > 0);
    for (int k = 0; k < cluster_node_count && all_bathed; k++) {
        if (cluster_nodes[k].status == PEER_STATUS_BANNED ||
            cluster_nodes[k].port <= 0) continue;
        if (cluster_nodes[k].penalty_until <= now_wall) all_bathed = false;
    }
    bool ignore_penalty = (all_bathed && auth_count == 0);

    const int MAX_OUTGOING_ATTEMPTS = 3;
    int attempts = 0;
    for (int k = 0; k < cluster_node_count && attempts < MAX_OUTGOING_ATTEMPTS; k++) {
        MeshNode *node = &cluster_nodes[sorted[k]];
        if (node->status == PEER_STATUS_BANNED) continue;
        if (node->status == PEER_STATUS_HANDSHAKE) {
            bool has_socket = false;
            for (int i = 0; i < max_clients; i++) {
                if (g_conn.client_sockets[i] > 0 &&
                    g_conn.subscribers[i].type == SUB_TYPE_PEER &&
                    g_conn.subscribers[i].node_ptr == node) {
                    has_socket = true;
                    break;
                }
            }
            if (has_socket) continue;  /* handshake реально идёт */
            node->status = PEER_STATUS_OFFLINE; /* сокета нет — можно снова */
        }
        if (node->port <= 0) continue;
        if (!ignore_penalty && node->penalty_until > now_wall) continue;
        /* ПРОВЕРКА 1: адрес из конфига/кэша ещё до резолва */
        if (is_local_ip(node->addr)) {
            node->status = PEER_STATUS_BANNED;
            continue;
        }
        /*
         * Если уже есть живые пиры — не тратим слоты на совсем слабые non-seed.
         * Seed (даже offline, score=0.01) всегда допускается: он bootstrap.
         */
        if (auth_count > 0 && !node->is_seed &&
            node->metrics.gorgona_score < 0.05) {
            continue;
        }
        /* DNS only through the cached resolver with negative backoff:
         * a dead name must not block this loop every tick under the lock */
        if (node->resolved_ip[0] == '\0') {
            mesh_resolve_node(node);
            if (node->resolved_ip[0] == '\0') continue;
        }
        char resolved_ip[64];
        strncpy(resolved_ip, node->resolved_ip, sizeof(resolved_ip) - 1);
        resolved_ip[sizeof(resolved_ip) - 1] = '\0';

        /* ПРОВЕРКА 2: закэшированный IP оказался нашим собственным */
        if (is_local_ip(resolved_ip)) {
            node->status = PEER_STATUS_BANNED;
            continue;
        }

        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(node->port);
        if (inet_pton(AF_INET, resolved_ip, &sa.sin_addr) != 1) continue;

        int sd = socket(AF_INET, SOCK_STREAM, 0);
        if (sd == -1) continue;
        set_tcp_keepalive(sd);
        fcntl(sd, F_SETFL, fcntl(sd, F_GETFL, 0) | O_NONBLOCK);
        if (connect(sd, (struct sockaddr *)&sa, sizeof(sa)) < 0 && errno != EINPROGRESS) {
            close(sd);
            /* Real TCP failure: exponential bath + counter for GC eviction */
            mesh_mark_node_bad(resolved_ip);
            node->metrics.fail_count++;
            continue;
        }

        /* Проверка на уже существующее соединение к этому IP */
        bool already_linked = false;
        for (int i = 0; i < max_clients; i++) {
            if (g_conn.client_sockets[i] > 0 &&
                g_conn.subscribers[i].type == SUB_TYPE_PEER &&
                strcmp(g_conn.subscribers[i].ip_address, resolved_ip) == 0) {
                already_linked = true;
                if (node->is_seed &&
                    (g_conn.subscribers[i].node_ptr == NULL ||
                     !g_conn.subscribers[i].node_ptr->is_seed)) {
                    g_conn.subscribers[i].node_ptr = node;
                }
                if (g_conn.subscribers[i].auth_state == AUTH_OK) {
                    node->status = PEER_STATUS_AUTHENTICATED;
                }
                break;
            }
        }
        if (already_linked) {
            close(sd);
            continue;
        }
        /* Регистрируем новый исходящий сокет */
        int i = conn_slot_alloc();
        if (i >= 0) {
            g_conn.client_sockets[i] = sd;
            conn_fd_slot_map(sd, i);
            Subscriber *sub = &g_conn.subscribers[i];
            sub->sock = sd;
            strncpy(sub->ip_address, resolved_ip, sizeof(sub->ip_address) - 1);
            sub->port = node->port;
            sub->type = SUB_TYPE_PEER;
            sub->auth_state = AUTH_SENT;
            sub->chain_sync_active = false;
            sub->chain_sync_started_at = 0;
            sub->chain_sync_pending = false;
            sub->node_ptr = node;
            node->status = PEER_STATUS_HANDSHAKE;
            char auth_msg[256];
            extern int port;
            int auth_len = snprintf(auth_msg, sizeof(auth_msg),
                                    "AUTH|%s|%d|%d|%d",
                                    sync_psk, max_alerts, max_alert_ttl, port);
            enqueue_message(i, auth_msg, (size_t)auth_len);
            attempts++;
        } else {
            close(sd);
        }
    }
    free(sorted);
    srv_leave();
}

/*
 * Main server loop using select().
 */
#define RBUF_CAP 65536

/* Return codes of the per-byte READ_LEN machine */
#define RL_NEXT 0   /* consume next buffered byte */
#define RL_MSG  1   /* binary prefix complete, payload state next */
#define RL_EXIT 2   /* connection closed or reading must stop */

static void handle_text_line(int i, Subscriber *sub, int sd) {
                                sub->in_buffer[sub->in_pos] = '\0';
                                trim_string(sub->in_buffer);

                                if (strlen(sub->in_buffer) > 0) {
                                    log_event("DEBUG", sd, sub->ip_address, sub->port, "Text command received: %s", sub->in_buffer);

                                    /* Command Handlers (info, help, status...) */
                                    if (strcmp(sub->in_buffer, "help") == 0) {
                                        const char *h_msg = "--- Gorgona Node Help ---\nCommands: help, info, status <psk>\n";
                                        enqueue_text_only(i, h_msg, strlen(h_msg));
                                        sub->close_after_send = true;
                                    } 
                                    /* COMMAND: info / ? - Node identification and uptime (no version disclosure) */
                                    else if (strcmp(sub->in_buffer, "info") == 0 || strcmp(sub->in_buffer, "?") == 0) {
                                        time_t now = time(NULL);
                                        double uptime_sec = difftime(now, server_start_time);
                                        int d = (int)(uptime_sec / 86400);
                                        int h = (int)((uptime_sec / 3600) - (d * 24));
                                        int m = (int)((uptime_sec / 60) - (d * 1440) - (h * 60));

                                        char info_msg[256];
                                        int info_len = snprintf(info_msg, sizeof(info_msg),
                                            "Gorgona Node | Uptime: %dd %dh %dm\nGoodbye Sir.\n", d, h, m);
                                        enqueue_text_only(i, info_msg, info_len);
                                        sub->close_after_send = true;
                                    } 
                                    /* COMMAND: status <psk> - Authenticated diagnostic report */
                                    else if (strncmp(sub->in_buffer, "status", 6) == 0) {
                                        char *provided_psk = sub->in_buffer + 6;
                                        while (*provided_psk == ' ') provided_psk++; 

                                        if (provided_psk[0] == '\0' || strcmp(provided_psk, sync_psk) != 0) {
                                            log_event("WARN", sd, sub->ip_address, sub->port, "Unauthorized status request");
                                            enqueue_text_only(i, "Error: Unauthorized\n", 19);
                                        } else {
                                            /* 1. Предварительная очистка базы по логическому времени Pulse */
                                            run_global_maintenance();

                                            char status_msg[4096];
                                            int pos = 0; 
//                                          time_t now = time(NULL);
                                            time_t logical_now = get_cluster_logical_time();

                                            /* Получаем IP и порт сервера */
                                            struct sockaddr_in node_addr;
                                            socklen_t node_addr_len = sizeof(node_addr);
                                            char node_ip[INET_ADDRSTRLEN] = "0.0.0.0";
                                            int node_port = 0;
                                            if (getsockname(sd, (struct sockaddr *)&node_addr, &node_addr_len) == 0) {
                                                inet_ntop(AF_INET, &node_addr.sin_addr, node_ip, sizeof(node_ip));
                                                node_port = ntohs(node_addr.sin_port);
                                            }

                                            /* 2. Метрики соединений */
                                            int active_clients = 0;
                                            int authenticated_peers = 0;
                                            for (int j = 0; j < max_clients; j++) {
                                                if (g_conn.client_sockets[j] > 0) {
                                                    if (g_conn.subscribers[j].auth_state == AUTH_OK) {
                                                        if (g_conn.subscribers[j].type == SUB_TYPE_PEER) authenticated_peers++;
                                                        else active_clients++;
                                                    }
                                                }
                                            }

                                            /* 3. Расчет метрик хранилища по живой памяти */
                                            int live_alerts = 0;
                                            int total_waste = 0;
                                            size_t total_bytes = 0;
                                            time_t oldest_ts = 0;
                                            /* Debug counters */
                                            int dbg_active = 0;
                                            int dbg_expired_active = 0;
                                            int dbg_tombstone_active = 0;
                                            int dbg_locked = 0;          /* unlock_at > now */
                                            int dbg_normal_live = 0;
                                            for (int sh = 0; sh < g_num_shards; sh++)
                                            for (int r = 0; r < g_shards[sh].storage.recipient_count; r++) {
                                                StorageCtx *st = &g_shards[sh].storage;
                                                Recipient *rec = &st->recipients[r];
                                                total_waste += rec->waste_count;
                                                total_bytes += rec->used_size;
                                                for (int a = 0; a < rec->count; a++) {
                                                    Alert *al = &rec->alerts[a];
                                                    if (!al->active)
                                                        continue;
                                                    dbg_active++;
                                                    /* Просроченные, но ещё active */
                                                    if (al->expire_at != 0 && al->expire_at <= logical_now) {
                                                        dbg_expired_active++;
                                                        continue;
                                                    }
                                                    /* Tombstone detection (plaintext после decode в storage_add_alert) */
                                                    bool is_tomb = false;
                                                    if (al->text && al->text_len >= 10) {
                                                        if (strncmp((char*)al->text, "TOMBSTONE|", 10) == 0)
                                                            is_tomb = true;
                                                        /* на всякий случай — если вдруг лежит base64 */
                                                        else if (al->text_len >= 14 && memcmp(al->text, "VE9NQlNUT05FfA", 14) == 0)
                                                            is_tomb = true;
                                                    }
                                                    if (is_tomb) {
                                                        dbg_tombstone_active++;
                                                        continue;
                                                    }
                                                    /* Locked (ещё не unlock) */
                                                    if (al->unlock_at > logical_now) {
                                                        dbg_locked++;
                                                        /* по желанию можно не считать их в live, как в режиме LIVE клиента */
                                                        /* continue; не считаем в live_alerts */
                                                    }
                                                    live_alerts++;
                                                    dbg_normal_live++;
                                                    if (oldest_ts == 0 || al->create_at < oldest_ts)
                                                        oldest_ts = al->create_at;
                                                }
                                            }
                                            /* Один раз за status — пишем разбивку */
                                            log_event("DEBUG", -1, NULL, 0,
                                                      "[STATUS] live_alerts breakdown: total_active=%d, expired_active=%d, "
                                                      "tombstone_active=%d, locked=%d, normal_live=%d → reported_live=%d",
                                                      dbg_active, dbg_expired_active, dbg_tombstone_active,
                                                      dbg_locked, dbg_normal_live, live_alerts);
                                            /* Per-recipient breakdown (только если log_level debug) */
                                            if (log_level[0] == 'd' || log_level[0] == 'D') {
                                                for (int sh = 0; sh < g_num_shards; sh++) {
                                                shard_lock(sh);
                                                for (int r = 0; r < g_shards[sh].storage.recipient_count; r++) {
                                                    StorageCtx *st = &g_shards[sh].storage;
                                                    Recipient *rec = &st->recipients[r];
                                                    int rec_live = 0;
                                                    int rec_tomb = 0;
                                                    int rec_active = 0;

                                                    for (int a = 0; a < rec->count; a++) {
                                                        Alert *al = &rec->alerts[a];
                                                        if (!al->active) continue;
                                                        rec_active++;

                                                        bool is_tomb = (al->text && al->text_len >= 10 &&
                                                                        strncmp((char*)al->text, "TOMBSTONE|", 10) == 0);
                                                        if (is_tomb) {
                                                            rec_tomb++;
                                                            continue;
                                                        }
                                                        if (al->expire_at != 0 && al->expire_at <= logical_now)
                                                            continue;

                                                        rec_live++;
                                                    }

                                                    char *h_b64 = base64_encode(rec->hash, PUBKEY_HASH_LEN);
                                                    log_event("DEBUG", -1, NULL, 0,
                                                              "[STATUS] rec[%d] %s: count=%d active=%d tomb=%d live=%d last_id=%" PRIu64,
                                                              r, h_b64 ? h_b64 : "?", rec->count, rec_active, rec_tomb, rec_live,
                                                              rec->count > 0 ? rec->alerts[rec->count-1].id : 0);
                                                    if (h_b64) free(h_b64);
                                                }
                                                shard_unlock(sh);
                                              }
}

                                            /* 4. Formatting of Time Stamps (Cluster Pulse Time) */
                                            uint64_t current_max_id = get_max_alert_id();
                                            char pulse_time_str[32] = "N/A";
                                            char oldest_time_str[32] = "N/A";
                                            struct tm tm_res;

                                            if (current_max_id > 0) {
                                                time_t pulse_t = snowflake_to_timestamp(current_max_id);
                                                if (gmtime_r(&pulse_t, &tm_res)) strftime(pulse_time_str, 32, "%Y-%m-%d %H:%M:%S", &tm_res);
                                            }
                                            if (oldest_ts > 0) {
                                                if (gmtime_r(&oldest_ts, &tm_res)) strftime(oldest_time_str, 32, "%Y-%m-%d %H:%M:%S", &tm_res);
                                            }

                                            double uptime_sec = difftime(logical_now, server_start_time);
                                            int ud = (int)(uptime_sec/86400), uh = (int)(uptime_sec/3600)%24, um = (int)(uptime_sec/60)%60;

                                            /* 5. Финальная сборка в вашем оригинальном формате */
                                            pos += snprintf(status_msg + pos, sizeof(status_msg) - pos,
                                                "--- Gorgona Node [%s %d] Detailed Status ---\n" 
                                                "Version: %s\n"
                                                "Uptime: %dd %dh %dm\n"
                                                "Connections:\n"
                                                "  - Active Clients: %d / %d\n"
                                                "  - Authenticated Peers: %d / %d (connected)\n"
                                                "Storage Metrics:\n"
                                                "  - DB Storage Mode: %s\n"
                                                "  - Unique Recipients (Keys): %d\n"
                                                "  - Active Alerts (Live): %d\n"
                                                "  - Cluster Pulse (MaxID): %" PRIu64 "\n"
                                                "  - Database Size: %.2f MB\n"
                                                "  - Disk Waste (Awaiting Vacuum): %d\n"
                                                "  - Vacuum Threshold: %d%%\n"
                                                "  - Vacuum Check Interval: %d sec\n"
                                                "  - History Starts From:  [%s UTC]\n"
                                                "  - Last Data Ingest:     [%s UTC]\n"
                                                "Operational Configuration:\n"
                                                "  - Max Alerts per Key: %d\n"
                                                "  - Max Alert TTL: %d seconds (%.1f days)\n"
                                                "  - Max Message Size: %zu MB\n"
                                                "  - Logging Level: %s\n",
                                                node_ip, node_port, VERSION, ud, uh, um,
                                                active_clients, max_clients,
                                                authenticated_peers, g_mesh.remote_peer_count,
                                                use_disk_db ? "Persistent (Disk)" : "Ephemeral (Memory)",
                                                storage_total_recipients(), live_alerts, current_max_id,
                                                (double)total_bytes / (1024 * 1024), total_waste, vacuum_threshold, vacuum_check_interval,
                                                oldest_time_str, pulse_time_str,
                                                max_alerts, max_alert_ttl, (double)max_alert_ttl / 86400.0,
                                                (size_t)(max_message_size / (1024 * 1024)), log_level
                                            );

                                            /* 6. Секция L2 Топологии */
                                            mesh_recalculate_scores();
                                            int *sorted_idx = mesh_get_sorted_indices();
                                            pos += snprintf(status_msg + pos, sizeof(status_msg) - pos, 
                                                            "--- L2 Cluster Topology (Known nodes: %d) ---\n", cluster_node_count);

                                            if (sorted_idx) {
                                                for (int k = 0; k < cluster_node_count && pos < (int)sizeof(status_msg) - 256; k++) {
                                                    int n = sorted_idx[k];
                                                    MeshNode *node = &cluster_nodes[n];
                                                    char display_addr[1024];
                                                    if (node->resolved_ip[0] != '\0' && strcmp(node->addr, node->resolved_ip) != 0) {
                                                        snprintf(display_addr, sizeof(display_addr), "%.500s (%.500s)", node->addr, node->resolved_ip); 
                                                    } else {
                                                        snprintf(display_addr, sizeof(display_addr), "%.1023s", node->addr); 
                                                    }
                                                    const char *state_str;
                                                    if (node->status == PEER_STATUS_AUTHENTICATED) {
                                                        state_str = "UP";
                                                    } else if (node->is_seed) {
                                                        state_str = "WAIT";          /* offline seed — не DEAD */
                                                    } else {
                                                        state_str = "DEAD";
                                                    }

                                                    /* Age of the last direct contact: "WAIT 3d"
                                                     * is honest where bare WAIT hid month-old corpses */
                                                    char age_str[32];
                                                    long age_sec = (long)(time(NULL) - node->last_seen);
                                                    if (node->last_seen == 0) snprintf(age_str, sizeof(age_str), "never");
                                                    else if (age_sec < 3600)  snprintf(age_str, sizeof(age_str), "%ldm", age_sec / 60);
                                                    else if (age_sec < 86400) snprintf(age_str, sizeof(age_str), "%ldh", age_sec / 3600);
                                                    else snprintf(age_str, sizeof(age_str), "%ldd", age_sec / 86400);

                                                    pos += snprintf(status_msg + pos, sizeof(status_msg) - pos,
                                                        "  [%-40s:%-5d] Score: %.2f | RTT: %6.1f ms | Spd: %6.1f KB/s | %s [%s %s]\n",
                                                        display_addr, node->port, node->metrics.gorgona_score,
                                                        node->metrics.last_rtt, node->metrics.rolling_avg_speed / 1024.0,
                                                        node->is_seed ? "SEED" : (node->is_cached ? "CACHE" : "PEX "),
                                                        state_str, age_str);
                                                }
                                                free(sorted_idx);
                                            }
                                            pos += snprintf(status_msg + pos, sizeof(status_msg) - pos, 
                                                            "-----------------------------------------------------\n");
                                            enqueue_text_only(i, status_msg, pos);
                                        }
                                        sub->close_after_send = true;
                                    }
                                    /* COMMAND: sync <psk> - Trigger immediate Mesh Anti-Entropy Sync */
                                    else if (strncmp(sub->in_buffer, "sync", 4) == 0) {
                                        char *provided_psk = sub->in_buffer + 4;
                                        while (*provided_psk == ' ') provided_psk++; 
                                        if (provided_psk[0] == '\0' || strcmp(provided_psk, sync_psk) != 0) {
                                            log_event("WARN", sd, sub->ip_address, sub->port, "Unauthorized sync request");
                                            enqueue_text_only(i, "Error: Unauthorized\n", 19);
                                        } else {
                                            int triggered = 0;
                                            /* Arm a one-shot sync for every peer; the
                                             * maintenance loop performs the requests. */
                                            srv_enter();
                                            for (int p = 0; p < max_clients; p++) {
                                                if (g_conn.client_sockets[p] > 0 && 
                                                    g_conn.subscribers[p].type == SUB_TYPE_PEER && 
                                                    g_conn.subscribers[p].auth_state == AUTH_OK) {
                                                    g_conn.subscribers[p].chain_sync_active = false;
                                                    g_conn.subscribers[p].chain_sync_pending = true;
                                                    triggered++;
                                                }
                                            }
                                            srv_leave();
                                            char sync_resp[128];
                                            int r_len = snprintf(sync_resp, sizeof(sync_resp), 
                                                "OK: Chain audit and synchronization triggered across %d peers\n", triggered);
                                            enqueue_text_only(i, sync_resp, r_len);
                                        }
                                        sub->close_after_send = true;
                                    }
                                    /* Handle unknown text commands */
                                    else {
                                        log_event("WARN", sd, sub->ip_address, sub->port, "Unknown text command: %s", sub->in_buffer);
                                        enqueue_text_only(i, "Error: Unknown command. Type 'help' for options.\n", 50);
                                        sub->close_after_send = true;
                                    }
                                }
    sub->in_pos = 0;
}

static int readlen_byte(int i, Subscriber *sub, int sd, char byte) {
                        /* 3. DETECTION OF PLAIN HTTP (GET ) */
                        /* Only the first byte of a line may start an HTTP request;
                         * 'G' inside a command or PSK is regular payload */
                        if (sub->in_pos == 0 && byte == 'G') {
                            /* If Prometheus/User comes via plain HTTP, send 403 and close */
                            const char *reject = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nPlease use HTTPS (Port 7777).\r\n";
                            send(sd, reject, strlen(reject), 0);
                            cleanup_subscriber(i);
                            return RL_EXIT;
                        }

                        /* 4. PROCESS GORGONA PAYLOAD (L1 DATA) */
                        /* Text lines have no length prefix, grow the buffer on demand */
                        if (sub->in_pos >= sub->in_cap) {
                            if (sub->in_pos >= max_message_size) {
                                log_event("WARN", sd, sub->ip_address, sub->port, "Text command buffer limit exceeded");
                                enqueue_text_only(i, "Error: Command too long\n", 25);
                                sub->close_after_send = true;
                                return RL_NEXT;
                            }
                            size_t new_cap = (sub->in_cap > 0) ? sub->in_cap * 2 : 1024;
                            if (new_cap > max_message_size) new_cap = max_message_size;
                            char *grown = realloc(sub->in_buffer, new_cap);
                            if (!grown) {
                                log_event("ERROR", sd, sub->ip_address, sub->port,
                                          "CRITICAL: Memory allocation failed growing text buffer");
                                cleanup_subscriber(i);
                                return RL_EXIT;
                            }
                            sub->in_buffer = grown;
                            sub->in_cap = new_cap;
                        }
                        sub->in_buffer[sub->in_pos++] = byte;
                        unsigned char protocol_first_byte = (unsigned char)sub->in_buffer[0];
                        /* --- BINARY MODE DETECTION --- */
                        if (protocol_first_byte < 32 && protocol_first_byte != '\n' &&
                            protocol_first_byte != '\r' && protocol_first_byte != '\t') {
                            if (sub->in_pos == 1 && sub->auth_state == AUTH_NONE) {
                                log_event("DEBUG", sd, sub->ip_address, sub->port,
                                          "Client identified: Gorgona Binary Protocol");
                                sub->auth_state = 99;
                            }
                            /* Remaining prefix bytes arrive one per call,
                             * straight from the raw buffer. */
                            if (sub->in_pos < 4) {
                                return RL_NEXT;
                            }
                            /* Ровно 4 байта length собраны */
                            {
                                uint32_t temp_len;
                                memcpy(&temp_len, sub->in_buffer, 4);
                                temp_len = ntohl(temp_len);
                                log_event("DEBUG", sd, sub->ip_address, sub->port,
                                          "Binary Frame: temp_len=%u bytes (%.2f MB), max_limit=%zu bytes (%.2f MB)",
                                          temp_len, temp_len / (1024.0 * 1024.0),
                                          max_message_size, max_message_size / (1024.0 * 1024.0));
                                if (temp_len > max_message_size || temp_len == 0) {
                                    log_event("WARN", sd, sub->ip_address, sub->port,
                                              "Rejected message: size %u (%.2f MB) exceeds max_message_size %zu (%.2f MB)",
                                              temp_len, temp_len / (1024.0 * 1024.0),
                                              max_message_size, max_message_size / (1024.0 * 1024.0));
                                    char err_size[256];
                                    int l = snprintf(err_size, sizeof(err_size),
                                                     "Error: Message size (%u) exceeds limit (%zu bytes).\n",
                                                     temp_len, max_message_size);
                                    enqueue_message(i, err_size, l);
                                    sub->close_after_send = true;
                                    sub->in_pos = 0;
                                    if (sub->in_buffer) {
                                        free(sub->in_buffer);
                                        sub->in_buffer = NULL;
                                    }
                                    /* Клиент сразу увидит обрыв, а не «тихое» забивание окна */
                                    shutdown(sd, SHUT_RD);
                                    return RL_EXIT;
                                }
                                sub->expected_msg_len = temp_len;
                                char *new_binary_buf = malloc((size_t)sub->expected_msg_len + 1);
                                if (new_binary_buf) {
                                    free(sub->in_buffer);
                                    sub->in_buffer = new_binary_buf;
                                    sub->in_cap = (size_t)sub->expected_msg_len + 1;
                                    sub->in_pos = 0;
                                    sub->read_state = READ_MSG;
                                    return RL_MSG;
                                } else {
                                    log_event("ERROR", sd, sub->ip_address, sub->port,
                                              "CRITICAL: Memory allocation failed for payload (%u bytes)",
                                              temp_len);
                                    cleanup_subscriber(i);
                                    return RL_EXIT;
                                }
                            }
                        } 
                        /* --- TEXT MODE DETECTION --- */
                        else if (protocol_first_byte >= 32 || protocol_first_byte == '\n' || protocol_first_byte == '\r' || protocol_first_byte == '\t') {
                            if (sub->in_pos == 1 && sub->auth_state == AUTH_NONE && byte != 'G') { 
                                log_event("INFO", sd, sub->ip_address, sub->port, "Client identified: Gorgona Text/Interactive");
                                sub->auth_state = 99;
                            }
                            if (byte == '\r') {
                                sub->in_pos--; /* Ignore carriage returns */
                                return RL_NEXT;
                            }
                            if (byte == '\n') {
                                handle_text_line(i, sub, sd);
                                return RL_NEXT;
                            }
                            /* Prevent text buffer overflow and DoS attempts via long strings */
                            if (sub->in_pos >= max_message_size) {
                                log_event("WARN", sd, sub->ip_address, sub->port, "Text command buffer limit exceeded");
                                enqueue_text_only(i, "Error: Command too long\n", 25);
                                sub->close_after_send = true;
                                sub->in_pos = 0;
                            }
                        }
    return RL_NEXT;
}

/* Returns true when the frame was consumed (handled inline or queued),
 * false when the target queue is full and delivery must be retried. */
static bool deliver_frame(int i, int sd, Subscriber *sub) {
    if (strncmp(sub->in_buffer, "AUTH|", 5) == 0) {
        SRV_LOCK();
        handle_command(i, sub->in_buffer);
        SRV_UNLOCK();
        free(sub->in_buffer);
        sub->in_buffer = NULL;
        sub->read_state = READ_LEN;
        sub->in_pos = 0;
        return true;
    }
    int s = route_shard_for_frame(sub->in_buffer, sub->expected_msg_len);
    int qidx = (s >= 0 ? s : 0) % core_n;
    if (evq_push_at(qidx, EV_BINARY_FRAME, i, sd,
                    (unsigned char *)sub->in_buffer,
                    sub->expected_msg_len) != 0) {
        return false;
    }
    SRV_LOCK();
    sub->in_buffer = NULL;
    sub->read_state = READ_LEN;
    sub->in_pos = 0;
    SRV_UNLOCK();
    return true;
}

static void process_client_input(int i, int sd, int server_fd) {
    Subscriber *sub = &g_conn.subscribers[i];

    /* Route a completed frame: AUTH is conn-owned and must be applied
     * before any later frame of this connection is seen by a worker, so it
     * runs inline under SRV. Storage frames go to their shard queue. */
    /* Backpressure retry: a previously assembled frame waits for queue space. */
    if (sub->frame_pending) {
        if (!deliver_frame(i, sd, sub))
            return;
        sub->frame_pending = false;
    }

    /* One pass consumes buffered bytes; the socket is read at most once
     * per refill. Multiple frames from one batch parse back-to-back
     * without extra select() iterations. */
    for (;;) {
        if (sub->read_state == READ_LEN) {
            if (!sub->in_buffer) {
                sub->in_buffer = malloc(1024);
                if (!sub->in_buffer) {
                    log_event("ERROR", sd, sub->ip_address, sub->port,
                              "CRITICAL: Memory allocation failed for initial buffer (1KB)");
                    cleanup_subscriber(i);
                    return;
                }
                sub->in_pos = 0;
                sub->in_cap = 1024;
            }

            if (sub->rb_pos >= sub->rb_len) {
                char peek_byte;
                ssize_t pr = recv(sd, &peek_byte, 1, MSG_PEEK);
                if (pr > 0) {
                    unsigned char first_byte = (unsigned char)peek_byte;
                            /* 1. DETECTION OF HTTPS (0x16 = TLS Handshake) */
                            if (first_byte == 0x16) {
                                if (verbose) log_event("INFO", sd, sub->ip_address, sub->port, "HTTPS metrics probe detected. Forking to SSL handler.");
                                pid_t pid = fork();
                                if (pid < 0) {
                                    log_event("ERROR", sd, sub->ip_address, sub->port, "Fork failed for HTTPS request");
                                    cleanup_subscriber(i);
                                    return;
                                }
                                if (pid == 0) {
                                    /* --- CHILD PROCESS --- */
                                    /* 1. Close the listener and ALL other client sockets to prevent resource leaks */
                                    if (server_fd > 0) close(server_fd); 
                                    for (int j = 0; j < max_clients; j++) {
                                        if (g_conn.client_sockets[j] > 0 && g_conn.client_sockets[j] != sd) {
                                            close(g_conn.client_sockets[j]);
                                        }
                                    }
                                    /* 2. FIX: Correct fcntl logic to restore blocking mode */
                                    int flags = fcntl(sd, F_GETFL, 0);
                                    if (flags != -1) {
                                        fcntl(sd, F_SETFL, flags & ~O_NONBLOCK);
                                    }
                                    alarm(600);                     /* 10 минут на обработку запроса */
                                    signal(SIGALRM, _exit);
                                    /* 3. Handle the metrics request (blocking OpenSSL call) */
                                    handle_https_metrics_request(sd);
                                    /* 4. Exit child immediately */
                                    _exit(0); 
                                } else {
                                    /* --- PARENT PROCESS --- */
                                    /* Close our reference to this socket as it's now handled by the child */
                                    close(sd);
                                    conn_fd_slot_map(sd, -1);
                                    g_conn.client_sockets[i] = 0;
                                    conn_slot_release(i);
                                    if (sub->in_buffer) {
                                        free(sub->in_buffer);
                                        sub->in_buffer = NULL;
                                    }
                                    memset(sub, 0, sizeof(Subscriber));
                                    /* Parent stays in select() and handles other events */
                                    return;
                                }
                            }
                    if (!sub->rb) sub->rb = malloc(RBUF_CAP);
                    if (!sub->rb) {
                        log_event("ERROR", sd, sub->ip_address, sub->port,
                                  "CRITICAL: Memory allocation failed for read buffer");
                        cleanup_subscriber(i);
                        return;
                    }
                    ssize_t rn = read(sd, sub->rb, RBUF_CAP);
                    if (rn > 0) {
                        sub->rb_len = (size_t)rn;
                        sub->rb_pos = 0;
                    } else if (rn == 0) {
                                /* Connection closed by client while idle */
                                if (sub->type == SUB_TYPE_PEER && sub->node_ptr && sub->node_ptr->port > 0) {
                                    sub->port = sub->node_ptr->port;
                                } 
                                if (sub->type == SUB_TYPE_PEER && sub->auth_state == AUTH_OK) {
                                    log_event("INFO", sd, sub->ip_address, sub->port, "Peer disconnected");
                                } else if (verbose) {
                                    log_event("DEBUG", sd, sub->ip_address, sub->port, "Client disconnected");
                                } 
                                if (g_conn.subscribers[i].out_head) {
                                    /* FIN raced with a pending reply: let process_out flush it */
                                    g_conn.subscribers[i].close_after_send = true;
                                } else {
                                cleanup_subscriber(i); 
                                }
                                if (sub->in_buffer) free(sub->in_buffer);
                                sub->in_buffer = NULL; sub->in_pos = 0;
                                return;  /* connection gone */
                        return;
                    } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                        log_event("ERROR", sd, sub->ip_address, sub->port, "Read error: %s", strerror(errno));
                        if (g_conn.subscribers[i].out_head) {
                            /* FIN raced with a pending reply: let process_out flush it */
                            g_conn.subscribers[i].close_after_send = true;
                        } else {
                        cleanup_subscriber(i);
                        }
                        return;
                    } else {
                        return;  /* EAGAIN: wait for next select */
                    }
                } else if (pr == 0) {
                                /* Connection closed by client while idle */
                                if (sub->type == SUB_TYPE_PEER && sub->node_ptr && sub->node_ptr->port > 0) {
                                    sub->port = sub->node_ptr->port;
                                } 
                                if (sub->type == SUB_TYPE_PEER && sub->auth_state == AUTH_OK) {
                                    log_event("INFO", sd, sub->ip_address, sub->port, "Peer disconnected");
                                } else if (verbose) {
                                    log_event("DEBUG", sd, sub->ip_address, sub->port, "Client disconnected");
                                } 
                                if (g_conn.subscribers[i].out_head) {
                                    /* FIN raced with a pending reply: let process_out flush it */
                                    g_conn.subscribers[i].close_after_send = true;
                                } else {
                                cleanup_subscriber(i); 
                                }
                                if (sub->in_buffer) free(sub->in_buffer);
                                sub->in_buffer = NULL; sub->in_pos = 0;
                                return;  /* connection gone */
                    return;
                } else {
                    if (errno != EAGAIN && errno != EWOULDBLOCK) {
                        log_event("ERROR", sd, sub->ip_address, sub->port, "Read error: %s", strerror(errno));
                        if (g_conn.subscribers[i].out_head) {
                            /* FIN raced with a pending reply: let process_out flush it */
                            g_conn.subscribers[i].close_after_send = true;
                        } else {
                        cleanup_subscriber(i);
                        }
                    }
                    return;
                }
            }

            while (sub->rb_pos < sub->rb_len) {
                int rc = readlen_byte(i, sub, sd, (char)sub->rb[sub->rb_pos++]);
                if (rc == RL_EXIT) return;
                if (rc == RL_MSG) break;
            }
            if (sub->read_state != READ_MSG) continue;  /* rb drained, refill */
        }

        if (sub->read_state == READ_MSG) {
            size_t avail = sub->rb_len - sub->rb_pos;
            size_t need = (size_t)sub->expected_msg_len - sub->in_pos;
            size_t take = (avail < need) ? avail : need;
            if (take > 0) {
                memcpy(sub->in_buffer + sub->in_pos, sub->rb + sub->rb_pos, take);
                sub->rb_pos += take;
                sub->in_pos += take;
            }
            if (sub->in_pos < (size_t)sub->expected_msg_len) {
                ssize_t v = read(sd, sub->in_buffer + sub->in_pos,
                                 (size_t)sub->expected_msg_len - sub->in_pos);
                if (v > 0) {
                    sub->in_pos += (size_t)v;
                } else if (v == 0) {
                    log_event("INFO", sd, sub->ip_address, sub->port, "Disconnected during payload transmission");
                    if (g_conn.subscribers[i].out_head) {
                        /* FIN raced with a pending reply: let process_out flush it */
                        g_conn.subscribers[i].close_after_send = true;
                    } else {
                    cleanup_subscriber(i);
                    }
                    if (sub->in_buffer) free(sub->in_buffer);
                    sub->in_buffer = NULL; sub->in_pos = 0;
                    return;
                } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    log_event("ERROR", sd, sub->ip_address, sub->port, "Payload read error: %s", strerror(errno));
                    if (g_conn.subscribers[i].out_head) {
                        /* FIN raced with a pending reply: let process_out flush it */
                        g_conn.subscribers[i].close_after_send = true;
                    } else {
                    cleanup_subscriber(i);
                    }
                    return;
                }
            }
            if (sub->in_pos >= (size_t)sub->expected_msg_len) {
                sub->in_buffer[sub->expected_msg_len] = '\0';
                if (!deliver_frame(i, sd, sub)) {
                    /* Queue full: keep the frame, stop reading this socket,
                     * retry on the next pass. Data is never dropped. */
                    sub->frame_pending = true;
                    return;
                }
                continue;  /* next frame may already sit in rb */
            }
            return;  /* payload incomplete, wait for next select */
        }
    }
}

void run_server(int server_fd) {
    int new_socket, sd;
    struct sockaddr_in address;
    int addrlen = sizeof(address);
    /* epoll reactor (level-triggered): interest list is maintained via
     * EPOLL_CTL_MOD only when a slot's want-set changes, not rebuilt
     * every iteration. */
    static int g_epfd = -1;
    struct epoll_event evs[512];

    snowflake_init();

    /* Core worker: consumes the typed event queue; conn thread keeps
     * select/framing/socket lifecycle. Shared state under g_srv_lock. */
    srv_lock_init();
    g_wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    conn_tid = pthread_self();
    evq_set_dispatcher(core_dispatch_locked);
    core_n = evq_set_shards(g_num_shards);
    for (int c = 0; c < core_n; c++) {
        if (pthread_create(&core_tid[c], NULL, core_worker, (void *)(intptr_t)c) != 0) {
            log_event("ERROR", -1, NULL, 0, "CRITICAL: cannot start core thread %d", c);
            core_n = c;
            break;
        }
    }
    log_event("INFO", -1, NULL, 0, "Core workers: %d (shards=%d)", core_n, g_num_shards);

    if (server_start_time == 0) {
        server_start_time = time(NULL);
    }

    /* The accept drain loop needs a non-blocking listen socket. */
    int sflags = fcntl(server_fd, F_GETFL, 0);
    if (sflags != -1) fcntl(server_fd, F_SETFL, sflags | O_NONBLOCK);

    g_epfd = epoll_create1(EPOLL_CLOEXEC);
    if (g_epfd < 0) {
        log_event("ERROR", -1, NULL, 0, "CRITICAL: epoll_create1 failed: %s", strerror(errno));
        return;
    }
    struct epoll_event lev = { .events = EPOLLIN, .data.fd = server_fd };
    epoll_ctl(g_epfd, EPOLL_CTL_ADD, server_fd, &lev);
    if (g_wake_fd >= 0) {
        struct epoll_event wev = { .events = EPOLLIN, .data.fd = g_wake_fd };
        epoll_ctl(g_epfd, EPOLL_CTL_ADD, g_wake_fd, &wev);
    }

    while (1) {
        /* Graceful exit requested by SIGINT/SIGTERM, do the work here
         * instead of the signal handler context */
        if (shutdown_requested) {
            evq_request_stop();
            for (int c = 0; c < core_n; c++) pthread_join(core_tid[c], NULL);
            evq_discard();
            perform_graceful_shutdown();
        }
        /* RELOAD] */
        if (reload_cfg_requested) {
            SRV_LOCK();
            reload_cfg_requested = 0;
            log_event("INFO", -1, NULL, 0, "SIGHUP received, reloading configuration...");

            /* Snapshot current values for change reporting */
            int    old_max_alerts        = max_alerts;
            int    old_sync_interval     = sync_interval;
            int    old_vacuum_threshold  = vacuum_threshold;
            int    old_max_alert_ttl     = max_alert_ttl;
            int    old_max_clients       = max_clients;
            int old_vacuum_check_interval = vacuum_check_interval;
            int old_chain_audit_interval  = chain_audit_interval;
            size_t old_max_log_size      = max_log_size;
            size_t old_max_message_size  = max_message_size;
            char   old_log_level[32];
            strncpy(old_log_level, log_level, sizeof(old_log_level) - 1);
            old_log_level[sizeof(old_log_level) - 1] = '\0';

            int p_tmp, ma_tmp, mc_tmp, vt_tmp, si_tmp, ttl_tmp, db_tmp, vci_tmp, cai_tmp;
            size_t mls_tmp, mms_tmp;
            char lvl_tmp[32];

            read_config(config_file_path, &p_tmp, &ma_tmp, &mc_tmp, &mls_tmp, lvl_tmp,
                        &mms_tmp, &db_tmp, &vt_tmp, &si_tmp, &ttl_tmp, &vci_tmp, &cai_tmp);

            max_alerts       = ma_tmp;
            sync_interval    = si_tmp;
            vacuum_threshold = vt_tmp;
            vacuum_check_interval = vci_tmp;
            chain_audit_interval = cai_tmp;
            max_alert_ttl    = ttl_tmp;
            max_log_size     = mls_tmp;
            max_message_size = mms_tmp;
            strncpy(log_level, lvl_tmp, 31);
            log_level[31] = '\0';

            /* max_clients: allow both increase and decrease, capped by the
             * pool allocated at startup (RLIMIT-aware). */
            if (mc_tmp > g_conn.capacity) {
                log_event("WARN", -1, NULL, 0,
                          "max_clients %d exceeds startup capacity %d (ulimit), keeping %d",
                          mc_tmp, g_conn.capacity, max_clients);
                mc_tmp = max_clients;
            }
            if (mc_tmp < 1) mc_tmp = 1;
            if (mc_tmp < max_clients) {
                /* Slots beyond the new limit are no longer serviced — close them cleanly */
                for (int i = mc_tmp; i < max_clients; i++) {
                    if (g_conn.client_sockets[i] > 0) {
                        log_event("INFO", g_conn.client_sockets[i],
                                  g_conn.subscribers[i].ip_address, g_conn.subscribers[i].port,
                                  "Closing connection due to max_clients decrease (%d -> %d)",
                                  old_max_clients, mc_tmp);
                        cleanup_subscriber(i);
                    }
                }
            }
            max_clients = mc_tmp;

            if (p_tmp != port) {
                log_event("WARN", -1, NULL, 0,
                          "port change (%d -> %d) requires full restart. Ignoring.",
                          port, p_tmp);
            }
            if (db_tmp != use_disk_db) {
                log_event("WARN", -1, NULL, 0,
                          "use_disk_db change requires full restart. Ignoring.");
            }

            /* Per-parameter change log */
            if (old_max_alerts != max_alerts)
                log_event("INFO", -1, NULL, 0, "  max_alerts: %d -> %d", old_max_alerts, max_alerts);
            if (old_max_alert_ttl != max_alert_ttl)
                log_event("INFO", -1, NULL, 0, "  max_alert_ttl: %d -> %d", old_max_alert_ttl, max_alert_ttl);
            if (old_max_clients != max_clients)
                log_event("INFO", -1, NULL, 0, "  max_clients: %d -> %d", old_max_clients, max_clients);
            if (old_max_log_size != max_log_size)
                log_event("INFO", -1, NULL, 0, "  max_log_size: %zu MB -> %zu MB",
                          old_max_log_size / (1024 * 1024), max_log_size / (1024 * 1024));
            if (old_max_message_size != max_message_size)
                log_event("INFO", -1, NULL, 0, "  max_message_size: %zu MB -> %zu MB",
                          old_max_message_size / (1024 * 1024), max_message_size / (1024 * 1024));
            if (old_vacuum_threshold != vacuum_threshold)
                log_event("INFO", -1, NULL, 0, "  vacuum_threshold_percent: %d -> %d",
                          old_vacuum_threshold, vacuum_threshold);
            if (old_sync_interval != sync_interval)
                log_event("INFO", -1, NULL, 0, "  sync_interval: %d -> %d", old_sync_interval, sync_interval);
            if (strcasecmp(old_log_level, log_level) != 0)
                log_event("INFO", -1, NULL, 0, "  log_level: %s -> %s", old_log_level, log_level);
            if (old_vacuum_check_interval != vacuum_check_interval)
                log_event("INFO", -1, NULL, 0, "  vacuum_check_interval: %d -> %d sec", old_vacuum_check_interval, vacuum_check_interval);
            if (old_chain_audit_interval != chain_audit_interval)
                log_event("INFO", -1, NULL, 0, "  chain_audit_interval: %d -> %d sec", old_chain_audit_interval, chain_audit_interval);

            log_event("INFO", -1, NULL, 0,
                      "Configuration reloaded. max_message_size=%zu MB, max_clients=%d, "
                      "sync_interval=%d, log_level=%s, vacuum_threshold=%d%%",
                      max_message_size / (1024 * 1024), max_clients,
                      sync_interval, log_level, vacuum_threshold);

            SRV_UNLOCK();   /* storage access below: SHARD->SRV order */
            /* --- Force vacuum pass after reload (new threshold / disk bloat) --- */
            if (use_disk_db && storage_total_recipients() > 0) {
                for (int sh = 0; sh < g_num_shards; sh++) {
                shard_lock(sh);
                for (int r = 0; r < g_shards[sh].storage.recipient_count; r++) {
                    StorageCtx *st = &g_shards[sh].storage;
                    Recipient *rec = &st->recipients[r];
                    if (rec->fd < 0 && rec->count == 0)
                        continue;
                    int waste_limit = (max_alerts * vacuum_threshold) / 100;
                    if (waste_limit < 1)
                        waste_limit = 1;
                    bool by_count = (rec->waste_count >= waste_limit);
                    bool by_size  = false;
                    if (rec->fd >= 0) {
                        struct stat st;
                        if (fstat(rec->fd, &st) == 0) {
                            size_t disk = (size_t)st.st_size;
                            /* диск заметно больше логически используемых данных */
                            by_size = (disk > rec->used_size * 2 &&
                                       disk > 4 * 1024 * 1024);
                        }
                    }
                    if (by_count || by_size) {
                        log_event("INFO", -1, NULL, 0,
                                  "Reload vacuum: recipient waste=%d limit=%d "
                                  "used=%zu (by_count=%d by_size=%d)",
                                  rec->waste_count, waste_limit, rec->used_size,
                                  (int)by_count, (int)by_size);
                        alert_db_sync(rec);
                    }
                }
                shard_unlock(sh);
                }
            }
        }

        SRV_LOCK();

        /* Dynamic timeout calculation */
        time_t logical_now = get_cluster_logical_time_guarded();
        static time_t last_maintenance = 0;
        if (last_maintenance == 0) last_maintenance = logical_now;
        int elapsed = (int)(logical_now - last_maintenance);
        int seconds_to_next_sync = sync_interval - elapsed;
        if (seconds_to_next_sync < 0) seconds_to_next_sync = 0;
        int timeout_ms = (seconds_to_next_sync > 5 ? 5 : seconds_to_next_sync) * 1000;

        /* Attempt to connect to peers (non-blocking) */
        uint64_t t_peers = metrics_now_us();
        try_connect_peers();
        metrics_record(NULL, &m_connect_peers_us_total, &m_connect_peers_us_max, metrics_now_us() - t_peers);

        /* Paused frames (queue backpressure) need a quick retry tick. */
        for (int i = 0; i < max_clients; i++) {
            if (g_conn.subscribers[i].frame_pending) { timeout_ms = 10; break; }
        }

        /* Sync the interest list: EPOLLOUT only while output is pending,
         * EPOLLIN dropped once close_after_send is set. */
        for (int i = 0; i < max_clients; i++) {
            sd = g_conn.client_sockets[i];
            if (sd <= 0) continue;
            Subscriber *s = &g_conn.subscribers[i];
            uint32_t want = s->close_after_send ? 0 : EPOLLIN;
            if (has_pending_data(i)) want |= EPOLLOUT;
            if (want != s->ep_events) {
                struct epoll_event cev = { .events = want, .data.fd = sd };
                int rc = epoll_ctl(g_epfd, EPOLL_CTL_MOD, sd, &cev);
                /* Outbound peer sockets are created outside accept; register
                 * them lazily on their first interest change. */
                if (rc != 0 && errno == ENOENT)
                    rc = epoll_ctl(g_epfd, EPOLL_CTL_ADD, sd, &cev);
                if (rc == 0)
                    s->ep_events = want;
            }
        }
        SRV_UNLOCK();

        int n_evs = epoll_wait(g_epfd, evs, 512, timeout_ms);
        if (n_evs < 0) {
            if (errno == EINTR) continue;
            log_event("ERROR", -1, NULL, 0, "epoll_wait error: %s", strerror(errno));
            continue;
        }

        /* Checking the timeout and service */
        if ((logical_now - last_maintenance) >= sync_interval) {
            uint64_t t_maint = metrics_now_us();
            run_global_maintenance();
            metrics_record(NULL, &m_maint_us_total, &m_maint_us_max, metrics_now_us() - t_maint);
            last_maintenance = logical_now;
        }

        /* --- УМНЫЙ ФОНОВЫЙ ВАКУУМ --- */
        static time_t last_vacuum_check = 0;
        if (last_vacuum_check == 0) last_vacuum_check = logical_now;
        if ((logical_now - last_vacuum_check) >= vacuum_check_interval) {
            if (use_disk_db && storage_total_recipients() > 0) {
                uint64_t t_vac = metrics_now_us();
                alert_db_background_vacuum();
                metrics_record(NULL, &m_vacuum_us_total, &m_vacuum_us_max, metrics_now_us() - t_vac);
            }
            last_vacuum_check = logical_now;
        }

        /* Drain the core->conn wake pipe (queued replies to flush). */
        for (int k = 0; k < n_evs; k++) {
            if (g_wake_fd >= 0 && evs[k].data.fd == g_wake_fd) {
                uint64_t drains;
                while (read(g_wake_fd, &drains, sizeof(drains)) == sizeof(drains)) {}
            }
        }

        /* Handle new incoming connections (drain the accept queue).
         * Slot initialization is conn-owned but visible to workers via
         * client_sockets, so it runs under SRV. */
        SRV_LOCK();
        for (int k = 0; k < n_evs; k++) {
            if (evs[k].data.fd != server_fd) continue;
            for (;;) {
                new_socket = accept(server_fd, (struct sockaddr *)&address,
                                    (socklen_t*)&addrlen);
                if (new_socket < 0) {
                    if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                        log_event("ERROR", -1, NULL, 0, "Accept failed: %s", strerror(errno));
                    break;
                }
                int flags = fcntl(new_socket, F_GETFL, 0);
                if (flags == -1 || fcntl(new_socket, F_SETFL, flags | O_NONBLOCK) == -1) {
                    log_event("ERROR", new_socket, inet_ntoa(address.sin_addr), ntohs(address.sin_port), "fcntl O_NONBLOCK failed");
                    close(new_socket);
                    continue;
                }

                int i = conn_slot_alloc();
                if (i >= 0) {
                        g_conn.client_sockets[i] = new_socket;
                        conn_fd_slot_map(new_socket, i);
                        g_conn.subscribers[i].sock = new_socket;
                        inet_ntop(AF_INET, &address.sin_addr, g_conn.subscribers[i].ip_address, INET_ADDRSTRLEN);

                        /* [NODE LINKING & PORT AUTO-CORRECTION]
                         * Bind a pointer to the mesh node and take the logical port. */
                        /* Keep the real source port; the logical peer port is
                         * applied once the connection authenticates as a peer. */
                        int display_port = ntohs(address.sin_port);
                        srv_enter();
                        g_conn.subscribers[i].node_ptr = NULL;
                        for (int n = 0; n < cluster_node_count; n++) {
                            if (mesh_addr_compare(&cluster_nodes[n], g_conn.subscribers[i].ip_address)) {
                                g_conn.subscribers[i].node_ptr = &cluster_nodes[n];
                                break;
                            }
                        }
                        g_conn.subscribers[i].port = display_port;
                        srv_leave();
                        g_conn.subscribers[i].connect_time = time(NULL);
                        g_conn.subscribers[i].out_head = NULL;
                        g_conn.subscribers[i].out_tail = NULL;
                        g_conn.subscribers[i].read_state = READ_LEN;
                        g_conn.subscribers[i].expected_msg_len = 0;
                        g_conn.subscribers[i].in_buffer = NULL;
                        g_conn.subscribers[i].in_pos = 0;
                        g_conn.subscribers[i].mode = 0;
                        g_conn.subscribers[i].type = SUB_TYPE_CLIENT;
                        g_conn.subscribers[i].auth_state = AUTH_NONE;
                        g_conn.subscribers[i].last_repl_id = 0;
                        g_conn.subscribers[i].chain_sync_active = false;
                        g_conn.subscribers[i].chain_sync_started_at = 0;
                        g_conn.subscribers[i].chain_sync_pending = false;
                        g_conn.subscribers[i].pubkey_hash[0] = '\0';
                        g_conn.subscribers[i].close_after_send = false;

                        struct epoll_event cev = { .events = EPOLLIN, .data.fd = new_socket };
                        if (epoll_ctl(g_epfd, EPOLL_CTL_ADD, new_socket, &cev) == 0)
                            g_conn.subscribers[i].ep_events = EPOLLIN;

                        log_event("DEBUG", new_socket, g_conn.subscribers[i].ip_address, g_conn.subscribers[i].port, "New connection");
                } else {
                    fprintf(stderr, "REJECT diag: slot=%d top=%d cap=%d maxc=%d\n",
                            i, g_conn.slot_top, g_conn.capacity, max_clients);
                    char *error_msg = "Error: Too many clients\n";
                    send(new_socket, error_msg, strlen(error_msg), 0);
                    log_event("WARN", new_socket, inet_ntoa(address.sin_addr), ntohs(address.sin_port), "Connection refused: MAX_CLIENTS reached");
                    close(new_socket);
                }
            }
        }
        SRV_UNLOCK();

        /* Process client activity for every reported descriptor. */
        for (int k = 0; k < n_evs; k++) {
            int efd = evs[k].data.fd;
            if (efd == server_fd || (g_wake_fd >= 0 && efd == g_wake_fd)) continue;
            int i = conn_find_slot_by_fd(efd);
            if (i < 0) continue;   /* slot already recycled */
            sd = efd;

            if (evs[k].events & (EPOLLOUT | EPOLLERR | EPOLLHUP)) {
                process_out(i, sd);
            }
            if (g_conn.client_sockets[i] <= 0) continue;
            if (evs[k].events & (EPOLLIN | EPOLLERR | EPOLLHUP)) {
                /* Whole conn-side framing step under SRV: core threads
                 * snapshot subscribers[] at dispatch and must not see a
                 * half-updated state machine. */
                SRV_LOCK();
                process_client_input(i, sd, server_fd);
                if (g_conn.client_sockets[i] > 0 && g_conn.subscribers[i].close_requested)
                    cleanup_subscriber(i);
                SRV_UNLOCK();
            }
        }

        /* Paused frames (queue was full) must retry even when their socket
         * stays silent: the client is waiting for OUR reply, so no epoll
         * event will ever arrive to wake this up. timeout_ms is pinned to
         * 10ms while any frame is pending, making this sweep cheap. */
        for (int i = 0; i < max_clients; i++) {
            if (g_conn.subscribers[i].frame_pending && g_conn.client_sockets[i] > 0) {
                SRV_LOCK();
                process_client_input(i, g_conn.client_sockets[i], server_fd);
                SRV_UNLOCK();
            }
        }
    }
}
