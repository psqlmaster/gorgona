/* 
* client/peer_manager.c - Autonomous Connectivity Engine Implementation
* BSD 3-Clause License
* Copyright (c) 2025, Alexander Shcheglov
*
* Autonomous Connectivity & Node Selection Logic
* ----------------------------------------------
* This module implements a prioritized, high-performance connectivity engine 
* designed for distributed mesh networks. It ensures near-instantaneous 
* reconnection by following a tiered selection strategy:
*
* 1. FAST PATH (Sticky Node):
*    The engine first attempts to connect to the last successfully used node 
*    stored in /dev/shm/gorgona_sticky_node. This bypasses discovery delays 
*    and ensures session continuity with proven endpoints.
*
* 2. DISTRIBUTED PATH (Mesh Cache / PEX):
*    If the sticky node is unavailable, the engine probes peers learned via 
*    Peer Exchange (Gossip/PEX) stored in peers.cache. This facilitates 
*    load balancing and leverages network proximity scores.
*
* 3. FALLBACK PATH (Administrative Bootstrap):
*    The static IP/Port defined in /etc/gorgona/gorgona.conf acts as the 
*    final "safety net." It is used only when dynamic caches are empty 
*    or unreachable, serving as an entry point into the network.
*
* PENALTY & RESILIENCE ENGINE:
* To prevent CLI hangs during node failures, a persistent Exponential Backoff 
* system is implemented. Failed nodes are recorded in /dev/shm/gorgona_penalties. 
* Successive failures increase the "black-box" time (30s, 60s, 120s... up to 1hr), 
* ensuring that subsequent client calls skip dead nodes instantly without 
* waiting for socket timeouts.
*/

#define _GNU_SOURCE
#ifdef GORGONA_CLIENT
    #define MESH_LOG_LEVEL "DEBUG"
#else
    #define MESH_LOG_LEVEL "INFO"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/stat.h> 
#include <netdb.h>
#include <time.h>
#include "peer_manager.h"
#include "common.h" 

#define PENALTY_SHM_PATH "/dev/shm/gorgona_penalties"
#define INITIAL_PENALTY_SEC 30
#define MAX_PENALTY_SEC 3600

extern int verbose;
void trim_string(char *str); 

static PeerAddr known_peers[MAX_PEER_TARGETS];
/* Penalty table keyed by "ip:port": several endpoints may share one host */
static char penalty_keys[MAX_PEER_TARGETS][64];
static time_t penalty_until[MAX_PEER_TARGETS]; 
static int penalty_fails[MAX_PEER_TARGETS]; 
static int penalty_count = 0;
int peer_count = 0;
/* Endpoint of the most recently handed-out socket, for mark_bad_last */
static char last_conn[64] = "";

static void make_pkey(char *out, size_t n, const char *ip, int port) {
    snprintf(out, n, "%.45s:%d", ip ? ip : "?", port);
}

/**
 * Сохранение таблицы штрафов в файл (в /dev/shm)
 */
static void save_penalties() {
    FILE *fp = fopen(PENALTY_SHM_PATH, "w");
    if (!fp) return;
    for (int i = 0; i < penalty_count; i++) {
        fprintf(fp, "%s %ld %d\n", penalty_keys[i], (long)penalty_until[i], penalty_fails[i]);
    }
    fclose(fp);
    chmod(PENALTY_SHM_PATH, 0666);
}

/**
 * Загрузка таблицы штрафов из файла
 */
static void load_penalties() {
    FILE *fp = fopen(PENALTY_SHM_PATH, "r");
    if (!fp) {
        penalty_count = 0; // Если файла нет, сбрасываем счетчик в текущей памяти
        return;
    }
    
    int count = 0;
    char key_buf[64];
    long until_val;
    int fails_val;

    while (count < MAX_PEER_TARGETS && 
           fscanf(fp, "%63s %ld %d", key_buf, &until_val, &fails_val) == 3) {
        strncpy(penalty_keys[count], key_buf, sizeof(penalty_keys[count]) - 1);
        penalty_keys[count][sizeof(penalty_keys[count]) - 1] = '\0';
        penalty_until[count] = (time_t)until_val;
        penalty_fails[count] = fails_val;
        count++;
    }
    penalty_count = count;
    fclose(fp);
}

static bool is_penalized(const char *key) {
    time_t now = time(NULL);
    for (int i = 0; i < penalty_count; i++) {
        if (strcmp(penalty_keys[i], key) == 0) {
            if (now < penalty_until[i]) return true;
            return false;
        }
    }
    return false;
}

/* Creates gorgona_data_dir (and missing parents) so sticky_node,
 * peers.cache and history.log are not silently lost. */
static void ensure_data_dir(void) {
    char path[256];
    strncpy(path, gorgona_data_dir, sizeof(path) - 1);
    path[sizeof(path) - 1] = '\0';

    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/') path[--len] = '\0';

    for (char *p = path + 1; ; p++) {
        if (*p != '/' && *p != '\0') continue;
        char saved = *p;
        *p = '\0';
        if (mkdir(path, 0755) != 0 && errno != EEXIST && verbose)
            fprintf(stderr, "Mesh: cannot create data_dir '%s': %s\n", path, strerror(errno));
        *p = saved;
        if (saved == '\0') break;
    }
}

/* Resolves a peer address to numeric IPv4. Names are looked up once per
 * load pass (connect path, not the frame receive path); failures retry on
 * the next session_open because they simply never enter the table. */
static bool resolve_peer(const char *addr, char *out, size_t outlen) {
    struct in_addr tmp;
    if (inet_pton(AF_INET, addr, &tmp) == 1) {
        strncpy(out, addr, outlen - 1);
        out[outlen - 1] = '\0';
        return true;
    }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    bool ok = false;
    if (getaddrinfo(addr, NULL, &hints, &res) == 0 && res && res->ai_addr) {
        struct sockaddr_in *sa = (struct sockaddr_in *)res->ai_addr;
        if (inet_ntop(AF_INET, &sa->sin_addr, out, outlen)) ok = true;
    }
    if (res) freeaddrinfo(res);
    return ok;
}

/**
 * Helper to add unique peer addresses and prevent duplicates.
 */
static void add_peer(const char *ip, int port) {
    if (peer_count >= MAX_PEER_TARGETS || !ip) return;
    
    char clean_ip[64];
    strncpy(clean_ip, ip, sizeof(clean_ip)-1);
    clean_ip[sizeof(clean_ip)-1] = '\0';
    trim_string(clean_ip);
    if (clean_ip[0] == '\0') return;

    /* FQDN candidates are stored resolved: probing, sticky and the penalty
     * box all work with numeric IPv4 only */
    char resolved[INET_ADDRSTRLEN];
    if (!resolve_peer(clean_ip, resolved, sizeof(resolved))) {
        if (verbose) printf("Mesh: cannot resolve peer '%s', skipped\n", clean_ip);
        return;
    }

    for (int i = 0; i < peer_count; i++) {
        if (strcmp(known_peers[i].ip, resolved) == 0 && known_peers[i].port == port) return;
    }

    strncpy(known_peers[peer_count].ip, resolved, INET_ADDRSTRLEN - 1);
    known_peers[peer_count].ip[INET_ADDRSTRLEN - 1] = '\0';
    known_peers[peer_count].port = port;
    peer_count++;
}

/* Adds the static "peers = ip:port,..." list from the config as
 * failover candidates (needed when PEX addresses are unreachable). */
static void add_static_peers(Config *config) {
    for (int i = 0; i < config->static_peer_count; i++) {
        char entry[64];
        strncpy(entry, config->static_peers[i], sizeof(entry) - 1);
        entry[sizeof(entry) - 1] = '\0';
        char *colon = strrchr(entry, ':');
        if (!colon) continue;
        *colon = '\0';
        add_peer(entry, atoi(colon + 1));
    }
}

void peer_manager_load_cache(Config *config) {
    ensure_data_dir();
    peer_count = 0;
    memset(known_peers, 0, sizeof(known_peers));
    /* КРИТИЧНО: Загружаем штрафы из SHM сразу при старте */
    load_penalties();
    /* Case A: Legacy mode fallback */
    if (config->sync_psk[0] == '\0') {
        if (config->server_ip[0] != '\0') {
            add_peer(config->server_ip, config->server_port);
        }
        add_static_peers(config);
        return; 
    }
    /* Case B: Smart Mesh mode */
    /* PRIORITY 1: Distributed Intelligence (Gossip Cache) */
    char peers_cache_path[512];
    snprintf(peers_cache_path, sizeof(peers_cache_path), "%s/peers.cache", gorgona_data_dir);
    FILE *fp = fopen(peers_cache_path, "r"); 
    if (fp) {
        char line[128];
        while (fgets(line, sizeof(line), fp) && peer_count < MAX_PEER_TARGETS) {
            trim_string(line);
            char *colon = strchr(line, ':');
            if (colon) {
                *colon = '\0';
                add_peer(line, atoi(colon + 1));
            }
        }
        fclose(fp);
    }
    /* PRIORITY 2: Administrative Bootstrap (Static IP из конфига) */
    if (config->server_ip[0] != '\0') {
        add_peer(config->server_ip, config->server_port);
    }
    add_static_peers(config);
    if (verbose) {
        printf("Mesh Status: Orchestration candidates loaded (Count: %d, Head: %s)\n", 
               peer_count, peer_count > 0 ? known_peers[0].ip : "None");
    }
}

/**
 * Сброс счетчика ошибок при успешном подключении.
 */
static void reset_penalty(const char *key) {
    bool changed = false;
    for (int i = 0; i < penalty_count; i++) {
        if (strcmp(penalty_keys[i], key) == 0) {
            if (penalty_fails[i] > 0) {
                penalty_fails[i] = 0;
                penalty_until[i] = 0;
                changed = true;
            }
            break;
        }
    }
    if (changed) save_penalties();
}

/**
 * High-performance connection selector.
 * 
 * Logic:
 * 1. Пытается подключиться к 'Sticky' ноде (последней успешной).
 * 2. Если 'Sticky' нет или она недоступна, перебирает кандидатов из Mesh/Config.
 * 3. Пропускает ноды, находящиеся под "штрафом" (Penalty Box).
 */
int peer_manager_get_best_connection(void) {
    int winner = -1, wfd = -1;
    char sticky_ip[INET_ADDRSTRLEN] = "";
    int sticky_port = 0;
    bool has_sticky = false;

    char sticky_path[512];
    snprintf(sticky_path, sizeof(sticky_path), "%s/sticky_node", gorgona_data_dir);
    int s_fd = open(sticky_path, O_RDONLY);
    if (s_fd >= 0) {
        char buf[64];
        ssize_t n = read(s_fd, buf, sizeof(buf)-1);
        close(s_fd);
        if (n > 0) {
            buf[n] = '\0';
            char *colon = strchr(buf, ':');
            if (colon) {
                *colon = '\0';
                strncpy(sticky_ip, buf, INET_ADDRSTRLEN - 1);
                sticky_port = atoi(colon + 1);
                /* Если нода не в бане — пометим как рабочую */
                char sticky_key[64];
                make_pkey(sticky_key, sizeof(sticky_key), sticky_ip, sticky_port);
                if (!is_penalized(sticky_key)) {
                    has_sticky = true;
                }
            }
        }
    }

    /* 
     * FAST PATH:
     * Пробуем Sticky-ноду в первую очередь. 
     * Мы НЕ делаем Migration Check здесь, чтобы не тратить время на мертвые приоритетные ноды.
     */
    if (has_sticky) {
        if (verbose) printf("Mesh: Trying sticky node [%s:%d]\n", sticky_ip, sticky_port);
        int sd = connect_with_timeout(sticky_ip, sticky_port, PROBE_TIMEOUT_MS);
        if (sd >= 0) {
            char sticky_key[64];
            make_pkey(sticky_key, sizeof(sticky_key), sticky_ip, sticky_port);
            reset_penalty(sticky_key);
            snprintf(last_conn, sizeof(last_conn), "%s", sticky_key);
            return sd;
        }
        /* Sticky подвела — наказываем её */
        peer_manager_mark_bad(sticky_ip, sticky_port);
    }

    /* 
     * SLOW PATH: 
     * Перебор кандидатов (здесь и происходит Migration или Fallback)
     */
    if (peer_count == 0) return -1;

    /* 
     * SLOW PATH: every candidate gets a non-blocking connect and all
     * sockets are waited together; the first success wins. Dead nodes no
     * longer cost one serial timeout each.
     */
    int cand[MAX_PEER_TARGETS], cand_fd[MAX_PEER_TARGETS], nfd = 0;
    /* Second pass ignores the penalty box: with every candidate penalized
     * the client must still probe, otherwise a recovered node stays locked out */
    for (int pass = 0; pass < 2 && nfd == 0; pass++) {
    for (int i = 0; i < peer_count && nfd < MAX_PEER_TARGETS; i++) {
        char cand_key[64];
        make_pkey(cand_key, sizeof(cand_key), known_peers[i].ip, known_peers[i].port);
        if (pass == 0 && is_penalized(cand_key)) continue;
        if (strcmp(known_peers[i].ip, sticky_ip) == 0) continue;
        struct sockaddr_in sa = {0};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(known_peers[i].port);
        if (inet_pton(AF_INET, known_peers[i].ip, &sa.sin_addr) != 1) continue;
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) continue;
        fcntl(fd, F_SETFL, O_NONBLOCK);
        if (connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0) {
            winner = i; wfd = fd; /* immediate accept (loopback/LAN) */
            break;
        }
        if (errno != EINPROGRESS) {
            close(fd);
            peer_manager_mark_bad(known_peers[i].ip, known_peers[i].port);
            continue;
        }
        cand[nfd] = i; cand_fd[nfd] = fd; nfd++;
    }
    }

    struct timeval tv = { PROBE_TIMEOUT_MS / 1000, (PROBE_TIMEOUT_MS % 1000) * 1000 };
    while (nfd > 0 && winner < 0) {
        fd_set wf; FD_ZERO(&wf);
        int maxfd = -1;
        for (int k = 0; k < nfd; k++) { FD_SET(cand_fd[k], &wf); if (cand_fd[k] > maxfd) maxfd = cand_fd[k]; }
        int r = select(maxfd + 1, NULL, &wf, NULL, &tv);
        if (r <= 0) break;
        for (int k = nfd - 1; k >= 0 && winner < 0; k--) {
            if (!FD_ISSET(cand_fd[k], &wf)) continue;
            int err = 0; socklen_t el = sizeof err;
            getsockopt(cand_fd[k], SOL_SOCKET, SO_ERROR, &err, &el);
            if (err == 0) { winner = cand[k]; wfd = cand_fd[k]; }
            else {
                peer_manager_mark_bad(known_peers[cand[k]].ip, known_peers[cand[k]].port);
                close(cand_fd[k]);
                cand_fd[k] = cand_fd[nfd - 1]; cand[k] = cand[nfd - 1]; nfd--;
            }
        }
    }
    if (winner < 0) { /* timeout: penalize everyone still pending */
        for (int k = 0; k < nfd; k++) {
            peer_manager_mark_bad(known_peers[cand[k]].ip, known_peers[cand[k]].port);
            close(cand_fd[k]);
        }
    } else {
        for (int k = 0; k < nfd; k++)
            if (cand_fd[k] != wfd) close(cand_fd[k]);
    }

    if (winner >= 0) {
        int fl = fcntl(wfd, F_GETFL, 0);
        fcntl(wfd, F_SETFL, fl & ~O_NONBLOCK);
        int nd = 1;
        setsockopt(wfd, IPPROTO_TCP, TCP_NODELAY, &nd, sizeof nd);
        if (verbose) printf("Mesh: Connected to [%s:%d]\n", known_peers[winner].ip, known_peers[winner].port);
        make_pkey(last_conn, sizeof(last_conn), known_peers[winner].ip, known_peers[winner].port);
        reset_penalty(last_conn);
        save_sticky_node(known_peers[winner].ip, known_peers[winner].port);
        return wfd;
    }

    return -1;
}

/**
 * Updates the peer cache with discovered nodes from Mesh gossip.
 */
void peer_manager_update_cache(const char *payload) {
    if (!payload || strlen(payload) == 0) return;

    char *list_start = strchr(payload, '|');
    if (!list_start) return;
    list_start++; 

    char peers_cache_path[512];
    snprintf(peers_cache_path, sizeof(peers_cache_path), "%s/peers.cache", gorgona_data_dir);
    FILE *fp = fopen(peers_cache_path, "a+"); 
    if (!fp) return;

    char *copy = strdup(list_start);
    char *token = strtok(copy, "|");

    while (token) {
        if (strchr(token, ':')) {
            fseek(fp, 0, SEEK_SET);
            char line[128];
            bool duplicate = false;
            while (fgets(line, sizeof(line), fp)) {
                trim_string(line);
                if (strcmp(line, token) == 0) { duplicate = true; break; }
            }

            if (!duplicate) {
                fseek(fp, 0, SEEK_END);
                fprintf(fp, "%s\n", token);
                if (verbose) printf("Mesh: Cached new peer via Gossip [%s]\n", token);
            }
        }
        token = strtok(NULL, "|");
    }

    fclose(fp);
    free(copy);
}

/**
 * Penalizes a node for protocol/auth failure to avoid retrying it.
 */
void peer_manager_mark_bad(const char *ip, int port) {
    if (!ip) return;
    char key[64];
    make_pkey(key, sizeof(key), ip, port);
    load_penalties(); /* Обновляем данные перед изменением */
    
    time_t now = time(NULL);
    int idx = -1;
    for (int i = 0; i < penalty_count; i++) {
        if (strcmp(penalty_keys[i], key) == 0) { idx = i; break; }
    }

    if (idx == -1 && penalty_count < MAX_PEER_TARGETS) {
        idx = penalty_count++;
        strncpy(penalty_keys[idx], key, sizeof(penalty_keys[idx]) - 1);
        penalty_keys[idx][sizeof(penalty_keys[idx]) - 1] = '\0';
        penalty_fails[idx] = 0;
    }

    if (idx != -1) {
        penalty_fails[idx]++;
        int delay = INITIAL_PENALTY_SEC * (1 << (penalty_fails[idx] - 1));
        if (delay > MAX_PENALTY_SEC) delay = MAX_PENALTY_SEC;

        penalty_until[idx] = now + delay;
        save_penalties(); /* Сразу сохраняем */
        
        if (verbose) printf("Mesh: Applied %ds penalty to %s\n", delay, key);
    }
    invalidate_sticky_node();
}

/* Penalize the endpoint of the most recently handed-out socket; protocol
 * failures know no port, the manager remembers which one it gave out. */
void peer_manager_mark_bad_last(void) {
    if (last_conn[0] == '\0') return;
    char copy[64];
    strncpy(copy, last_conn, sizeof(copy) - 1);
    copy[sizeof(copy) - 1] = '\0';
    char *colon = strrchr(copy, ':');
    if (!colon) return;
    *colon = '\0';
    peer_manager_mark_bad(copy, atoi(colon + 1));
}
