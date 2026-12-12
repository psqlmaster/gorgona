/*
 * client/client_session.c - shared connect/AUTH/send/ACK path for send operations
 * BSD 3-Clause License
 * Copyright (c) 2025, Alexander Shcheglov
 * All rights reserved.
 */

#define _XOPEN_SOURCE 700
#include "client_session.h"
#include "common.h"
#include "peer_manager.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <stdbool.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

extern int verbose;

static int readn(int fd, void *p, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, (char *)p + got, n - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static void set_recv_timeout(int fd, int sec) {
    struct timeval tv = { sec, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof tv);
}

/* Reads one length-prefixed frame into a malloc'd NUL-terminated buffer. */
static int read_frame(int sock, char **out, int timeout_sec) {
    *out = NULL;
    set_recv_timeout(sock, timeout_sec);
    uint32_t len_net;
    if (readn(sock, &len_net, 4)) return -1;
    size_t len = ntohl(len_net);
    if (len == 0 || len > 50u * 1024 * 1024) return -1;
    char *buf = malloc(len + 1);
    if (!buf) return -1;
    if (readn(sock, buf, len)) { free(buf); return -1; }
    buf[len] = '\0';
    *out = buf;
    return 0;
}

int session_open(Config *config, char *ip_out, size_t ip_len, SessionTimers *tm) {
    gettimeofday(&tm->t_start, NULL);
    bool l2_enabled = (config->sync_psk[0] != '\0');

    peer_manager_load_cache(config);
    int sock = peer_manager_get_best_connection();
    gettimeofday(&tm->t_conn, NULL);
    if (sock < 0) return -1;

    char ip[INET_ADDRSTRLEN] = "unknown";
    struct sockaddr_in pa;
    socklen_t pl = sizeof pa;
    if (getpeername(sock, (struct sockaddr *)&pa, &pl) == 0)
        inet_ntop(AF_INET, &pa.sin_addr, ip, sizeof ip);

    if (l2_enabled) {
        char auth_req[256];
        int al = snprintf(auth_req, sizeof auth_req, "AUTH|%s|0|0|0", config->sync_psk);
        uint32_t al_net = htonl(al);
        if (send(sock, &al_net, 4, MSG_NOSIGNAL) != 4 ||
            send(sock, auth_req, al, MSG_NOSIGNAL) != al) {
            peer_manager_mark_bad_last();
            close(sock);
            return -1;
        }
        char *resp = NULL;
        if (read_frame(sock, &resp, 10) == 0 && resp) {
            if (strstr(resp, "Error:")) {
                log_event("ERROR", -1, ip, 0, "Auth Error: %s", resp);
                free(resp);
                peer_manager_mark_bad_last();
                close(sock);
                return -1;
            }
            log_event("DEBUG", -1, ip, 0, "Mesh: Authentication successful (%s)", resp);
            free(resp);
        }
    }
    gettimeofday(&tm->t_auth, NULL);

    if (ip_out && ip_len) {
        strncpy(ip_out, ip, ip_len - 1);
        ip_out[ip_len - 1] = '\0';
    }
    return sock;
}

int session_send(int sock, const char *buf, size_t len, SessionTimers *tm) {
    uint32_t len_net = htonl((uint32_t)len);
    if (send(sock, &len_net, 4, MSG_NOSIGNAL) != 4) { gettimeofday(&tm->t_send, NULL); return -1; }

    size_t sent = 0;
    while (sent < len) {
        size_t chunk = (len - sent > 65536) ? 65536 : (len - sent);
        ssize_t w = send(sock, buf + sent, chunk, MSG_NOSIGNAL);
        if (w <= 0) { gettimeofday(&tm->t_send, NULL); return -1; }
        sent += (size_t)w;
    }
    gettimeofday(&tm->t_send, NULL);
    return 0;
}

int session_wait_ack(int sock, char **ack_out, SessionTimers *tm) {
    int rc = -1;
    *ack_out = NULL;
    for (;;) {
        char *frame = NULL;
        if (read_frame(sock, &frame, 10)) break;
        bool is_gossip = strncmp(frame, "MGMT|", 5) == 0;
        if (!is_gossip) { *ack_out = frame; rc = 0; break; }
        free(frame);
    }
    gettimeofday(&tm->t_ack, NULL);
    return rc;
}

void bench_emit(const SessionTimers *tm, long bytes) {
    if (!getenv("GORGONA_BENCH"))
        return;
#define BENCH_MS(a, b) (((b).tv_sec - (a).tv_sec) * 1000.0 + \
                        ((b).tv_usec - (a).tv_usec) / 1000.0)
    fprintf(stderr, "BENCH|%.2f|%.2f|%.2f|%.2f|%.2f|%ld\n",
            BENCH_MS(tm->t_start, tm->t_conn), BENCH_MS(tm->t_conn, tm->t_auth),
            BENCH_MS(tm->t_auth, tm->t_send), BENCH_MS(tm->t_send, tm->t_ack),
            BENCH_MS(tm->t_start, tm->t_ack), bytes);
#undef BENCH_MS
}
