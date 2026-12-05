/*
 * BSD 3-Clause License
 * Copyright (c) 2025, Alexander Shcheglov
 * All rights reserved.
 */

#ifndef CLIENT_SESSION_H
#define CLIENT_SESSION_H

#include <stddef.h>
#include <sys/time.h>
#include "config.h"

typedef struct {
    struct timeval t_start, t_conn, t_auth, t_send, t_ack;
} SessionTimers;

/* Mesh-aware connect plus L2 AUTH when a PSK is configured. Fills ip_out and
 * timers->t_start/t_conn/t_auth. Returns the socket or -1 (penalty applied). */
int session_open(Config *config, char *ip_out, size_t ip_len, SessionTimers *tm);

/* Length-prefixed frame write; fills tm->t_send. 0 on success, -1 on abort. */
int session_send(int sock, const char *buf, size_t len, SessionTimers *tm);

/* Waits up to 10s for the server ACK, skipping unsolicited MGMT/PEX gossip.
 * *ack_out is malloc'd NUL-terminated (caller frees). Fills tm->t_ack. */
int session_wait_ack(int sock, char **ack_out, SessionTimers *tm);

/* GORGONA_BENCH=1 machine-readable timing line: BENCH|connect|auth|send|ack|total ms,bytes */
void bench_emit(const SessionTimers *tm, long bytes);

#endif
