/* 
* BSD 3-Clause License
* Copyright (c) 2025, Alexander Shcheglov
* All rights reserved. 
*/
#include <stdlib.h>
#include <pthread.h>
#include "events.h"
#include "commands.h"
#include "metrics.h"
#include "gorgona_utils.h"

#define EVQ_CAP 2048

typedef struct {
    EvKind kind;
    int slot;
    int fd;
    unsigned char *data;
    size_t len;
} Ev;

static Ev evq[EVQ_CAP];
static int evq_head = 0;
static int evq_count = 0;
static bool core_stop = false;

/* Producer (conn thread) pushes, consumer (core thread) pops.
 * The lock is only held for queue bookkeeping: dispatch runs unlocked so a
 * full queue never waits on the core while the conn thread holds srv locks. */
static pthread_mutex_t evq_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t evq_not_empty = PTHREAD_COND_INITIALIZER;

int evq_push(EvKind kind, int slot, int fd, unsigned char *data, size_t len) {
    pthread_mutex_lock(&evq_lock);
    if (evq_count >= EVQ_CAP || core_stop) {
        pthread_mutex_unlock(&evq_lock);
        return -1;
    }
    Ev *e = &evq[(evq_head + evq_count) % EVQ_CAP];
    e->kind = kind;
    e->slot = slot;
    e->fd = fd;
    e->data = data;
    e->len = len;
    evq_count++;
    pthread_cond_signal(&evq_not_empty);
    pthread_mutex_unlock(&evq_lock);
    return 0;
}

size_t evq_depth(void) {
    pthread_mutex_lock(&evq_lock);
    size_t d = (size_t)evq_count;
    pthread_mutex_unlock(&evq_lock);
    return d;
}

bool evq_full(void) {
    pthread_mutex_lock(&evq_lock);
    bool f = (evq_count >= EVQ_CAP);
    pthread_mutex_unlock(&evq_lock);
    return f;
}

/* Pop one event; returns false when the queue is empty and wait is false,
 * or when shutdown was requested. Ownership of data transfers to caller. */
static bool evq_pop(Ev *out, bool wait) {
    pthread_mutex_lock(&evq_lock);
    while (evq_count == 0 && !core_stop) {
        if (!wait) {
            pthread_mutex_unlock(&evq_lock);
            return false;
        }
        pthread_cond_wait(&evq_not_empty, &evq_lock);
    }
    if (core_stop || evq_count == 0) {
        pthread_mutex_unlock(&evq_lock);
        return false;
    }
    *out = evq[evq_head];
    evq_head = (evq_head + 1) % EVQ_CAP;
    evq_count--;
    pthread_mutex_unlock(&evq_lock);
    return true;
}

/* Drain and free every queued event without dispatching (shutdown path). */
void evq_discard(void) {
    Ev e;
    while (evq_pop(&e, false)) {
        free(e.data);
    }
}

/* A slot may have been closed and reused by a new connection between
 * framing and dispatch; the recorded fd is the generation check. */
static bool ev_still_valid(const Ev *e) {
    return e->slot >= 0 && e->slot < max_clients &&
           g_conn.client_sockets[e->slot] == e->fd;
}

void evq_run_all(void) {
    Ev e;
    while (evq_pop(&e, false)) {
        if (e.kind == EV_BINARY_FRAME && ev_still_valid(&e)) {
            handle_command(e.slot, (char *)e.data);
        }
        free(e.data);
    }
}

/* Core worker: blocks on the queue, dispatches events one by one.
 * The caller-provided hook wraps dispatch in the server state lock. */
static core_dispatch_fn core_dispatch = NULL;

void evq_set_dispatcher(core_dispatch_fn fn) {
    core_dispatch = fn;
}

void evq_request_stop(void) {
    pthread_mutex_lock(&evq_lock);
    core_stop = true;
    pthread_cond_broadcast(&evq_not_empty);
    pthread_mutex_unlock(&evq_lock);
}

void *core_worker(void *arg) {
    (void)arg;
    for (;;) {
        Ev e;
        if (!evq_pop(&e, true)) return NULL;   /* stopped */
        if (e.kind == EV_BINARY_FRAME) {
            if (core_dispatch) core_dispatch(e.slot, e.fd, (char *)e.data);
            else if (ev_still_valid(&e)) handle_command(e.slot, (char *)e.data);
        }
        free(e.data);
    }
}
