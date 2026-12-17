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
#include "snowflake.h"

#define EVQ_CAP 2048

typedef struct {
    EvKind kind;
    int slot;
    int fd;
    unsigned char *data;
    size_t len;
} Ev;

/* One bounded queue per shard worker. Queue count equals g_num_shards once
 * the storage lock is narrowed (Phase 6b); until then workers route by
 * connection home slot and dispatch still runs under the global srv lock. */
typedef struct {
    Ev ring[EVQ_CAP];
    int head;
    int count;
    pthread_mutex_t lock;
    pthread_cond_t not_empty;
} Queue;

static Queue queues[MAX_SHARDS];
static int qnum = 1;
static bool core_stop = false;

/* A slot may have been closed and reused by a new connection between
 * framing and dispatch; the recorded fd is the generation check. */
static bool ev_still_valid(const Ev *e) {
    return e->slot >= 0 && e->slot < max_clients &&
           g_conn.client_sockets[e->slot] == e->fd;
}

int evq_set_shards(int n) {
    if (n < 1) n = 1;
    if (n > MAX_SHARDS) n = MAX_SHARDS;
    qnum = n;
    for (int i = 0; i < n; i++) {
        pthread_mutex_init(&queues[i].lock, NULL);
        pthread_cond_init(&queues[i].not_empty, NULL);
    }
    return qnum;
}

int evq_shard_count(void) { return qnum; }

/* Child side of the metrics fork: drop locks inherited from dead threads. */
void evq_reinit_locks(void) {
    for (int i = 0; i < qnum; i++) {
        pthread_mutex_init(&queues[i].lock, NULL);
        pthread_cond_init(&queues[i].not_empty, NULL);
    }
}

int evq_push_at(int qidx, EvKind kind, int slot, int fd, unsigned char *data, size_t len) {
    if (qidx < 0 || qidx >= qnum) qidx = 0;
    Queue *q = &queues[qidx];
    pthread_mutex_lock(&q->lock);
    if (q->count >= EVQ_CAP || core_stop) {
        pthread_mutex_unlock(&q->lock);
        return -1;
    }
    Ev *e = &q->ring[(q->head + q->count) % EVQ_CAP];
    e->kind = kind;
    e->slot = slot;
    e->fd = fd;
    e->data = data;
    e->len = len;
    q->count++;
    pthread_cond_signal(&q->not_empty);
    pthread_mutex_unlock(&q->lock);
    return 0;
}

int evq_push(EvKind kind, int slot, int fd, unsigned char *data, size_t len) {
    return evq_push_at(0, kind, slot, fd, data, len);
}

size_t evq_depth(void) {
    size_t d = 0;
    for (int i = 0; i < qnum; i++) {
        pthread_mutex_lock(&queues[i].lock);
        d += (size_t)queues[i].count;
        pthread_mutex_unlock(&queues[i].lock);
    }
    return d;
}

bool evq_full_at(int qidx) {
    if (qidx < 0 || qidx >= qnum) qidx = 0;
    Queue *q = &queues[qidx];
    pthread_mutex_lock(&q->lock);
    bool f = (q->count >= EVQ_CAP);
    pthread_mutex_unlock(&q->lock);
    return f;
}

bool evq_full(void) { return evq_full_at(0); }

/* Pop one event from queue q; false when empty and !wait, or stopped. */
static bool evq_pop_q(Queue *q, Ev *out, bool wait) {
    pthread_mutex_lock(&q->lock);
    while (q->count == 0 && !core_stop) {
        if (!wait) {
            pthread_mutex_unlock(&q->lock);
            return false;
        }
        pthread_cond_wait(&q->not_empty, &q->lock);
    }
    if (core_stop || q->count == 0) {
        pthread_mutex_unlock(&q->lock);
        return false;
    }
    *out = q->ring[q->head];
    q->head = (q->head + 1) % EVQ_CAP;
    q->count--;
    pthread_mutex_unlock(&q->lock);
    return true;
}

void evq_discard(void) {
    Ev e;
    for (int i = 0; i < qnum; i++)
        while (evq_pop_q(&queues[i], &e, false))
            free(e.data);
}

void evq_run_all(void) {
    Ev e;
    for (int i = 0; i < qnum; i++)
        while (evq_pop_q(&queues[i], &e, false)) {
            if (e.kind == EV_BINARY_FRAME && ev_still_valid(&e))
                handle_command(e.slot, (char *)e.data);
            free(e.data);
        }
}

static core_dispatch_fn core_dispatch = NULL;

void evq_set_dispatcher(core_dispatch_fn fn) {
    core_dispatch = fn;
}

void evq_request_stop(void) {
    for (int i = 0; i < qnum; i++) {
        pthread_mutex_lock(&queues[i].lock);
        core_stop = true;
        pthread_cond_broadcast(&queues[i].not_empty);
        pthread_mutex_unlock(&queues[i].lock);
    }
}

void *core_worker(void *arg) {
    int qidx = (int)(intptr_t)arg;
    Queue *q = &queues[qidx];
    snowflake_set_worker((uint16_t)qidx);   /* per-worker unique ID stream */
    for (;;) {
        Ev e;
        if (!evq_pop_q(q, &e, true)) return NULL;   /* stopped */
        if (e.kind == EV_BINARY_FRAME) {
            if (core_dispatch) core_dispatch(e.slot, e.fd, (char *)e.data);
            else if (ev_still_valid(&e)) handle_command(e.slot, (char *)e.data);
        }
        free(e.data);
    }
}
