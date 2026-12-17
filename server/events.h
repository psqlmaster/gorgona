/* 
* BSD 3-Clause License
* Copyright (c) 2025, Alexander Shcheglov
* All rights reserved. 
*/
#ifndef EVENTS_H
#define EVENTS_H

#include <stddef.h>
#include <stdbool.h>

/* Typed events between the framing (connection) layer and storage handlers.
 * The conn layer parses a frame, transfers payload ownership to the queue;
 * the core drains it. Single-threaded for now, the same queue carries work
 * across the thread boundary in a later phase. */
typedef enum {
    EV_BINARY_FRAME   /* L1/MGMT binary frame, NUL-terminated payload */
} EvKind;

/* Takes ownership of data on success; on -1 the caller keeps and frees it.
 * fd is recorded so the drain can drop events whose connection died. */
int evq_push(EvKind kind, int slot, int fd, unsigned char *data, size_t len);

/* Drain and dispatch every queued event on the calling thread (FIFO).
 * Used by tests and the single-threaded fallback. */
void evq_run_all(void);

/* True when a push would fail (backpressure signal for the conn layer). */
bool evq_full(void);
bool evq_full_at(int qidx);

/* Shard-aware queue API: configure before any push, then route pushes to a
 * queue index (home slot % shards until hash routing lands in 6b). */
int  evq_set_shards(int n);          /* returns effective shard count */
int  evq_shard_count(void);
int  evq_push_at(int qidx, EvKind kind, int slot, int fd,
                 unsigned char *data, size_t len);

/* Free all queued payloads without dispatching (shutdown path). */
void evq_discard(void);

size_t evq_depth(void);

/* Re-initialize queue locks in a forked child (see server_install_postfork_reset). */
void evq_reinit_locks(void);

/* Core worker thread entry: waits on the queue and dispatches through the
 * registered hook so the caller can wrap it in the server state lock. */
typedef void (*core_dispatch_fn)(int slot, int fd, char *data);
void evq_set_dispatcher(core_dispatch_fn fn);
void *core_worker(void *arg);
void evq_request_stop(void);

#endif /* EVENTS_H */
