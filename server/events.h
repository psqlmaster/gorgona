/* 
* BSD 3-Clause License
* Copyright (c) 2025, Alexander Shcheglov
* All rights reserved. 
*/
#ifndef EVENTS_H
#define EVENTS_H

#include <stddef.h>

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

/* Dispatch and free every queued event (FIFO). */
void evq_run_all(void);

size_t evq_depth(void);

#endif /* EVENTS_H */
