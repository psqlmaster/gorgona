/* 
* BSD 3-Clause License
* Copyright (c) 2025, Alexander Shcheglov
* All rights reserved. 
*/
#include <stdlib.h>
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

int evq_push(EvKind kind, int slot, int fd, unsigned char *data, size_t len) {
    if (evq_count >= EVQ_CAP) return -1;
    Ev *e = &evq[(evq_head + evq_count) % EVQ_CAP];
    e->kind = kind;
    e->slot = slot;
    e->fd = fd;
    e->data = data;
    e->len = len;
    evq_count++;
    return 0;
}

size_t evq_depth(void) {
    return (size_t)evq_count;
}

void evq_run_all(void) {
    while (evq_count > 0) {
        Ev *e = &evq[evq_head];
        EvKind kind = e->kind;
        int slot = e->slot;
        int fd = e->fd;
        unsigned char *data = e->data;

        evq_head = (evq_head + 1) % EVQ_CAP;
        evq_count--;

        /* The connection may have been closed between framing and drain. */
        if (kind == EV_BINARY_FRAME) {
            if (g_conn.client_sockets[slot] == fd) {
                uint64_t t_cmd = metrics_now_us();
                handle_command(slot, (char *)data);
                metrics_record(&m_cmd_count, &m_cmd_us_total, &m_cmd_us_max,
                               metrics_now_us() - t_cmd);
            } else {
                log_event("DEBUG", fd, NULL, 0,
                          "Dropped event for closed slot %d", slot);
            }
        }
        free(data);
    }
}
