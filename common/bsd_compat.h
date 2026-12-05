#ifndef BSD_COMPAT_H
#define BSD_COMPAT_H

/*
 * Linux compatibility module for building gorgonad on BSD systems.
 * Provides the epoll and eventfd API surface used by the server reactor,
 * implemented over kqueue and a self-connected AF_UNIX datagram socket.
 * Include this header instead of <sys/epoll.h> and <sys/eventfd.h> when
 * compiling on non-Linux platforms.
 */

#include <sys/event.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* -------------------------------------------------------------------------- */
/* epoll over kqueue                                                          */
/* -------------------------------------------------------------------------- */

#define EPOLLIN      (1u << 0)
#define EPOLLOUT     (1u << 1)
#define EPOLLERR     (1u << 2)
#define EPOLLHUP     (1u << 3)
#define EPOLLRDHUP   (1u << 4)

#define EPOLL_CLOEXEC 0x80000 /* accepted and emulated via fcntl */

#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_MOD 2
#define EPOLL_CTL_DEL 3

typedef union epoll_data {
    void *ptr;
    int fd;
    uint32_t u32;
    uint64_t u64;
} epoll_data_t;

struct epoll_event {
    uint32_t events;
    epoll_data_t data;
};

/* Registered fds with their requested event mask (single epoll instance use case). */
static struct ep_kq_entry {
    int fd;
    uint32_t events;
} *ep_kq_map = NULL;
static size_t ep_kq_len = 0;
static size_t ep_kq_cap = 0;

static struct ep_kq_entry *ep_kq_find(int fd) {
    for (size_t i = 0; i < ep_kq_len; i++) {
        if (ep_kq_map[i].fd == fd) return &ep_kq_map[i];
    }
    return NULL;
}

static int ep_kq_put(int fd, uint32_t events) {
    struct ep_kq_entry *e = ep_kq_find(fd);
    if (e) { e->events = events; return 0; }
    if (ep_kq_len == ep_kq_cap) {
        size_t ncap = ep_kq_cap ? ep_kq_cap * 2 : 64;
        struct ep_kq_entry *nm = realloc(ep_kq_map, ncap * sizeof(*nm));
        if (!nm) return -1;
        ep_kq_map = nm;
        ep_kq_cap = ncap;
    }
    ep_kq_map[ep_kq_len].fd = fd;
    ep_kq_map[ep_kq_len].events = events;
    ep_kq_len++;
    return 0;
}

static void ep_kq_del_entry(int fd) {
    struct ep_kq_entry *e = ep_kq_find(fd);
    if (!e) return;
    *e = ep_kq_map[--ep_kq_len];
}

/* Arm or disarm both kqueue filters to match the requested mask. */
static int ep_kq_arm(int epfd, int fd, uint32_t events) {
    struct kevent changes[2];
    short rflag = (events & EPOLLIN) ? EV_ENABLE : EV_DISABLE;
    short wflag = (events & EPOLLOUT) ? EV_ENABLE : EV_DISABLE;

    EV_SET(&changes[0], fd, EVFILT_READ, EV_ADD | rflag, 0, 0, NULL);
    EV_SET(&changes[1], fd, EVFILT_WRITE, EV_ADD | wflag, 0, 0, NULL);
    return kevent(epfd, changes, 2, NULL, 0, NULL);
}

static int epoll_create1(int flags) {
    int epfd = kqueue();
    if (epfd >= 0 && (flags & EPOLL_CLOEXEC)) {
        fcntl(epfd, F_SETFD, FD_CLOEXEC);
    }
    return epfd;
}

static int epoll_ctl(int epfd, int op, int fd, struct epoll_event *ev) {
    switch (op) {
    case EPOLL_CTL_ADD: {
        if (!ev || ep_kq_find(fd)) { errno = EINVAL; return -1; }
        if (ep_kq_put(fd, ev->events) != 0) return -1;
        return ep_kq_arm(epfd, fd, ev->events);
    }
    case EPOLL_CTL_MOD: {
        struct ep_kq_entry *e = ep_kq_find(fd);
        if (!ev || !e) { errno = ENOENT; return -1; }
        e->events = ev->events;
        return ep_kq_arm(epfd, fd, ev->events);
    }
    case EPOLL_CTL_DEL: {
        struct kevent changes[2];
        EV_SET(&changes[0], fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
        EV_SET(&changes[1], fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
        /* One of the two filters may not be registered; ENOENT is fine. */
        kevent(epfd, changes, 2, NULL, 0, NULL);
        ep_kq_del_entry(fd);
        return 0;
    }
    default:
        errno = EINVAL;
        return -1;
    }
}

static int epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout_ms) {
    struct kevent ready[512];
    int nmax = maxevents < (int)(sizeof(ready) / sizeof(ready[0])) ?
               maxevents : (int)(sizeof(ready) / sizeof(ready[0]));
    struct timespec ts;
    struct timespec *tsp = NULL;

    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
        tsp = &ts;
    }

    int n = kevent(epfd, NULL, 0, ready, nmax, tsp);
    if (n < 0) {
        if (errno == EINTR) return 0;
        return -1;
    }

    /* Merge multiple filter hits on the same fd into one epoll_event. */
    int out = 0;
    for (int i = 0; i < n && out < maxevents; i++) {
        int fd = (int)ready[i].ident;
        uint32_t ev = 0;
        if (ready[i].filter == EVFILT_READ) ev |= EPOLLIN;
        if (ready[i].filter == EVFILT_WRITE) ev |= EPOLLOUT;
        if (ready[i].flags & EV_EOF) ev |= EPOLLHUP;
        if (ready[i].flags & EV_ERROR) ev |= EPOLLERR;

        int slot = -1;
        for (int j = 0; j < out; j++) {
            if (events[j].data.fd == fd) { slot = j; break; }
        }
        if (slot >= 0) {
            events[slot].events |= ev;
        } else {
            events[out].events = ev;
            events[out].data.fd = fd;
            out++;
        }
    }
    return out;
}

/* -------------------------------------------------------------------------- */
/* eventfd over a self-connected AF_UNIX SOCK_DGRAM socket                    */
/*                                                                            */
/* A datagram unix socket connected to itself gives loopback semantics:       */
/* write() enqueues an 8-byte counter message into the same socket's receive  */
/* queue, read() dequeues it, and kqueue reports EVFILT_READ when pending.    */
/* Message boundaries are preserved, matching eventfd's u64 read contract.    */
/* -------------------------------------------------------------------------- */

#define EFD_NONBLOCK 0x0001
#define EFD_CLOEXEC  0x0002

static int eventfd(unsigned int initval, int flags) {
    char path[64];
    struct sockaddr_un sa;
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    snprintf(path, sizeof(path), "/tmp/.gorgona_efd_%d_%d", (int)getpid(), rand());
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    strncpy(sa.sun_path, path, sizeof(sa.sun_path) - 1);

    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        int saved = errno;
        close(fd);
        unlink(path);
        errno = saved;
        return -1;
    }
    /* The inode is reachable via the open socket; the name is not needed. */
    unlink(path);

    if (flags & EFD_NONBLOCK) fcntl(fd, F_SETFL, O_NONBLOCK);
    if (flags & EFD_CLOEXEC)  fcntl(fd, F_SETFD, FD_CLOEXEC);

    if (initval) {
        uint64_t counter = initval;
        ssize_t ignored = write(fd, &counter, sizeof(counter));
        (void)ignored;
    }
    return fd;
}

#endif /* BSD_COMPAT_H */
