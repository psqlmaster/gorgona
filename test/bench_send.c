/*
 * bench_send - test-only load generator and permutation replay tool.
 *
 * Modes:
 *   send    : client-auth connection, pipeline N SEND frames per worker,
 *             report aggregate msg/s (server-side scaling benchmark).
 *   capture : peer-auth connection, SYNC_RANGE|<hash>|0 per key, save every
 *             streamed REPL frame into a journal file.
 *   replay  : peer-auth connection, resend stored REPL frames; --shuffle
 *             reorders them (permutation-invariance gate for sharding).
 *
 * Wire formats mirror client/alert_send.c and server send_alert_to_peer().
 */
#define _XOPEN_SOURCE 700
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/select.h>
#include <dirent.h>
#include "encrypt.h"

static const char *g_host = "127.0.0.1";
static int g_port = 7777;
static const char *g_psk = "";
static const char *g_keys_dir = ".";
static int g_count = 100;
static int g_workers = 4;
static int g_batch = 32;
static long g_shuffle = 0;          /* 0 = keep file order */
static int g_max_alerts = 50;       /* must match server config for peer auth */
static int g_max_ttl = 86400;
static const char *g_journal = "journal.txt";
static int g_hold_sec = 5;
static int g_check_order = 0;       /* parse ACK ids, count order inversions */
static int g_single_key = 0;        /* pin every frame to one key (one shard) */
static int g_reuse_frames = 0;      /* encrypt once per key, resend raw (queue saturation) */
static int g_refresh_ts = 0;        /* rewrite timestamps on replay */

typedef struct { char **keys; int n; } keyset_t;   /* full paths to .pub */
static keyset_t g_keyset;

/* ---------- helpers ---------- */

static uint64_t xs_state;
static uint64_t xorshift64(void) {
    xs_state ^= xs_state << 13; xs_state ^= xs_state >> 7; xs_state ^= xs_state << 17;
    return xs_state;
}

static int tcp_connect(void) {
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(g_port);
    if (inet_pton(AF_INET, g_host, &a.sin_addr) != 1) return -1;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    if (connect(s, (struct sockaddr *)&a, sizeof a) != 0) { close(s); return -1; }
    return s;
}

static int write_all(int fd, const char *buf, size_t len) {
    while (len) {
        ssize_t w = send(fd, buf, len, MSG_NOSIGNAL);
        if (w <= 0) return -1;
        buf += w; len -= (size_t)w;
    }
    return 0;
}

static int read_n(int fd, void *p, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, (char *)p + got, n - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

/* Send one length-prefixed frame. */
static int send_frame(int fd, const char *body, size_t len) {
    uint32_t net = htonl((uint32_t)len);
    if (write_all(fd, (char *)&net, 4)) return -1;
    return write_all(fd, body, len);
}

/* Read one frame into malloc'd buffer (caller frees). NULL on error/timeout. */
static char *read_frame(int fd, int timeout_sec) {
    if (timeout_sec >= 0) {
        struct timeval tv = { timeout_sec, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    uint32_t net;
    if (read_n(fd, &net, 4)) return NULL;
    uint32_t len = ntohl(net);
    if (len == 0 || len > 64u * 1024 * 1024) return NULL;
    char *buf = malloc(len + 1);
    if (!buf) return NULL;
    if (read_n(fd, buf, len)) { free(buf); return NULL; }
    buf[len] = '\0';
    return buf;
}

static int auth(int fd, int as_peer) {
    char a[256];
    int al;
    if (as_peer)
        al = snprintf(a, sizeof a, "AUTH|%s|%d|%d|17799", g_psk, g_max_alerts, g_max_ttl);
    else
        al = snprintf(a, sizeof a, "AUTH|%s|0|0|0", g_psk);
    if (send_frame(fd, a, (size_t)al)) return -1;
    char *resp = read_frame(fd, 10);
    if (!resp || strstr(resp, "Error:")) { free(resp); return -1; }
    free(resp);
    return 0;
}

static void load_keys(void) {
    DIR *d = opendir(g_keys_dir);
    if (!d) { perror("keys-dir"); exit(1); }
    int cap = 64, n = 0;
    char **v = malloc(cap * sizeof(char *));
    struct dirent *de;
    while ((de = readdir(d))) {
        size_t l = strlen(de->d_name);
        if (l < 4 || strcmp(de->d_name + l - 4, ".pub")) continue;
        if (n == cap) { cap *= 2; v = realloc(v, cap * sizeof(char *)); }
        char path[4096];
        snprintf(path, sizeof path, "%s/%s", g_keys_dir, de->d_name);
        v[n++] = strdup(path);
    }
    closedir(d);
    if (!n) { fprintf(stderr, "no .pub keys in %s\n", g_keys_dir); exit(1); }
    g_keyset.keys = v; g_keyset.n = n;
}

/* ---------- mode: send ---------- */

typedef struct {
    int id;
    long done;
    long pairs;      /* consecutive ACK pairs compared */
    long inversions; /* pairs where the later ACK carries a smaller id */
} worker_t;

/* Pre-encrypt one SEND frame per key so the loop can resend without RSA */
static char **build_frames(size_t *lens) {
    char **fr = calloc(g_keyset.n, sizeof(char *));
    size_t *ln = lens ? lens : calloc(g_keyset.n, sizeof(size_t));
    time_t unlock = time(NULL), expire = unlock + 86400;
    for (int k = 0; k < g_keyset.n; k++) {
        char plain[128];
        snprintf(plain, sizeof plain, "reuse-%d", k);
        unsigned char *enc, *key, *iv, *tag; size_t el, kl, il, tl;
        if (encrypt_message(plain, &enc, &el, &key, &kl, &iv, &il, &tag, &tl,
                            g_keyset.keys[k], 0)) { free(fr); free(ln); return NULL; }
        FILE *fp = fopen(g_keyset.keys[k], "r");
        EVP_PKEY *pk = fp ? PEM_read_PUBKEY(fp, NULL, NULL, NULL) : NULL;
        if (fp) fclose(fp);
        size_t hl; unsigned char *ph = pk ? compute_pubkey_hash(pk, &hl, 0) : NULL;
        if (pk) EVP_PKEY_free(pk);
        char *eb = base64_encode(enc, el), *kb = base64_encode(key, kl);
        char *ib = base64_encode(iv, il), *tb = base64_encode(tag, tl);
        char *hb = ph ? base64_encode(ph, hl) : NULL;
        int len = snprintf(NULL, 0, "SEND|%s|%ld|%ld|%s|%s|%s|%s",
                           hb ? hb : "", (long)unlock, (long)expire, eb, kb, ib, tb);
        fr[k] = malloc(len + 1); ln[k] = len;
        snprintf(fr[k], len + 1, "SEND|%s|%ld|%ld|%s|%s|%s|%s",
                 hb ? hb : "", (long)unlock, (long)expire, eb, kb, ib, tb);
        free(hb); free(eb); free(kb); free(ib); free(tb); free(ph);
        free(enc); free(key); free(iv); free(tag);
    }
    if (!lens) free(ln);
    return fr;
}

static void *send_worker(void *arg) {
    worker_t *w = arg;
    int s = tcp_connect();
    if (s < 0 || auth(s, 0)) { fprintf(stderr, "worker %d: connect/auth failed\n", w->id); return NULL; }

    char **rframes = g_reuse_frames ? build_frames(NULL) : NULL;
    if (g_reuse_frames && !rframes) { fprintf(stderr, "worker %d: frame build failed\n", w->id); return NULL; }

    time_t unlock = time(NULL);
    time_t expire = unlock + 86400;
    char plain[128];

    for (long i = 0; i < g_count; i++) {
        int kidx;
        if (g_check_order && g_single_key) kidx = 0;
        else if (g_shuffle) kidx = (int)(xorshift64() % (uint64_t)g_keyset.n);
        else kidx = (int)((w->id * (long)g_count + i) % g_keyset.n);
        if (rframes) {
            if (send_frame(s, rframes[kidx], strlen(rframes[kidx]))) break;
            w->done++;
            goto drain;
        }
        snprintf(plain, sizeof plain, "bench-%d-%ld", w->id, i);

        unsigned char *enc, *key, *iv, *tag; size_t el, kl, il, tl;
        if (encrypt_message(plain, &enc, &el, &key, &kl, &iv, &il, &tag, &tl,
                            g_keyset.keys[kidx], 0)) {
            fprintf(stderr, "worker %d: encrypt failed\n", w->id); break;
        }
        size_t hl; unsigned char *ph = NULL;
        FILE *fp = fopen(g_keyset.keys[kidx], "r");
        EVP_PKEY *pk = fp ? PEM_read_PUBKEY(fp, NULL, NULL, NULL) : NULL;
        if (fp) fclose(fp);
        if (pk) { ph = compute_pubkey_hash(pk, &hl, 0); EVP_PKEY_free(pk); }
        if (!ph) { free(enc); free(key); free(iv); free(tag); break; }

        char *eb = base64_encode(enc, el), *kb = base64_encode(key, kl);
        char *ib = base64_encode(iv, il), *tb = base64_encode(tag, tl);
        char *hb = base64_encode(ph, hl);
        int len = snprintf(NULL, 0, "SEND|%s|%ld|%ld|%s|%s|%s|%s",
                           hb, (long)unlock, (long)expire, eb, kb, ib, tb);
        char *frame = malloc(len + 1);
        snprintf(frame, len + 1, "SEND|%s|%ld|%ld|%s|%s|%s|%s",
                 hb, (long)unlock, (long)expire, eb, kb, ib, tb);
        if (send_frame(s, frame, (size_t)len)) { free(frame); break; }
        free(frame);
        free(hb); free(eb); free(kb); free(ib); free(tb); free(ph);
        free(enc); free(key); free(iv); free(tag);
        w->done++;

drain:
        /* Drain server ACKs once per batch so the socket never wedges. */
        if (w->done % g_batch == 0) {
            unsigned long long prev = 0;
            int have_prev = 0;
            for (int b = 0; b < g_batch; b++) {
                char *ack = read_frame(s, 15);
                if (!ack) { w->done = -w->done; break; }
                if (g_check_order) {
                    unsigned long long id;
                    if (sscanf(ack, "Alert ID: %llu", &id) == 1) {
                        if (have_prev) { w->pairs++; if (id < prev) w->inversions++; }
                        prev = id; have_prev = 1;
                    }
                }
                free(ack);
            }
            if (w->done < 0) break;
        }
    }
    /* Drain any remaining ACKs. */
    while (w->done > 0) {
        char *ack = read_frame(s, 2);
        if (!ack) break;
        free(ack); w->done--;
    }
    close(s);
    return NULL; /* reuse frames intentionally leaked: one per worker, bounded */
}

static int mode_send(void) {
    pthread_t t[64];
    worker_t ws[64];
    if (g_workers > 64) g_workers = 64;
    struct timeval tv0; gettimeofday(&tv0, 0);
    for (int i = 0; i < g_workers; i++) {
        memset(&ws[i], 0, sizeof ws[i]);
        ws[i].id = i;
        pthread_create(&t[i], NULL, send_worker, &ws[i]);
    }
    long total = 0, pairs = 0, invs = 0;
    for (int i = 0; i < g_workers; i++) {
        pthread_join(t[i], NULL);
        if (ws[i].done > 0) total += ws[i].done;
        pairs += ws[i].pairs; invs += ws[i].inversions;
    }
    struct timeval tv1; gettimeofday(&tv1, 0);
    double dt = (tv1.tv_sec - tv0.tv_sec) + (tv1.tv_usec - tv0.tv_usec) / 1e6;
    printf("send: %ld frames in %.2fs = %.0f msg/s (%d workers)\n",
           total, dt, dt > 0 ? total / dt : 0.0, g_workers);
    if (g_check_order)
        printf("ack-order%s: %ld inversions / %ld pairs\n",
               g_single_key ? " (single-key)" : " (multi-key)", invs, pairs);
    return 0;
}

/* ---------- modes: capture / replay ---------- */

static char *hash_b64_of_key(const char *pub_path) {
    FILE *fp = fopen(pub_path, "r");
    if (!fp) return NULL;
    EVP_PKEY *pk = PEM_read_PUBKEY(fp, NULL, NULL, NULL);
    fclose(fp);
    if (!pk) return NULL;
    size_t hl; unsigned char *h = compute_pubkey_hash(pk, &hl, 0);
    EVP_PKEY_free(pk);
    if (!h) return NULL;
    char *b = base64_encode(h, hl);
    free(h);
    return b;
}

static int mode_capture(void) {
    int s = tcp_connect();
    if (s < 0 || auth(s, 1)) { fprintf(stderr, "capture: connect/peer-auth failed\n"); return 1; }
    FILE *out = fopen(g_journal, "w");
    long total = 0;
    for (int k = 0; k < g_keyset.n; k++) {
        char *hb = hash_b64_of_key(g_keyset.keys[k]);
        if (!hb) continue;
        char req[512];
        int len = snprintf(req, sizeof req, "SYNC_RANGE|%s|0", hb);
        free(hb);
        if (send_frame(s, req, (size_t)len)) break;
        /* Collect REPL frames until 3s of silence. */
        for (;;) {
            char *f = read_frame(s, 3);
            if (!f) break;
            if (strncmp(f, "REPL|", 5) == 0) { fprintf(out, "%s\n", f); total++; }
            free(f);
        }
    }
    fclose(out);
    close(s);
    printf("capture: %ld REPL frames -> %s\n", total, g_journal);
    return total > 0 ? 0 : 1;
}

static int mode_replay(void) {
    FILE *in = fopen(g_journal, "r");
    if (!in) { perror(g_journal); return 1; }
    char **lines = NULL; int n = 0, cap = 4096;
    lines = malloc(cap * sizeof(char *));
    char buf[256 * 1024];
    while (fgets(buf, sizeof buf, in)) {
        size_t l = strlen(buf);
        while (l && (buf[l-1] == '\n' || buf[l-1] == '\r')) buf[--l] = '\0';
        if (!l) continue;
        if (n == cap) { cap *= 2; lines = realloc(lines, cap * sizeof(char *)); }
        lines[n++] = strdup(buf);
    }
    fclose(in);

    if (g_shuffle) {
        xs_state = (uint64_t)g_shuffle * 88172645463325252ULL + 1;
        for (int i = n - 1; i > 0; i--) {
            int j = (int)(xorshift64() % (uint64_t)(i + 1));
            char *tmp = lines[i]; lines[i] = lines[j]; lines[j] = tmp;
        }
        printf("replay: shuffled %ld frames with seed %ld\n", (long)n, g_shuffle);
    }

    int s = tcp_connect();
    if (s < 0 || auth(s, 1)) { fprintf(stderr, "replay: connect/peer-auth failed\n"); return 1; }
    struct timeval tv0; gettimeofday(&tv0, 0);
    long sent = 0;
    for (int i = 0; i < n; i++) {
        char *line = lines[i];
        if (g_refresh_ts) {
            /* REPL|id|create|unlock|expire|active|... : replace fields 3-5. */
            static char buf[256 * 1024];
            char *d[5] = {NULL};
            char *p = line;
            for (int k = 0; k < 5 && p; k++) { d[k] = strchr(p, '|'); p = d[k] ? d[k] + 1 : NULL; }
            if (d[4]) {
                size_t head = (size_t)(d[1] - line) + 1;          /* "REPL|id|" */
                snprintf(buf, sizeof buf, "%.*s%ld|%ld|%ld",
                         (int)head, line, (long)time(NULL), (long)time(NULL),
                         (long)(time(NULL) + 86400));
                strcat(buf, d[4]);                                 /* "|active|..." */
                line = buf;
            }
        }
        if (send_frame(s, line, strlen(line))) break;
        sent++;
        if (sent % 256 == 0) {
            /* REPL produces no per-frame ACK on the server; just make sure
             * the socket is still alive by checking for error frames. */
            struct timeval tv = {0, 0};
            fd_set rf; FD_ZERO(&rf); FD_SET(s, &rf);
            if (select(s + 1, &rf, NULL, NULL, &tv) > 0) {
                char *f = read_frame(s, 0);
                free(f);   /* consume any unsolicited frame */
            }
        }
    }
    struct timeval tv1; gettimeofday(&tv1, 0);
    double dt = (tv1.tv_sec - tv0.tv_sec) + (tv1.tv_usec - tv0.tv_usec) / 1e6;
    printf("replay: %ld frames in %.2fs = %.0f frame/s\n", sent, dt, dt > 0 ? sent / dt : 0.0);
    /* Grace: let the server finish reading our last frames; closing right
     * after write would RST it mid-payload. Then keep the connection open
     * while the server drains its event queues (REPL has no per-frame ACK,
     * and cleanup on close discards undelivered frames). */
    for (;;) {
        char *f = read_frame(s, 2);
        if (!f) break;
        free(f);
    }
    if (g_hold_sec > 0) sleep(g_hold_sec);
    close(s);
    return sent == n ? 0 : 1;
}

/* ---------- main ---------- */

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : NULL;
    if (!mode || strcmp(mode, "--help") == 0) {
        fprintf(stderr, "usage: bench_send send|capture|replay [--host H] [--port P] [--psk S]\n"
                        "          --keys-dir D [--count N] [--workers W] [--batch B]\n"
                        "          [--shuffle SEED] [--journal FILE]\n");
        return 2;
    }
    for (int i = 2; i < argc; i++) {
        #define NEXT(s) do { if (++i >= argc) { fprintf(stderr, "%s needs a value\n", s); return 2; } } while (0)
        if (!strcmp(argv[i], "--host")) { NEXT("--host"); g_host = argv[i]; }
        else if (!strcmp(argv[i], "--port")) { NEXT("--port"); g_port = atoi(argv[i]); }
        else if (!strcmp(argv[i], "--psk")) { NEXT("--psk"); g_psk = argv[i]; }
        else if (!strcmp(argv[i], "--keys-dir")) { NEXT("--keys-dir"); g_keys_dir = argv[i]; }
        else if (!strcmp(argv[i], "--count")) { NEXT("--count"); g_count = atoi(argv[i]); }
        else if (!strcmp(argv[i], "--workers")) { NEXT("--workers"); g_workers = atoi(argv[i]); }
        else if (!strcmp(argv[i], "--batch")) { NEXT("--batch"); g_batch = atoi(argv[i]); }
        else if (!strcmp(argv[i], "--shuffle")) { NEXT("--shuffle"); g_shuffle = atol(argv[i]); }
        else if (!strcmp(argv[i], "--journal")) { NEXT("--journal"); g_journal = argv[i]; }
        else if (!strcmp(argv[i], "--max-alerts")) { NEXT("--max-alerts"); g_max_alerts = atoi(argv[i]); }
        else if (!strcmp(argv[i], "--max-ttl")) { NEXT("--max-ttl"); g_max_ttl = atoi(argv[i]); }
        else if (!strcmp(argv[i], "--refresh-ts")) { g_refresh_ts = 1; }
        else if (!strcmp(argv[i], "--check-ack-order")) { g_check_order = 1; }
        else if (!strcmp(argv[i], "--single-key")) { g_single_key = 1; }
        else if (!strcmp(argv[i], "--reuse-frames")) { g_reuse_frames = 1; }
        else if (!strcmp(argv[i], "--hold")) { NEXT("--hold"); g_hold_sec = atoi(argv[i]); }
        else { fprintf(stderr, "unknown arg %s\n", argv[i]); return 2; }
    }
    load_keys();
    xs_state = (uint64_t)time(NULL) ^ 0x9E3779B97F4A7C15ULL;
    if (!strcmp(mode, "send"))    return mode_send();
    if (!strcmp(mode, "capture")) return mode_capture();
    if (!strcmp(mode, "replay"))  return mode_replay();
    fprintf(stderr, "mode must be send|capture|replay\n");
    return 2;
}
