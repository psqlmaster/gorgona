/* 
* BSD 3-Clause License
* Copyright (c) 2025, Alexander Shcheglov
* All rights reserved. 
*/

#define _XOPEN_SOURCE 700
#include "encrypt.h"
#include "config.h"
#include "common.h"
#include "client_history.h"
#include "admin_mesh.h"
#include "peer_manager.h"
#include "file_sync.h"
#include "client_session.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <time.h>
#include <ctype.h>
#include <stdint.h>
#include <errno.h>
#include <signal.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/tcp.h>
#include <dirent.h>
#include <inttypes.h>
#include <fcntl.h>
#include <sys/wait.h> 
#include <ctype.h> 
#include <unistd.h>
#include <time.h>
// #define _POSIX_C_SOURCE 200809L
#define SNOWFLAKE_EPOCH 1735689600000ULL  /* 1 January 2025 в ms (из snowflake.h) */
#define STICKY_NODE_PATH "/dev/shm/gorgona_sticky_node"

typedef struct PendingAlert {
    char *pubkey_hash_b64;
    uint64_t id;
    time_t unlock_at;
    time_t expire_at;
    char *encrypted_text;
    char *encrypted_key;
    char *iv;
    char *tag;
    struct PendingAlert *next;
} PendingAlert;

static PendingAlert *pending_alerts = NULL;

/**
 * Escapes single quotes for shell safety.
 */
static void append_escaped(char **dst, const char *src) {
    while (*src) {
        if (*src == '\'') {
            memcpy(*dst, "'\\''", 4);
            *dst += 4;
        } else if (*src != '\n' && *src != '\r') { /* Skip newlines/CR in tokens */
            **dst = *src;
            (*dst)++;
        }
        src++;
    }
}

/**
 * Advanced sanitize and concat for complex shell commands with pipes.
 */
char* sanitize_and_concat(const char *script, const char *args) {
    if (!args || strlen(args) == 0) return strdup(script);

    /* Allocate plenty of memory (script + 5x args + margin) */
    size_t safe_len = strlen(script) + (strlen(args) * 5) + 256;
    char *result = (char *)calloc(1, safe_len);
    if (!result) return NULL;

    /* Find the first shell operator (| ; > &) */
    const char *insertion_point = strpbrk(script, "|;>&");
    size_t head_len = insertion_point ? (size_t)(insertion_point - script) : strlen(script);

    char *ptr = result;

    /* Copy the command head (before the pipe) */
    memcpy(ptr, script, head_len);
    ptr += head_len;

    /* Trim trailing spaces from head to avoid "cmd  'arg'" */
    while (ptr > result && isspace((unsigned char)*(ptr - 1))) {
        ptr--;
    }

    /* Safely process and add arguments */
    char *args_copy = strdup(args);
    if (!args_copy) { free(result); return NULL; }

    /* Split by any whitespace: space, tab, newline, carriage return */
    char *token = strtok(args_copy, " \t\n\r");
    while (token != NULL) {
        *ptr++ = ' ';
        *ptr++ = '\'';
        append_escaped(&ptr, token);
        *ptr++ = '\'';
        token = strtok(NULL, " \t\n\r");
    }
    free(args_copy);

    /* Add the rest of the command (tail) */
    if (insertion_point) {
        /* Add a space before the operator if it's not already there */
        if (ptr > result && *(ptr - 1) != ' ') {
            *ptr++ = ' ';
        }
        size_t tail_len = strlen(insertion_point);
        memcpy(ptr, insertion_point, tail_len);
        ptr += tail_len;
    }

    *ptr = '\0';
    return result;
}

/* Checks for private key for pubkey_hash_b64 */
int has_private_key(const char *pubkey_hash_b64, int verbose) {
    (void)verbose;   /* resolution is logged the same at any level */
    char priv_file[PATH_MAX];
    if (key_arg_resolve(pubkey_hash_b64, "key", priv_file, sizeof(priv_file)) != 0) {
        log_event("WARN", -1, NULL, 0, "Private key not found: %s", priv_file);
        return 0;
    }
    FILE *priv_fp = fopen(priv_file, "rb");
    if (!priv_fp) {
        char time_str[32];
        get_utc_time_str(time_str, sizeof(time_str));
        log_event("WARN", -1, NULL, 0, "Private key not found: %s", priv_file);
        return 0;
    }
    fclose(priv_fp);
    return 1;
}

/* Collects all private key hashes from the configuration directory */
int collect_key_hashes(char ***key_hashes, int *key_count, int verbose) {
    (void)verbose;   /* directory scan is not traced */
    *key_hashes = NULL;
    *key_count = 0;
    DIR *dir = opendir(gorgona_conf_dir);
    if (!dir) {
        log_event("ERROR", -1, NULL, 0, "Failed to open directory %s: %s", gorgona_conf_dir, strerror(errno));
        return 0;
    }
    struct dirent *entry;
    int capacity = 10;
    *key_hashes = malloc(capacity * sizeof(char *));
    if (!*key_hashes) {
        closedir(dir);
        return 0;
    }
    while ((entry = readdir(dir))) {
        size_t name_len = strlen(entry->d_name);
        if (name_len > 4 && strcmp(entry->d_name + name_len - 4, ".key") == 0) {
            char *hash = strdup(entry->d_name);
            if (!hash) continue;
            hash[name_len - 4] = '\0'; /* Drop the .key extension */
            if (*key_count >= capacity) {
                capacity *= 2;
                char **new_hashes = realloc(*key_hashes, capacity * sizeof(char *));
                if (!new_hashes) {
                    free(hash);
                    continue;
                }
                *key_hashes = new_hashes;
            }
            (*key_hashes)[*key_count] = hash;
            (*key_count)++;
        }
    }
    closedir(dir);
    return 1;
}

/* Frees key hashes array */
void free_key_hashes(char **key_hashes, int key_count) {
    for (int i = 0; i < key_count; i++) {
        free(key_hashes[i]);
    }
    free(key_hashes);
}

/* flag (-d) Executes command in background (daemon) */
void daemon_exec(const char *command, int verbose) {
    pid_t pid = fork();
    if (pid == 0) {
        /* --- CHILD PROCESS (daemon) --- */
        /* Create new session, detach from parent's controlling terminal */
        setsid();
        /*  Use gorgona_log_file from config instead of env variable */
        int fd = -1;
        if (gorgona_log_file[0] != '\0') {
            fd = open(gorgona_log_file, O_WRONLY | O_CREAT | O_APPEND, 0644);
            if (fd == -1 && verbose) {
                fprintf(stderr, "daemon_exec: failed to open %s: %s\n", 
                        gorgona_log_file, strerror(errno));
            }
        }
        /* Fallback to /dev/null if no log file configured or open failed */
        if (fd == -1) {
            fd = open("/dev/null", O_RDWR);
        }
        if (fd != -1) {
            dup2(fd, STDIN_FILENO);
            dup2(fd, STDOUT_FILENO);
            dup2(fd, STDERR_FILENO);
            if (fd > 2) close(fd);
        }

        /* Clear inherited signal handlers */
        signal(SIGCHLD, SIG_DFL);
        signal(SIGHUP, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);
        
        execl("/bin/sh", "sh", "-c", command, (char *)NULL);
        _exit(127);   /* exec failed */
        
    } else if (pid > 0) {
        /* --- PARENT PROCESS --- */
        log_event("INFO", -1, NULL, 0, "Launched background process PID=%d", (int)pid);
        if (gorgona_log_file[0] != '\0') {
            log_event("DEBUG", -1, NULL, 0, "Daemon output redirected to: %s", gorgona_log_file);
        } else {
            log_event("DEBUG", -1, NULL, 0, "Daemon output redirected to: /dev/null");
        }
    } else {
        perror("fork");
    }
}

static void exec_async(const char *cmd, uint64_t id, const char *hash, int sock, int limit);

static void execute_pending_alert(int sock, PendingAlert *pa, int verbose, Config *config, int do_execute, int daemon_exec_flag) {
    size_t encrypted_len, encrypted_key_len, iv_len, tag_len;
    unsigned char *encrypted = base64_decode(pa->encrypted_text, &encrypted_len);
    unsigned char *encrypted_key_dec = base64_decode(pa->encrypted_key, &encrypted_key_len);
    unsigned char *iv_dec = base64_decode(pa->iv, &iv_len);
    unsigned char *tag_dec = base64_decode(pa->tag, &tag_len);

    if (!encrypted || !encrypted_key_dec || !iv_dec || !tag_dec) {
        log_event("ERROR", -1, NULL, 0, "Base64 decode failed for pending alert ID=%" PRIu64, pa->id);
        goto cleanup;
    }

    char priv_file[PATH_MAX];
    key_arg_resolve(pa->pubkey_hash_b64, "key", priv_file, sizeof(priv_file));
    char *plaintext = NULL;
    int ret = decrypt_message(encrypted, encrypted_len, encrypted_key_dec, encrypted_key_len,
                             iv_dec, iv_len, tag_dec, &plaintext, priv_file, verbose);
    
    if (ret != 0 || !plaintext) {
        log_event("ERROR", -1, NULL, 0, "Decryption failed for pending alert ID=%" PRIu64, pa->id);
        goto cleanup;
    }

    if (!do_execute) {
        log_event("INFO", -1, NULL, 0, "Unlocked pending message ID=%" PRIu64, pa->id);
        printf("Decrypted message:\n%s\n", plaintext); 
        free(plaintext);
        goto cleanup;
    }

    /* Start of updated execution logic */
    char *final_command = NULL;
    if (config->exec_count == 0) {
        final_command = strdup(plaintext);
    } else {
        /* Check whether there is a personal section for the key of this scheduled alert */
        bool has_specific_acl = false;
        if (pa->pubkey_hash_b64) {
            for (int i = 0; i < config->exec_count; i++) {
                if (config->exec_commands[i].required_key[0] != '\0' &&
                    strcmp(config->exec_commands[i].required_key, pa->pubkey_hash_b64) == 0) {
                    has_specific_acl = true;
                    break;
                }
            }
        }
        for (int i = 0; i < config->exec_count; i++) {
            ExecCommand *ec = &config->exec_commands[i];
            /* ISOLATION: If a key has its own section, block any global commands */
            if (has_specific_acl && ec->required_key[0] == '\0') {
                continue;
            }
            /* SECURITY: Ignore any unfamiliar, specific commands */
            if (ec->required_key[0] != '\0') {
                if (pa->pubkey_hash_b64 == NULL || strcmp(ec->required_key, pa->pubkey_hash_b64) != 0) {
                    continue;
                }
            }
            size_t key_len = strlen(ec->key);
            /* Check if the message starts with the allowed key */
            if (strncmp(plaintext, ec->key, key_len) == 0) {
                /* Verify boundary match: either exact match or followed by space */
                if (plaintext[key_len] == '\0' || isspace((unsigned char)plaintext[key_len])) {
                    const char *dynamic_part = plaintext + key_len;
                    while (*dynamic_part == ' ') dynamic_part++;
                    char *raw_cmd = sanitize_and_concat(ec->value, dynamic_part);
                    if (raw_cmd) {
                        /* use time_limit if it is specified in the configuration */
                        if (ec->time_limit > 0) {
                            size_t len = strlen(raw_cmd) + 64;
                            final_command = malloc(len);
                            if (final_command) {
                                snprintf(final_command, len, "timeout -s KILL %d %s", ec->time_limit, raw_cmd);
                            }
                            free(raw_cmd);
                        } else {
                            final_command = raw_cmd;
                        }
                    }
                    break;
                }
            }
        }
    }

    if (final_command) {
        log_event("INFO", -1, NULL, 0, "Executing pending alert ID=%" PRIu64 ": %s", pa->id, final_command);
        if (daemon_exec_flag) {
            daemon_exec(final_command, verbose);
        } else {
            exec_async(final_command, pa->id, pa->pubkey_hash_b64, sock, 0);
        }
        free(final_command);
    } else {
        log_event("WARN", -1, NULL, 0, "No matching config key found for pending alert message");
    }

    client_history_record(pa->id);
    free(plaintext);

cleanup:
    free(encrypted); 
    free(encrypted_key_dec); 
    free(iv_dec); 
    free(tag_dec);
}

/* 
 * A helper function that does the same thing as `send_alert`, 
 * but without opening a new socket or parsing the arguments 
 */
static void internal_reply_error(int sock, const char *target_hash, const char *msg, int verbose) {
    char pub_path[PATH_MAX];
    key_arg_resolve(target_hash, "pub", pub_path, sizeof(pub_path));

    unsigned char *enc = NULL, *enc_key = NULL, *iv = NULL, *tag = NULL;
    size_t e_len, k_len, i_len, t_len;

    if (encrypt_message(msg, &enc, &e_len, &enc_key, &k_len, &iv, &i_len, &tag, &t_len, pub_path, verbose) != 0) {
        return;
    }

    char *e_b64 = base64_encode(enc, e_len);
    char *k_b64 = base64_encode(enc_key, k_len);
    char *i_b64 = base64_encode(iv, i_len);
    char *t_b64 = base64_encode(tag, t_len);

    time_t now = time(NULL);
    size_t needed = strlen(target_hash) + strlen(e_b64) + strlen(k_b64) + 
                    strlen(i_b64) + strlen(t_b64) + 128; 
    char *payload = malloc(needed);
    if (payload) {
        int total = snprintf(payload, needed, "SEND|%s|%ld|%ld|%s|%s|%s|%s",
                             target_hash, (long)now, (long)(now + 3600), 
                             e_b64, k_b64, i_b64, t_b64);
        
        if (total > 0) {
            uint32_t net_len = htonl((uint32_t)total);
            send(sock, &net_len, 4, MSG_NOSIGNAL);
            send(sock, payload, (size_t)total, MSG_NOSIGNAL);
        }
        free(payload);
    }

    free(enc); free(enc_key); free(iv); free(tag);
    free(e_b64); free(k_b64); free(i_b64); free(t_b64);
}

/* Async command execution: fork so the read cycle never blocks on user
 * commands; children are reaped in the loop and keep timeout feedback. */
#define MAX_RUNNING 32
static struct { pid_t pid; uint64_t id; char hash[256]; int sock; int limit; } running[MAX_RUNNING];
static int nrunning = 0;

static void exec_async(const char *cmd, uint64_t id, const char *hash, int sock, int limit) {
    pid_t pid = fork();
    if (pid == 0) {
        close(sock); /* the command must not hold the subscription socket */
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    } else if (pid > 0 && nrunning < MAX_RUNNING) {
        running[nrunning].pid = pid;
        running[nrunning].id = id;
        running[nrunning].sock = sock;
        running[nrunning].limit = limit;
        snprintf(running[nrunning].hash, sizeof(running[nrunning].hash), "%s", hash ? hash : "");
        nrunning++;
    } else if (pid < 0) {
        perror("fork");
    }
}

static void reap_children(int verbose) {
    for (int i = 0; i < nrunning; ) {
        int status;
        pid_t r = waitpid(running[i].pid, &status, WNOHANG);
        if (r == 0) { i++; continue; }
        if (r > 0 && WIFEXITED(status)) {
            int code = WEXITSTATUS(status);
            if (code == 124 || code == 137) {
                char fb[512];
                snprintf(fb, sizeof(fb),
                         "Error: execution timed out! Limit in config file for this command: %d seconds. Command aborted.",
                         running[i].limit);
                log_event("ERROR", -1, NULL, 0, "Alert ID %" PRIu64 ": %s", running[i].id, fb);
                internal_reply_error(running[i].sock, running[i].hash, fb, verbose);
            } else if (code != 0 && verbose) {
                fprintf(stderr, "Async command exited with code %d\n", code);
            }
        }
        running[i] = running[--nrunning];
    }
}

static volatile sig_atomic_t listen_shutdown = 0;
static void listen_signal_handler(int sig) { (void)sig; listen_shutdown = 1; }

/* Kernel-level liveness probe: a hung node surfaces as a recv error
 * in ~11s instead of waiting for the periodic resubmit. */
static void enable_keepalive(int fd) {
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on);
#ifdef TCP_KEEPIDLE
    int idle = 5, intvl = 2, cnt = 2;
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof intvl);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof cnt);
#endif
}

/**
 * Removes the alert from the local queue (client memory).
 * Called when the server sends a REVOKE command.
 */
void remove_pending_alert(uint64_t id, int verbose) { // Исправлено: uint64_t
    PendingAlert **prev = &pending_alerts;
    while (*prev) {
        if ((*prev)->id == id) {
            PendingAlert *to_delete = *prev;
            *prev = to_delete->next;
            
            if (verbose) {
                printf("Revocation: Alert ID %" PRIu64 " removed from local pending queue.\n", id); // Исправлено: PRIu64
            }
            
            free(to_delete->pubkey_hash_b64); // Исправлено: b64
            free(to_delete->encrypted_text);
            free(to_delete->encrypted_key);
            free(to_delete->iv);
            free(to_delete->tag);
            free(to_delete);
            return;
        }
        prev = &(*prev)->next;
    }
}

/**
 * Parses the raw server response and processes incoming alert data.
 * 
 * This function acts as the primary protocol handler for the client. It handles 
 * new alerts, manages time-locked queues, and executes commands while silently 
 * filtering out internal P2P replication traffic (REPL, SYNC, AUTH) to ensure 
 * the user interface remains clean.
 * 
 * @param response The raw null-terminated string received from the server.
 * @param expected_pubkey_hash_b64 Optional filter to ignore alerts not belonging to this hash.
 * @param verbose Enables detailed debug logging to stdout.
 * @param execute Boolean flag: if true, decrypted messages are treated as system commands.
 * @param config Pointer to the configuration containing execution ACLs and scripts.
 * @param daemon_exec_flag If true, commands are executed as background processes.
 */
void parse_response(int sock, const char *response, const char *expected_pubkey_hash_b64, 
                    int verbose, int execute, Config *config, int daemon_exec_flag) {
    /* -------------------------------------------------------------------------
     * LAYER 2 DECRYPTION (New Block)
     * -------------------------------------------------------------------------
     * If the server sends an administrative mesh packet, it is wrapped in MGMT.
     * We need to decrypt it using the sync_psk from our config.
     */
    bool l2_mesh_enabled = (config->sync_psk[0] != '\0');
    if (strncmp(response, "MGMT|", 5) == 0) {
        if (l2_mesh_enabled) {
            char *frame = strdup(response + 5);
            if (!frame) return;
            char *iv_b64 = strtok(frame, "|");
            char *tag_b64 = strtok(NULL, "|");
            char *payload_b64 = strtok(NULL, "|");
            if (iv_b64 && tag_b64 && payload_b64) {
                size_t iv_len, tag_len, p_len;
                uint8_t *iv = base64_decode(iv_b64, &iv_len);
                uint8_t *tag = base64_decode(tag_b64, &tag_len);
                uint8_t *payload = base64_decode(payload_b64, &p_len);
                int decrypted_len;
                /* Decrypt the payload using the admin_mesh.c module from common/ */
                uint8_t *plain = mesh_decrypt(payload, (int)p_len, iv, tag, &decrypted_len);
                if (plain) {
                    log_event("DEBUG", -1, NULL, 0, "L2 Decrypted on Client: %s", (char*)plain);
                    /* [GOSSIP HANDLER] Process incoming PEX topology */
                    if (strncmp((char*)plain, "PEX_LIST|", 9) == 0) {
                        mesh_discover_nodes((char*)plain + 9, config->server_ip);  
                    }
                    /* Optionally, answer PING here if you want servers to track client latency */
                    free(plain);
                }
                if (iv) free(iv); 
                if (tag) free(tag); 
                if (payload) free(payload);
            }
            free(frame);
            return; /* Stop processing - this is a management packet, not data */
        }
         return; 
    }   

    /* -------------------------------------------------------------------------
     * PROTOCOL FILTERING: P2P NOISE REDUCTION
     * -------------------------------------------------------------------------
     * Ignore internal replication and synchronization traffic. These messages 
     * are intended for server-to-server communication and should not be 
     * processed or displayed by a standard client.
     */
    if (strncmp(response, "REPL|", 5) == 0 || 
        strncmp(response, "SYNC|", 5) == 0 || 
        strncmp(response, "AUTH|", 5) == 0 ||
        strncmp(response, "MAXID_NUDGE|", 12) == 0 || 
        strcmp(response, "AUTH_SUCCESS") == 0 ||
        strcmp(response, "AUTH_FAILED") == 0) {
        return;
    }
    /* Cancellation Processing */ 
    if (strncmp(response, "REVOKE|", 7) == 0) {
        uint64_t revoke_id = strtoull(response + 7, NULL, 10);
        if (revoke_id > 0) {
            remove_pending_alert(revoke_id, verbose);
        }
        return;
    }
    /* -------------------------------------------------------------------------
     * STATUS & ERROR HANDLING
     * -------------------------------------------------------------------------
     * Check for plain-text status updates or error messages from the server.
     */
    if (strncmp(response, "ALERT|", 6) != 0) {
        /* Standard server feedback (e.g., "Subscription updated", "Error: ...") */
        printf("Server: %s\n", response);
        return;
    }
    /* -------------------------------------------------------------------------
     * ALERT PACKET PARSING
     * -------------------------------------------------------------------------
     * Format: ALERT|pubkey_hash|id|unlock_at|expire_at|text|key|iv|tag
     */
    char *copy = strdup(response + 6);
    if (!copy) {
        log_event("ERROR", -1, NULL, 0, "Critical: Memory allocation failed during packet parsing");
        return;
    }
    char *pubkey_hash_b64 = strtok(copy, "|");
    char *id_str          = strtok(NULL, "|");
    char *chain_hash_str  = strtok(NULL, "|");
    char *unlock_at_str   = strtok(NULL, "|");
    char *expire_at_str   = strtok(NULL, "|");
    char *encrypted_text  = strtok(NULL, "|");
    char *encrypted_key   = strtok(NULL, "|");
    char *iv_str          = strtok(NULL, "|");
    char *tag_str         = strtok(NULL, "|");
    if (!tag_str) {
        log_event("ERROR", -1, NULL, 0, "Protocol Error: Incomplete data received in ALERT packet");
        free(copy);
        return;
    }
    /* -------------------------------------------------------------------------
     * IDENTITY & TIMESTAMP RECONSTRUCTION
     * -------------------------------------------------------------------------
     */
    uint64_t id = strtoull(id_str, NULL, 10);
    /* [IDEMPOTENCY] Skip processing if already in history */
    if (execute && !client_history_is_new(id)) {
         log_event("DEBUG", -1, NULL, 0, "History: Skipping duplicate Alert ID %" PRIu64, id);
         free(copy);
         return;
    } 
    /* Snowflake ID Logic: 
     * Extract the timestamp (bits 63-12), add custom epoch, and convert to seconds. */
    time_t create_at = (((id >> 22) & 0x1FFFFFFFFFFULL) + SNOWFLAKE_EPOCH) / 1000;
    time_t unlock_at = atol(unlock_at_str);
    time_t expire_at = atol(expire_at_str);
    time_t now = time(NULL);
    /* -------------------------------------------------------------------------
     * SECURITY & ACCESS CONTROL
     * -------------------------------------------------------------------------
     */
    /* Apply Pubkey Filter if specified */
    if (expected_pubkey_hash_b64 && strcmp(pubkey_hash_b64, expected_pubkey_hash_b64) != 0) {
        log_event("DEBUG", -1, NULL, 0, "Filter: Skipping alert for different recipient [%s]", pubkey_hash_b64);
        free(copy);
        return;
    }
    /* Check for local Private Key. Decryption is impossible without it. */
    if (!has_private_key(pubkey_hash_b64, verbose)) {
        log_event("WARN", -1, NULL, 0, "Security: Private key missing for hash %s. Skipping.", pubkey_hash_b64);
        free(copy);
        return;
    }
    /* -------------------------------------------------------------------------
     * METADATA DISPLAY
     * -------------------------------------------------------------------------
     */
    printf("Received Alert: Recipient_Hash=%s\n", pubkey_hash_b64);
    printf("Alert ID: %" PRIu64 "\n", id);
    if (verbose && chain_hash_str) {
        printf("Hash in the chain: %s\n", chain_hash_str);
    }
    char buf_create[32], buf_unlock[32], buf_expire[32];
    struct tm tm_info;
    /* Format timestamps for human-readable local time output */
    if (localtime_r(&create_at, &tm_info)) strftime(buf_create, 32, "%Y-%m-%d %H:%M:%S", &tm_info);
    if (localtime_r(&unlock_at, &tm_info)) strftime(buf_unlock, 32, "%Y-%m-%d %H:%M:%S", &tm_info);
    if (localtime_r(&expire_at, &tm_info)) strftime(buf_expire, 32, "%Y-%m-%d %H:%M:%S", &tm_info);
    printf("Timestamps (Local): Created: %s, Unlock: %s, Expire: %s\n", 
           buf_create, buf_unlock, buf_expire);
    /* -------------------------------------------------------------------------
     * LIFECYCLE MANAGEMENT (EXPIRY & TIME-LOCK)
     * -------------------------------------------------------------------------
     */
    if (expire_at <= now) {
        printf("Status: Alert has expired and is no longer valid.\n");
        free(copy);
        return;
    }
    if (unlock_at > now) {
        /* Message is still locked. Queue it for future processing. */
        printf("Status: Alert is TIME-LOCKED. Will unlock at %s\n", buf_unlock);
        PendingAlert *pa = malloc(sizeof(PendingAlert));
        if (pa) {
            pa->pubkey_hash_b64 = strdup(pubkey_hash_b64);
            pa->id = id;
            pa->unlock_at = unlock_at;
            pa->expire_at = expire_at;
            pa->encrypted_text = strdup(encrypted_text);
            pa->encrypted_key = strdup(encrypted_key);
            pa->iv = strdup(iv_str);
            pa->tag = strdup(tag_str);
            pa->next = pending_alerts;
            pending_alerts = pa;
            log_event("DEBUG", -1, NULL, 0, "Queue: ID %" PRIu64 " added to background wait list.", id);
        }
        free(copy);
        return;
    }

    /* -------------------------------------------------------------------------
     * DECRYPTION & EXECUTION
     * -------------------------------------------------------------------------
     */
    size_t e_len, k_len, i_len, t_len;
    unsigned char *e_raw = base64_decode(encrypted_text, &e_len);
    unsigned char *k_raw = base64_decode(encrypted_key, &k_len);
    unsigned char *i_raw = base64_decode(iv_str, &i_len);
    unsigned char *t_raw = base64_decode(tag_str, &t_len);
    if (!e_raw || !k_raw || !i_raw || !t_raw) {
        log_event("ERROR", -1, NULL, 0, "Base64 decoding failed for alert ID %" PRIu64, id);
        goto decryption_cleanup;
    }

    /* ---- EVENT-SOURCING TOMBSTONE ---- */
    if (e_len >= 10 && memcmp(e_raw, "TOMBSTONE|", 10) == 0) {
        char *t_str = malloc(e_len - 10 + 1);
        if (t_str) {
            memcpy(t_str, e_raw + 10, e_len - 10);
            t_str[e_len - 10] = '\0';
            char *target_id_str = strtok(t_str, "|");
            if (target_id_str) {
                uint64_t target_id = strtoull(target_id_str, NULL, 10);
                printf("Status: [TOMBSTONE] Cryptographic Revocation of Alert ID %" PRIu64 "\n", target_id);
                remove_pending_alert(target_id, verbose);
                if (execute) {
                    client_history_record(target_id);
                }
            }
            free(t_str);
        }
        goto decryption_cleanup;
    }

    char priv_path[PATH_MAX];
    key_arg_resolve(pubkey_hash_b64, "key", priv_path, sizeof(priv_path));

    /* IMPORTANT: uint8_t*, not char* */
    uint8_t *plaintext = NULL;
    size_t plain_len = 0;

    int status = decrypt_message_bin(e_raw, e_len,
                                     k_raw, k_len,
                                     i_raw, i_len,
                                     t_raw, t_len,
                                     &plaintext, &plain_len,
                                     priv_path, verbose);

    if (status == 0 && plaintext) {
        /* ===== ФАЙЛОВАЯ СИНХРОНИЗАЦИЯ ===== */
        if (file_sync_is_file_payload(plaintext, plain_len)) {
            file_sync_handle_incoming(pubkey_hash_b64, plaintext, plain_len, verbose);
            free(plaintext);
            goto decryption_cleanup;
        }

        /* Дальше работаем как с текстом.
           Добавляем нуль-терминатор на всякий случай (decrypt_message_bin его не ставит). */
        uint8_t *tmp = realloc(plaintext, plain_len + 1);
        if (tmp) {
            plaintext = tmp;
            plaintext[plain_len] = '\0';
        }

        char *text = (char *)plaintext;   /* удобный алиас */

        if (!execute) {
            printf("Decrypted Content:\n%s\n", text);
        } else {
            client_history_record(id);

            char *final_cmd = NULL;
            int cmd_limit = 0;
            if (config->exec_count == 0) {
                final_cmd = strdup(text);
            } else {
                bool has_specific_acl = false;
                if (pubkey_hash_b64) {
                    for (int j = 0; j < config->exec_count; j++) {
                        if (config->exec_commands[j].required_key[0] != '\0' &&
                            strcmp(config->exec_commands[j].required_key, pubkey_hash_b64) == 0) {
                            has_specific_acl = true;
                            break;
                        }
                    }
                }

                for (int j = 0; j < config->exec_count; j++) {
                    ExecCommand *ec = &config->exec_commands[j];

                    if (has_specific_acl && ec->required_key[0] == '\0')
                        continue;

                    if (ec->required_key[0] != '\0') {
                        if (pubkey_hash_b64 == NULL ||
                            strcmp(ec->required_key, pubkey_hash_b64) != 0)
                            continue;
                    }

                    size_t k_match_len = strlen(ec->key);
                    if (strncmp(text, ec->key, k_match_len) == 0) {
                        if (text[k_match_len] == '\0' ||
                            isspace((unsigned char)text[k_match_len])) {
                            cmd_limit = ec->time_limit;
                            const char *args = text + k_match_len;
                            while (isspace((unsigned char)*args)) args++;

                            char *raw_cmd = sanitize_and_concat(ec->value, args);
                            if (raw_cmd) {
                                if (ec->time_limit > 0) {
                                    size_t len = strlen(raw_cmd) + 64;
                                    final_cmd = malloc(len);
                                    if (final_cmd)
                                        snprintf(final_cmd, len,
                                                 "timeout -s KILL %d %s",
                                                 ec->time_limit, raw_cmd);
                                    free(raw_cmd);
                                } else {
                                    final_cmd = raw_cmd;
                                }
                            }
                            break;
                        }
                    }
                }
            }

            if (final_cmd) {
                if (daemon_exec_flag) {
                    log_event("INFO", -1, NULL, 0, "Execution: Launching daemon: %s", final_cmd);
                    daemon_exec(final_cmd, verbose);
                } else {
                    log_event("INFO", -1, NULL, 0, "Execution: Running async: %s", final_cmd);
                    exec_async(final_cmd, id, pubkey_hash_b64, sock, cmd_limit);
                }
                free(final_cmd);
            } else {
                log_event("WARN", -1, NULL, 0, "Security: Content does not match any configured execution triggers");
            }
        }
        free(plaintext);
    } else {
        log_event("ERROR", -1, NULL, 0, "RSA/AES Decryption failed for alert ID %" PRIu64, id);
    }

decryption_cleanup:
    free(e_raw); free(k_raw); free(i_raw); free(t_raw);
    free(copy);
}

/* Listens for messages from server in specified mode */
int listen_alerts(int argc, char *argv[], int verbose, int execute, int daemon_exec_flag) {
    if (argc < 2) {
        fprintf(stderr, "Usage: listen <mode> [<count>] [pubkey_hash_b64]\n");
        fprintf(stderr, "Modes: live, all, lock, single, last, new\n");
        fprintf(stderr, "For last mode: listen last [<count>] [pubkey_hash_b64]\n");
        return 1;
    }
    
    char *mode = argv[1];
    int count = 1;
    char *pubkey_hash_b64 = NULL;

    /* Mode validation */
    char *upper_mode = strdup(mode);
    for (char *p = upper_mode; *p; p++) *p = toupper((unsigned char)*p);
    int valid_mode = (strcmp(upper_mode, "LIVE") == 0 ||
                      strcmp(upper_mode, "ALL") == 0 ||
                      strcmp(upper_mode, "LOCK") == 0 ||
                      strcmp(upper_mode, "SINGLE") == 0 ||
                      strcmp(upper_mode, "LAST") == 0 ||
                      strcmp(upper_mode, "NEW") == 0);
    free(upper_mode);
    if (!valid_mode) {
        fprintf(stderr, "Invalid mode: %s\n", mode);
        return 1;
    }

    /* Set the default value based on the mode  */
    if (strcmp(mode, "all") == 0) {
        count = 0; /* 0 means “unlimited” for the “all” mode */
    } else {
        count = 1; /* The default value for “last” mode is 1 */
    }

    /* Parse arguments */
    if (strcmp(mode, "last") == 0 || strcmp(mode, "all") == 0) {
        if (argc == 2) {
            /* There are no parameters; we'll use the default values above */
        } else if (argc == 3) {
            char *endptr;
            long val = strtol(argv[2], &endptr, 10);
            if (*endptr != '\0' || val <= 0) {
                pubkey_hash_b64 = argv[2];
                /* The `count` parameter remains at its default value (0 for `all`, 1 for `last`) */
            } else {
                count = (int)val;
            }
        } else if (argc == 4) {
            char *endptr;
            count = (int)strtol(argv[2], &endptr, 10);
            if (*endptr != '\0' || count <= 0) {
                fprintf(stderr, "Invalid count: %s\n", argv[2]);
                return 1;
            }
            pubkey_hash_b64 = argv[3];
        } else {
            fprintf(stderr, "Usage: listen %s [<count>] [pubkey_hash_b64]\n", mode);
            return 1;
        }
    } else if (strcmp(mode, "single") == 0) {
        if (argc != 3) {
            fprintf(stderr, "Usage for single: listen single <pubkey_hash_b64>\n");
            return 1;
        }
        pubkey_hash_b64 = argv[2];
    } else {
        if (argc == 3) {
            pubkey_hash_b64 = argv[2];
        } else if (argc != 2) {
            fprintf(stderr, "Usage for %s: listen %s [pubkey_hash_b64]\n", mode, mode);
            return 1;
        }
    }

    /* The key may be given as HASH, HASH.pub, HASH.key or a full path,
       the protocol always works with the bare hash */
    char normalized_key[256];
    if (pubkey_hash_b64) {
        key_arg_to_hash(pubkey_hash_b64, normalized_key, sizeof(normalized_key));
        if (normalized_key[0] == '\0') {
            fprintf(stderr, "Invalid key argument: %s\n", pubkey_hash_b64);
            return 1;
        }
        pubkey_hash_b64 = normalized_key;
    }

    log_event("DEBUG", -1, NULL, 0, "Parsed mode='%s', count=%d, pubkey_hash_b64='%s'",
              mode, count, pubkey_hash_b64 ? pubkey_hash_b64 : "NULL");

    Config config;
    read_config(config_file_path, &config, verbose);

    /* Logic: Switch between Smart Mesh Mode and Legacy Mode based on PSK presence */
    bool l2_mesh_enabled = (config.sync_psk[0] != '\0');

    if (l2_mesh_enabled) {
        /* Layer 2 initialization (GCM Encryption + PEX system) */
        mesh_init(config.sync_psk);
        mesh_force_save = true; /* We want the client to persist peers.cache for future use */
        log_event(MESH_LOG_LEVEL, -1, NULL, 0, "Client: Smart Mesh Mode enabled (Layer 2 initialized)");
    } else {
        log_event(MESH_LOG_LEVEL, -1, NULL, 0, "Client: Legacy Mode enabled (Layer 2 disabled)");
    }
    
    /* Execution History (Idempotency) is initialized regardless of mode for safety */
    client_history_init(); 
    
    /* Connection management variables */
    /* Short resubmit period bounds failover latency to a dead-but-not-reset node */
    int periodic_reconnect_sec = (strcmp(mode, "last") == 0 || strcmp(mode, "single") == 0) ? 10 : 60;
    int should_reconnect = (strcmp(mode, "last") != 0 && strcmp(mode, "single") != 0);
    int consecutive_failures = 0;
    char **key_hashes = NULL;
    int key_count = 0;
    const int MAX_BACKOFF_CAP_MS = 60000;   /* 60 seconds */
    const int MAX_FAILURES_CAP    = 16;     /* 2^16 = 65536 ms → capped anyway */

    /* Graceful stop: SIGINT/SIGTERM exit the loop through the normal
     * teardown path so the learned peer topology gets saved */
    signal(SIGINT, listen_signal_handler);
    signal(SIGTERM, listen_signal_handler);
    time_t last_cache_save = 0;

    /* INFINITE RECONNECTION CYCLE */
    while (1) {
        if (listen_shutdown) break;
        /* KEY COLLECTION LOGIC (Identify target recipients) */
        if (strcmp(mode, "last") == 0 && !pubkey_hash_b64) {
            if (key_hashes) free_key_hashes(key_hashes, key_count);
            if (!collect_key_hashes(&key_hashes, &key_count, verbose)) {
                fprintf(stderr, "Error: Critical failure in local key collection\n");
                return 1;
            }
        } else {
            if (key_hashes) free_key_hashes(key_hashes, key_count);
            key_hashes = NULL;
            if (pubkey_hash_b64) {
                key_hashes = malloc(sizeof(char *));
                if (!key_hashes) return 1;
                key_hashes[0] = strdup(pubkey_hash_b64);
                key_count = 1;
            } else {
                key_count = 0; // Global discovery mode
            }
        }

        bool any_key_success = false;

        /* CONNECTION AND PROCESSING LOOP */
        for (int key_idx = 0; key_idx < (key_count > 0 ? key_count : 1); key_idx++) {
            char *current_pubkey_hash = (key_count > 0) ? key_hashes[key_idx] : NULL;
            int sock = -1;

            if (current_pubkey_hash) {
                log_event("DEBUG", -1, NULL, 0, "Starting subscription session for key %s", current_pubkey_hash);
            }

            /* --- ESTABLISH MESH-AWARE SESSION (connect + optional L2 AUTH) --- */
            SessionTimers stm;
            char current_ip[INET_ADDRSTRLEN] = "unknown";
            sock = session_open(&config, current_ip, sizeof(current_ip), &stm);

            if (sock < 0) {
                /* Display error only if it's the first attempt or we are in persistent mode */
                if (should_reconnect || !any_key_success) {
                    log_event("ERROR", -1, NULL, 0, "Mesh: All node candidates unreachable");
                }
                goto backoff;
            }
            enable_keepalive(sock);
            log_event("DEBUG", -1, current_ip, 0, "Connection established");

            /* --- STANDARD COMMAND (LISTEN/SUBSCRIBE) --- */
            size_t needed_len = 512;
            char *req_buffer = malloc(needed_len);
            if (!req_buffer) { close(sock); goto backoff; }

            int req_len;
            if (strcmp(mode, "single") == 0) {
                req_len = snprintf(req_buffer, needed_len, "LISTEN|%s|%s", current_pubkey_hash, mode);
            } else if (strcmp(mode, "last") == 0) {
                req_len = snprintf(req_buffer, needed_len, "LISTEN|%s|%s|%d", 
                                   current_pubkey_hash ? current_pubkey_hash : "", mode, count);
            } else {
                /* Continuous subscriptions use standard SUBSCRIBE format */
                req_len = snprintf(req_buffer, sizeof(char) * needed_len, "SUBSCRIBE %s|%s|%d", 
                                   mode, current_pubkey_hash ? current_pubkey_hash : "", count);
            }
            
            /* Ship the protocol request to the mesh provider */
            uint32_t msg_len_net = htonl(req_len);
            if (send(sock, &msg_len_net, sizeof(uint32_t), MSG_NOSIGNAL) != sizeof(uint32_t) ||
                send(sock, req_buffer, req_len, MSG_NOSIGNAL) != req_len) {
                peer_manager_mark_bad_last();
                free(req_buffer); close(sock); 
                continue; 
            }
            free(req_buffer);

            /* Signal that at least one node-key session was established */
            any_key_success = true;

            /* --- DATA RECEIVE LOOP --- */
            int connection_ok = 1;
            int messages_received = 0;
            int received_any_message = 0;
            /* Incremental frame reader: never waits for a whole big frame,
             * so small frames behind it stay unblocked */
            unsigned char *rbuf = NULL;
            size_t rcap = 0, rpos = 0, frame_need = 0;
            struct timeval start_time; 
            gettimeofday(&start_time, NULL);

            while (connection_ok) {
                struct timeval current_time;
                gettimeofday(&current_time, NULL);
                long elapsed_sec = current_time.tv_sec - start_time.tv_sec;
                if (elapsed_sec > periodic_reconnect_sec) {
                    connection_ok = 0; break;
                }

                /* [TIMELOCK LOGIC] Check pending alerts */
                time_t now = time(NULL);
                if (listen_shutdown) { connection_ok = 0; break; }
                /* Long-lived sessions persist learned PEX topology as they go */
                if (l2_mesh_enabled && now - last_cache_save >= 60) {
                    mesh_save_peers_cache();
                    last_cache_save = now;
                }
                PendingAlert **prev = &pending_alerts;
                while (*prev) {
                    if ((*prev)->unlock_at <= now && (*prev)->expire_at > now) {
                        PendingAlert *to_exec = *prev;
                        *prev = to_exec->next;
                        execute_pending_alert(sock, to_exec, verbose, &config, execute, daemon_exec_flag);
                        free(to_exec->pubkey_hash_b64); free(to_exec->encrypted_text);
                        free(to_exec->encrypted_key); free(to_exec->iv);
                        free(to_exec->tag); free(to_exec);
                    } else prev = &(*prev)->next;
                }

                fd_set readfds; FD_ZERO(&readfds); FD_SET(sock, &readfds);
                struct timeval timeout = { .tv_sec = 2, .tv_usec = 0 };
                /* Wake early when the earliest pending alert unlocks (capped at 2s) */
                time_t next_unlock = 0;
                for (PendingAlert *p = pending_alerts; p; p = p->next)
                    if (!next_unlock || p->unlock_at < next_unlock) next_unlock = p->unlock_at;
                if (next_unlock > now && next_unlock - now < timeout.tv_sec)
                    timeout.tv_sec = (long)(next_unlock - now);

                int activity = select(sock + 1, &readfds, NULL, NULL, &timeout);
                reap_children(verbose);
                if (activity < 0) { if (errno == EINTR) continue; connection_ok = 0; break; }
                if (activity == 0) {
                    /* For one-time modes, we exit after a silence timeout */
                    if (!should_reconnect) break;
                    continue;
                }

                consecutive_failures = 0; 

                /* Refill: one read per wakeup, blocking recv returns partial data */
                if (rcap - rpos < 65536) {
                    size_t ncap = rcap ? rcap * 2 : 131072;
                    while (ncap - rpos < 65536) ncap *= 2;
                    unsigned char *nb = realloc(rbuf, ncap);
                    if (!nb) { connection_ok = 0; break; }
                    rbuf = nb; rcap = ncap;
                }
                ssize_t nread = recv(sock, rbuf + rpos, rcap - rpos, 0);
                if (nread <= 0) {
                    if (nread == 0) {
                        /* The server simply closed the socket—this is NORMAL for LAST/SINGLE */
                        if (strcmp(mode, "last") != 0 && strcmp(mode, "single") != 0) {
                            peer_manager_mark_bad_last();
                        }
                    } else {
                        peer_manager_mark_bad_last();
                    }
                    connection_ok = 0; 
                    break;
                }
                rpos += (size_t)nread;

                /* Extract every complete frame sitting in the buffer */
                while (connection_ok) {
                    if (frame_need == 0) {
                        if (rpos < 4) break;
                        uint32_t flen_net;
                        memcpy(&flen_net, rbuf, 4);
                        size_t flen = ntohl(flen_net);
                        if (flen == 0 || flen > 50u * 1024 * 1024) { connection_ok = 0; break; }
                        frame_need = flen + 4;
                    }
                    if (rpos < frame_need) break;

                    size_t plen = frame_need - 4;
                    char *resp_buffer = malloc(plen + 1);
                    if (!resp_buffer) { connection_ok = 0; break; }
                    memcpy(resp_buffer, rbuf + 4, plen);
                    resp_buffer[plen] = '\0';
                    memmove(rbuf, rbuf + frame_need, rpos - frame_need);
                    rpos -= frame_need;
                    frame_need = 0;

                    parse_response(sock, resp_buffer, current_pubkey_hash, verbose, execute, &config, daemon_exec_flag); 

                    if (strncmp(resp_buffer, "ALERT|", 6) == 0) {
                        received_any_message = 1;
                        any_key_success = true;
                        if (strcmp(mode, "last") == 0) {
                            messages_received++;
                            if (messages_received >= count) connection_ok = 0;
                        }
                    }
                    free(resp_buffer);
                    if (strcmp(mode, "single") == 0) connection_ok = 0;
                }
            }
            
            free(rbuf);
            close(sock);

            if (strcmp(mode, "last") == 0 && !pubkey_hash_b64 && verbose && !received_any_message) {
                printf("Debug: No messages for key %s\n", current_pubkey_hash ? current_pubkey_hash : "NULL");
            }

            /* If the mode is not permanent and this was the last key, exit the function */
            if (!should_reconnect && (key_idx == (key_count > 0 ? key_count - 1 : 0))) {
                if (key_hashes) free_key_hashes(key_hashes, key_count);
                mesh_save_peers_cache();
                return 0;
            }
        }

        /* --- BACKOFF & RECOVERY (for live/new only) --- */
        backoff: 
        if (key_hashes) { free_key_hashes(key_hashes, key_count); key_hashes = NULL; key_count = 0; }
        if (!should_reconnect) return 0;

        /* First reconnect after a drop is immediate: the dead node is already
         * penalized and sticky invalidated, probing the rest takes milliseconds */
        int backoff_ms = (consecutive_failures == 0) ? 0 : (1 << consecutive_failures) * 1000;
        if (backoff_ms > MAX_BACKOFF_CAP_MS) backoff_ms = MAX_BACKOFF_CAP_MS;

        char time_str[32]; get_utc_time_str(time_str, sizeof(time_str));
        log_event("WARN", -1, NULL, 0, "Connection lost, reconnecting in %d ms...", backoff_ms);

        if (backoff_ms > 0) {
            struct timespec ts = { .tv_sec = backoff_ms / 1000, .tv_nsec = (backoff_ms % 1000) * 1000000L };
            nanosleep(&ts, NULL);
        }
        if (consecutive_failures < MAX_FAILURES_CAP) consecutive_failures++;
    }

    mesh_save_peers_cache();
    return 0;
}


