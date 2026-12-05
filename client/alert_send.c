/* 
* client/alert_send.c - Implementation of encrypted alert transmission
* BSD 3-Clause License
* Copyright (c) 2025, Alexander Shcheglov
*/

#define _XOPEN_SOURCE 700
#include "encrypt.h"
#include "config.h"
#include "common.h" 
#include "admin_mesh.h"
#include "peer_manager.h"
#include "client_session.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <stdint.h>
#include <sys/time.h>
#include <signal.h> 
#include <stdbool.h>
extern int verbose;

/* Отправка сырого зашифрованного payload указанному ключу */
int alert_send_raw(const char *target_pubkey,
                   const uint8_t *payload, size_t payload_len,
                   time_t unlock_at, time_t expire_at);

/**
 * Parses date and time in format "YYYY-MM-DD HH:MM:S"
 * Interprets the supplied datetime string as UTC.
 */
time_t parse_datetime(const char *datetime) {
    struct tm tm = {0};
    if (strptime(datetime, "%Y-%m-%d %H:%M:%S", &tm) == NULL) {
        log_event("ERROR", -1, NULL, 0, "Invalid time format: %s", datetime);
        return -1;
    }
    tm.tm_isdst = -1;
#if defined(_GNU_SOURCE) || defined(__USE_MISC) || defined(_BSD_SOURCE) || defined(__APPLE__)
    return timegm(&tm);
#else
    char *old_tz = getenv("TZ");
    char *old_tz_copy = old_tz ? strdup(old_tz) : NULL;
    setenv("TZ", "UTC", 1);
    tzset();
    time_t t = mktime(&tm);
    if (old_tz_copy) {
        setenv("TZ", old_tz_copy, 1);
        free(old_tz_copy);
    } else unsetenv("TZ");
    tzset();
    return t;
#endif
}

void sanitize_b64(char *s) {
    if (!s) return;
    char *d = s;
    while (*s) {
        if (*s != '\n' && *s != '\r') *d++ = *s;
        s++;
    }
    *d = '\0';
}

/**
 * Reads input from stdin into a dynamically allocated buffer.
 */
char *read_from_stdin(size_t *out_len) {
    size_t capacity = 65536, len = 0;
    char *buffer = malloc(capacity);
    if (!buffer) return NULL;

    for (;;) {
        if (len + 1 >= capacity) {
            capacity *= 2;
            char *new_buffer = realloc(buffer, capacity);
            if (!new_buffer) {
                free(buffer);
                return NULL;
            }
            buffer = new_buffer;
        }
        size_t n = fread(buffer + len, 1, capacity - len - 1, stdin);
        len += n;
        if (n == 0 || feof(stdin)) break;
    }
    buffer[len] = '\0';
    *out_len = len;
    return buffer;
}

/**
 * Primary function to encrypt and transmit an alert to the Mesh.
 */
int send_alert(int argc, char *argv[], int verbose_flag) {
    char *buffer = NULL;
    if (argc != 5) {
        fprintf(stderr, "Usage: send <unlock_time> <expire_time> <message> <public_key_file>\n");
        return 1;
    }
    /* Extract and Parse Arguments */
    time_t unlock_at = parse_datetime(argv[1]);
    time_t expire_at = parse_datetime(argv[2]);
    if (unlock_at == -1 || expire_at == -1) return 1;
    
    const char *message_arg = argv[3];
    const char *pubkey_file = argv[4];
    char *message = NULL;
    size_t message_len = 0;

    if (strcmp(message_arg, "-") == 0) {
        message = read_from_stdin(&message_len);
    } else {
        message = strdup(message_arg);
        if (message) message_len = strlen(message);
    }
    if (!message) return 1;
    
    /* Cryptography: Load Public Key and Hash it */
    char full_pubkey_file[PATH_MAX];
    if (key_arg_resolve(pubkey_file, "pub", full_pubkey_file, sizeof(full_pubkey_file)) != 0) {
        log_event("ERROR", -1, NULL, 0, "Public key file not found: %s", full_pubkey_file);
        free(message); return 1;
    }
    FILE *pub_fp = fopen(full_pubkey_file, "rb");
    if (!pub_fp) {
        log_event("ERROR", -1, NULL, 0, "Failed to open public key: %s", full_pubkey_file);
        free(message); return 1;
    }
    EVP_PKEY *pubkey = PEM_read_PUBKEY(pub_fp, NULL, NULL, NULL);
    fclose(pub_fp);
    if (!pubkey) {
        log_event("ERROR", -1, NULL, 0, "Failed to parse RSA key");
        free(message); return 1;
    }

    size_t hash_len;
    unsigned char *pubkey_hash = compute_pubkey_hash(pubkey, &hash_len, verbose_flag);
    char *pubkey_hash_b64 = base64_encode(pubkey_hash, hash_len);
    free(pubkey_hash);/* Data Encryption (AES-256-GCM), reusing the loaded key */
    unsigned char *encrypted = NULL, *encrypted_key = NULL, *iv = NULL, *tag = NULL;
    size_t e_len, k_len, i_len, t_len;
    if (encrypt_message_bin_pkey((const uint8_t *)message, message_len,
                                 &encrypted, &e_len, &encrypted_key, &k_len,
                                 &iv, &i_len, &tag, &t_len, pubkey, verbose_flag) != 0) {
        EVP_PKEY_free(pubkey);
        free(pubkey_hash_b64); free(message); return 1;
    }
    EVP_PKEY_free(pubkey);

    char *encrypted_b64 = base64_encode(encrypted, e_len);
    char *encrypted_key_b64 = base64_encode(encrypted_key, k_len);
    char *iv_b64 = base64_encode(iv, i_len);
    char *tag_b64 = base64_encode(tag, t_len);
    sanitize_b64(encrypted_b64);
    sanitize_b64(encrypted_key_b64);
    sanitize_b64(iv_b64);
    sanitize_b64(tag_b64);/* Configuration and Networking initialization */
    Config config;
    read_config(config_file_path, &config, verbose_flag);
    bool l2_enabled = (config.sync_psk[0] != '\0');
    if (l2_enabled) {
        mesh_init(config.sync_psk);
    }

    /* We calculate the EXACT length of the entire string (by passing NULL and 0) */
    int total_len = snprintf(NULL, 0, "SEND|%s|%ld|%ld|%s|%s|%s|%s",
                             pubkey_hash_b64, (long)unlock_at, (long)expire_at, 
                             encrypted_b64, encrypted_key_b64, iv_b64, tag_b64);

    if (total_len < 0) {
        log_event("ERROR", -1, NULL, 0, "Failed to calculate buffer size");
        goto cleanup_all;
    }
    const size_t CLIENT_MAX_LIMIT = 50 * 1024 * 1024;
    if ((size_t)total_len > CLIENT_MAX_LIMIT) {
        log_event("ERROR", -1, NULL, 0, "Payload exceeds 50MB limit");
        goto cleanup_all;
    }
    buffer = malloc(total_len + 1);
    if (!buffer) {
        log_event("ERROR", -1, NULL, 0, "Memory allocation failed");
        goto cleanup_all;
    }

    /* Now let's save the data. Now we're sure everything will fit. */
    snprintf(buffer, total_len + 1, "SEND|%s|%ld|%ld|%s|%s|%s|%s",
             pubkey_hash_b64, (long)unlock_at, (long)expire_at, 
             encrypted_b64, encrypted_key_b64, iv_b64, tag_b64);

    SessionTimers tm;
    char current_ip[INET_ADDRSTRLEN] = "unknown";
    int sock = session_open(&config, current_ip, sizeof(current_ip), &tm);

    if (sock < 0) {
        log_event("ERROR", -1, NULL, 0, "Mesh: All node candidates are unreachable");
        goto cleanup_all;
    }

    log_event("DEBUG", -1, current_ip, 0, "Transmission: Sending %d bytes", total_len);
    if (session_send(sock, buffer, (size_t)total_len, &tm)) {
        peer_manager_mark_bad(current_ip);
        log_event("ERROR", -1, current_ip, 0, "Transmission failed or server dropped the connection");
        close(sock);
        goto cleanup_all;
    }

    char *ack = NULL;
    if (session_wait_ack(sock, &ack, &tm) == 0 && ack) {
        printf("Server Result: %s\n", ack);
        free(ack);
    }
    bench_emit(&tm, total_len);

    close(sock); 

cleanup_all:
    if (buffer) free(buffer);
    free(pubkey_hash_b64); free(message);
    free(encrypted); free(encrypted_key); free(iv); free(tag);
    free(encrypted_b64); free(encrypted_key_b64); free(iv_b64); free(tag_b64);
    return 0;
}

/**
 * Отправка сырого бинарного payload (например, файла после file_sync_pack).
 * Payload уже содержит заголовок GORGONA_FILE_MAGIC + сжатые данные.
 * Мы просто шифруем его как обычное сообщение и отправляем через mesh.
 *
 * unlock_at / expire_at ставим «сейчас + 1 час», чтобы файл сразу был доступен.
 */
int alert_send_raw(const char *target_pubkey,
                   const uint8_t *payload, size_t payload_len,
                   time_t unlock_at, time_t expire_at)
{
    if (!target_pubkey || !payload || payload_len == 0) {
        fprintf(stderr, "[sync] alert_send_raw: invalid arguments\n");
        fprintf(stderr, "[decrypt_bin] FAIL at %s:%d — %s\n", __FILE__, __LINE__, ERR_error_string(ERR_get_error(), NULL));
        return -1;
    }
    /* Если передали 0 — ставим разумные дефолты */
    time_t now = time(NULL);
    if (unlock_at == 0) unlock_at = now;
    if (expire_at == 0) expire_at = now + 1800;   /* 30 minutes */

    int result = -1;   /* по умолчанию ошибка */
    char *buffer = NULL;
    char *pubkey_hash_b64 = NULL;
    unsigned char *encrypted = NULL, *encrypted_key = NULL, *iv = NULL, *tag = NULL;
    char *encrypted_b64 = NULL, *encrypted_key_b64 = NULL, *iv_b64 = NULL, *tag_b64 = NULL;/* Путь к публичному ключу */
    char full_pubkey_file[PATH_MAX];
    if (key_arg_resolve(target_pubkey, "pub", full_pubkey_file, sizeof(full_pubkey_file)) != 0) {
        log_event("ERROR", -1, NULL, 0, "Public key file not found: %s", full_pubkey_file);
        return -1;
    }

    FILE *pub_fp = fopen(full_pubkey_file, "rb");
    if (!pub_fp) {
        log_event("ERROR", -1, NULL, 0, "Failed to open public key: %s", full_pubkey_file);
        return -1;
    }
    EVP_PKEY *pubkey = PEM_read_PUBKEY(pub_fp, NULL, NULL, NULL);
    fclose(pub_fp);
    if (!pubkey) {
        log_event("ERROR", -1, NULL, 0, "Failed to parse RSA key: %s", full_pubkey_file);
        return -1;
    }

    /* Hash the key */
    size_t hash_len;
    unsigned char *pubkey_hash = compute_pubkey_hash(pubkey, &hash_len, verbose);
    if (!pubkey_hash) { EVP_PKEY_free(pubkey); return -1; }

    pubkey_hash_b64 = base64_encode(pubkey_hash, hash_len);
    free(pubkey_hash);
    if (!pubkey_hash_b64) return -1;
    sanitize_b64(pubkey_hash_b64);

    /* Шифрование */
    size_t e_len, k_len, i_len, t_len;
    if (encrypt_message_bin_pkey(payload, payload_len,
                                 &encrypted, &e_len,
                                 &encrypted_key, &k_len,
                                 &iv, &i_len, &tag, &t_len,
                                 pubkey, verbose) != 0) {
        EVP_PKEY_free(pubkey);
        goto cleanup;
    }
    EVP_PKEY_free(pubkey);

    encrypted_b64     = base64_encode(encrypted, e_len);
    encrypted_key_b64 = base64_encode(encrypted_key, k_len);
    iv_b64            = base64_encode(iv, i_len);
    tag_b64           = base64_encode(tag, t_len);
    sanitize_b64(encrypted_b64);
    sanitize_b64(encrypted_key_b64);
    sanitize_b64(iv_b64);
    sanitize_b64(tag_b64);

    /* Формируем пакет */
    int total_len = snprintf(NULL, 0, "SEND|%s|%ld|%ld|%s|%s|%s|%s",
                             pubkey_hash_b64, (long)unlock_at, (long)expire_at,
                             encrypted_b64, encrypted_key_b64, iv_b64, tag_b64);
    if (total_len < 0) goto cleanup;

    if ((size_t)total_len > 50 * 1024 * 1024) {
        log_event("ERROR", -1, NULL, 0, "File payload exceeds 50MB limit after encryption");
        goto cleanup;
    }

    buffer = malloc(total_len + 1);
    if (!buffer) goto cleanup;

    snprintf(buffer, total_len + 1, "SEND|%s|%ld|%ld|%s|%s|%s|%s",
             pubkey_hash_b64, (long)unlock_at, (long)expire_at,
             encrypted_b64, encrypted_key_b64, iv_b64, tag_b64);

    /* Network */
    Config config;
    read_config(config_file_path, &config, verbose);
    bool l2_enabled = (config.sync_psk[0] != '\0');
    if (l2_enabled) mesh_init(config.sync_psk);

    SessionTimers tm;
    char current_ip[INET_ADDRSTRLEN] = "unknown";
    int sock = session_open(&config, current_ip, sizeof(current_ip), &tm);
    if (sock < 0) {
        log_event("ERROR", -1, NULL, 0, "Mesh: All node candidates are unreachable");
        goto cleanup;
    }

    if (session_send(sock, buffer, (size_t)total_len, &tm)) {
        peer_manager_mark_bad(current_ip);
        log_event("ERROR", -1, current_ip, 0, "Transmission failed");
        close(sock);
        goto cleanup;
    }

    char *ack = NULL;
    if (session_wait_ack(sock, &ack, &tm) == 0 && ack) {
        if (verbose) printf("Server Result: %s\n", ack);
        free(ack);
    }
    bench_emit(&tm, total_len);
    result = 0;   /* success */

    close(sock);

cleanup:
    free(buffer);
    free(pubkey_hash_b64);
    free(encrypted); free(encrypted_key); free(iv); free(tag);
    free(encrypted_b64); free(encrypted_key_b64); free(iv_b64); free(tag_b64);
    return result;
}

/**
 * Function to recall (cancel) a previously sent alert.
 * Command format: gorgona revoke <id> <pubkey_hash_b64>
 */
int send_revocation(int argc, char *argv[], int verbose_flag) {
    if (argc != 3) {
        fprintf(stderr, "Usage: revoke <alert_id> <pubkey_hash_b64>\n");
        return 1;
    }

    uint64_t alert_id = strtoull(argv[1], NULL, 10);
    const char *pubkey_hash_b64 = argv[2];

    /* Download and encrypt the public key (the server needs it to verify the signature) */
    char pub_path[PATH_MAX];
    if (key_arg_resolve(pubkey_hash_b64, "pub", pub_path, sizeof(pub_path)) != 0) {
        log_event("ERROR", -1, NULL, 0, "Public key file not found: %s", pub_path);
        return 1;
    }
    FILE *f_pub = fopen(pub_path, "rb");
    if (!f_pub) {
        log_event("ERROR", -1, NULL, 0, "Public key file not found: %s", pub_path);
        return 1;
    }
    fseek(f_pub, 0, SEEK_END);
    long pub_fsize = ftell(f_pub);
    fseek(f_pub, 0, SEEK_SET);
    unsigned char *pub_content = malloc(pub_fsize);
    fread(pub_content, 1, pub_fsize, f_pub);
    fclose(f_pub);

    char *pubkey_b64 = base64_encode(pub_content, pub_fsize);
    free(pub_content);

    /* Sign the ID with the private key */
    char priv_path[PATH_MAX];
    if (key_arg_resolve(pubkey_hash_b64, "key", priv_path, sizeof(priv_path)) != 0) {
        log_event("ERROR", -1, NULL, 0, "Private key file not found: %s", priv_path);
        free(pubkey_b64);
        return 1;
    }
    char sig_b64[512] = {0};
    if (sign_message_id(alert_id, priv_path, sig_b64, sizeof(sig_b64), verbose_flag) != 0) {
        log_event("ERROR", -1, NULL, 0, "Failed to sign revocation request");
        free(pubkey_b64);
        return 1;
    }

    /* Network initialization */
    Config config;
    read_config(config_file_path, &config, verbose_flag);
    if (config.sync_psk[0] != '\0') mesh_init(config.sync_psk);

    SessionTimers tm;
    char current_ip[INET_ADDRSTRLEN] = "unknown";
    int sock = session_open(&config, current_ip, sizeof(current_ip), &tm);
    if (sock < 0) { free(pubkey_b64); return 1; }

    /* We are forming a complete team (4 fields after REVOKE|) */
    /* Format: REVOKE|ID|HASH|PUBKEY_B64|SIG_B64 */
    size_t cmd_max = strlen(pubkey_hash_b64) + strlen(pubkey_b64) + strlen(sig_b64) + 128;
    char *cmd = malloc(cmd_max);
    int cmd_len = snprintf(cmd, cmd_max, "REVOKE|%" PRIu64 "|%s|%s|%s", 
                           alert_id, pubkey_hash_b64, pubkey_b64, sig_b64);

    if (session_send(sock, cmd, (size_t)cmd_len, &tm) == 0) {
        char *ack = NULL;
        if (session_wait_ack(sock, &ack, &tm) == 0 && ack) {
            printf("Server Result: %s\n", ack);
            free(ack);
        }
    } else {
        peer_manager_mark_bad(current_ip);
    }

    close(sock);
    free(pubkey_b64);
    free(cmd);
    return 0;
}
