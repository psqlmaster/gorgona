/* 
* BSD 3-Clause License
* Copyright (c) 2025, Alexander Shcheglov
* All rights reserved. 
*/

#include "alert_db.h"
#include "alert_chaining.h"
#include "gorgona_utils.h"
#include "snowflake.h"
#include "common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dirent.h>
/* include <errno.h> */
#include <sys/mman.h>
#include <fcntl.h>
#include "encrypt.h"

extern int verbose;
extern int max_alerts;
extern int vacuum_threshold; 
extern int max_alert_ttl;

static int cmp_alert_id_asc(const void *a, const void *b) {
    uint64_t id_a = ((const Alert *)a)->id;
    uint64_t id_b = ((const Alert *)b)->id;
    if (id_a < id_b) return -1;
    if (id_a > id_b) return 1;
    return 0;
}

/* A helper function for synchronizing mmap with memory pages */
static int safe_msync(void *addr, size_t len, int flags) {
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) page_size = 4096;
    uintptr_t start = (uintptr_t)addr & ~(page_size - 1);
    size_t full_len = (uintptr_t)addr + len - start;
    return msync((void *)start, full_len, flags);
}

void alert_db_close_all() {
    if (verbose) fprintf(stderr, "Closing alert database and syncing mmap regions...\n");
    for (int sh = 0; sh < g_num_shards; sh++) {
    shard_lock(sh);
    for (int r = 0; r < g_shards[sh].storage.recipient_count; r++) {
        Recipient *rp = &g_shards[sh].storage.recipients[r];
        if (rp->mmap_ptr) {
            safe_msync(rp->mmap_ptr, rp->mmap_size, MS_SYNC);
            munmap(rp->mmap_ptr, rp->mmap_size);
            rp->mmap_ptr = NULL;
        }
        if (rp->fd >= 0) {
            fsync(rp->fd);
            close(rp->fd);
            rp->fd = -1;
        }
    }
    shard_unlock(sh);
    }
}

static void update_alert_pointers(Recipient *rec, unsigned char *old_base, unsigned char *new_base) {
    if (!old_base || !new_base || old_base == new_base) return;
    for (int i = 0; i < rec->count; i++) {
        Alert *a = &rec->alerts[i];
        if (a->is_mmaped) {
            if (a->active_ptr) a->active_ptr = (uint64_t *)(new_base + ((unsigned char *)a->active_ptr - old_base));
            if (a->text) a->text = new_base + (a->text - old_base);
            if (a->encrypted_key) a->encrypted_key = new_base + (a->encrypted_key - old_base);
            if (a->iv) a->iv = new_base + (a->iv - old_base);
        }
    }
}

int alert_db_init(void) {
    char alerts_dir[512];
    snprintf(alerts_dir, sizeof(alerts_dir), "%s/alerts", gorgona_data_dir);
    struct stat st = {0};
    if (stat(alerts_dir, &st) == -1) {
        if (mkdir(alerts_dir, 0700) == -1) return -1;
    }
    return 0;
}

/*
 * Ensure_mmap_capacity,
 * The function does not truncate the file if it is larger on disk than in memory. 
 */
static int ensure_mmap_capacity(Recipient *rec, size_t additional_size) {
    if (rec->fd < 0) {
        char filename[512];
        char *hash_b64 = base64_encode(rec->hash, PUBKEY_HASH_LEN);
        snprintf(filename, sizeof(filename), "%s/alerts/%s.alerts", gorgona_data_dir, hash_b64);
        free(hash_b64);
        rec->fd = open(filename, O_RDWR | O_CREAT, 0600);
        if (rec->fd < 0) return -1;
    }
    struct stat st;
    if (fstat(rec->fd, &st) != 0) return -1;
    size_t current_disk_size = st.st_size;
    size_t required = rec->used_size + additional_size;
    /* ВАЖНО: Мы НИКОГДА не уменьшаем файл в этой функции, 
     * чтобы не отрезать живые алерты при старте сервера!
     * Расширяем mmap только тогда, когда реально не хватает места */
    if (required > current_disk_size || !rec->mmap_ptr) {
        size_t target_size = (required > current_disk_size) ? required : current_disk_size;
        /* Выделяем память с запасом блоками по 1 МБ (минимум 1 МБ) */
        size_t new_size = ((target_size / (1024 * 1024)) + 1) * (1024 * 1024);
        if (new_size > current_disk_size) {
            if (ftruncate(rec->fd, new_size) != 0) return -1;
            fsync(rec->fd);
        }
        unsigned char *old_ptr = rec->mmap_ptr;
        unsigned char *new_ptr = mmap(NULL, new_size, PROT_READ | PROT_WRITE, MAP_SHARED, rec->fd, 0);
        if (new_ptr == MAP_FAILED) return -1;
        update_alert_pointers(rec, old_ptr, new_ptr);
        if (old_ptr) munmap(old_ptr, rec->mmap_size);
        rec->mmap_ptr = new_ptr;
        rec->mmap_size = new_size;
    }
    return 0;
}

int alert_db_revoke_by_id(Recipient *rec, uint64_t alert_id) {
    for (int i = 0; i < rec->count; i++) {
        if (rec->alerts[i].id == alert_id) {
            if (rec->alerts[i].active) {
                alert_db_deactivate_alert(&rec->alerts[i]);
                rec->waste_count++;
                return 0;
            }
            return 1;
        }
    }
    return -1;
}

void alert_db_deactivate_alert(Alert *alert) {
    alert->active = 0;
    if (alert->active_ptr) {
        *(alert->active_ptr) = 0;
        safe_msync(alert->active_ptr, 8, MS_ASYNC);
    }
}

int alert_db_save_alert(Recipient *rec, Alert *alert) {
    /* New Header layout (88 bytes): 
     * ID(8)+C(8)+U(8)+E(8)+ACT(8)+TL(8)+KL(8)+IL(8) [64 bytes]
     * + ContentH(8) + PrevH(8) + CurrH(8) [24 bytes] 
     */
    size_t record_size = 88 + alert->text_len + alert->encrypted_key_len + alert->iv_len + GCM_TAG_LEN + 4;

    if (ensure_mmap_capacity(rec, record_size) != 0) return -1;
    flock(rec->fd, LOCK_EX);

    unsigned char *base = (unsigned char *)rec->mmap_ptr + rec->used_size;
    unsigned char *p = base;

    uint64_t v64;
    v64 = alert->id; memcpy(p, &v64, 8); p += 8;
    v64 = (uint64_t)alert->create_at; memcpy(p, &v64, 8); p += 8;
    v64 = (uint64_t)alert->unlock_at; memcpy(p, &v64, 8); p += 8;
    v64 = (uint64_t)alert->expire_at; memcpy(p, &v64, 8); p += 8;
    
    alert->active_ptr = (uint64_t *)p; 
    v64 = (uint64_t)alert->active; memcpy(p, &v64, 8); p += 8;

    v64 = (uint64_t)alert->text_len; memcpy(p, &v64, 8); p += 8;
    v64 = (uint64_t)alert->encrypted_key_len; memcpy(p, &v64, 8); p += 8;
    v64 = (uint64_t)alert->iv_len; memcpy(p, &v64, 8); p += 8;

    /* --- ADDING HASHES TO DISK --- */
    memcpy(p, &alert->content_hash, 8); p += 8;
    memcpy(p, &alert->prev_hash, 8); p += 8;
    memcpy(p, &alert->curr_hash, 8); p += 8;

    /* Payload */
    memcpy(p, alert->text, alert->text_len); p += alert->text_len;
    memcpy(p, alert->encrypted_key, alert->encrypted_key_len); p += alert->encrypted_key_len;
    memcpy(p, alert->iv, alert->iv_len); p += alert->iv_len;
    memcpy(p, alert->tag, GCM_TAG_LEN); p += GCM_TAG_LEN;

    uint32_t del = ALERT_RECORD_DELIMITER;
    memcpy(p, &del, 4); 

    if (!alert->is_mmaped) {
        free(alert->text); free(alert->encrypted_key); free(alert->iv);
    }

    alert->text = base + 88; // Offset updated to 88
    alert->encrypted_key = alert->text + alert->text_len;
    alert->iv = alert->encrypted_key + alert->encrypted_key_len;
    alert->is_mmaped = true;

    rec->used_size += record_size;
    safe_msync(base, record_size, MS_SYNC);
    
    flock(rec->fd, LOCK_UN);
    return 0;
}

int alert_db_load_recipients(void) {
    char alerts_dir[512];
    snprintf(alerts_dir, sizeof(alerts_dir), "%s/alerts", gorgona_data_dir);
    DIR *dir = opendir(alerts_dir);
    if (!dir) return -1;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        char *ext = strstr(entry->d_name, ".alerts");
        if (ext && strcmp(ext, ".alerts") == 0) {
            char b64[256]; strncpy(b64, entry->d_name, ext - entry->d_name);
            b64[ext - entry->d_name] = '\0';
            size_t dlen; unsigned char *raw = base64_decode(b64, &dlen);
            if (!raw) continue;
            unsigned char hash[PUBKEY_HASH_LEN] = {0};
            memcpy(hash, raw, (dlen < PUBKEY_HASH_LEN) ? dlen : PUBKEY_HASH_LEN);
            free(raw);
            Recipient *rec = add_recipient(hash);
            
            /* Mapping the existing file */
            if (!rec || ensure_mmap_capacity(rec, 0) != 0 || !rec->mmap_ptr) continue;

            struct stat st; fstat(rec->fd, &st);
            unsigned char *base = (unsigned char *)rec->mmap_ptr;
            size_t offset = 0;
            int corrupted = 0;

            /* New header size is 88 bytes (64 baseline + 24 hashes) */
            while (offset + 88 <= (size_t)st.st_size) {
                unsigned char *p = base + offset;
                uint64_t id; memcpy(&id, p, 8);
                if (id == 0) break; 
                
                int _sh = shard_index_for_hash(rec->hash);
                if (id > g_shards[_sh].storage.max_alert_id) g_shards[_sh].storage.max_alert_id = id;
                if (rec->count >= rec->capacity) {
                    rec->capacity += 128;
                    rec->alerts = realloc(rec->alerts, rec->capacity * sizeof(Alert));
                }

                Alert *a = &rec->alerts[rec->count];
                memset(a, 0, sizeof(Alert));
                a->id = id; p += 8;
                
                uint64_t t64;
                memcpy(&t64, p, 8); a->create_at = (time_t)t64; p += 8;
                memcpy(&t64, p, 8); a->unlock_at = (time_t)t64; p += 8;
                memcpy(&t64, p, 8); a->expire_at = (time_t)t64; p += 8;
                
                a->active_ptr = (uint64_t *)p;
                memcpy(&t64, p, 8); a->active = (int)t64; p += 8;
                
                memcpy(&t64, p, 8); a->text_len = (size_t)t64; p += 8;
                memcpy(&t64, p, 8); a->encrypted_key_len = (size_t)t64; p += 8;
                memcpy(&t64, p, 8); a->iv_len = (size_t)t64; p += 8;

                /* --- Loading XXH3 Hashes (24 bytes) --- */
                memcpy(&a->content_hash, p, 8); p += 8;
                memcpy(&a->prev_hash, p, 8); p += 8;
                memcpy(&a->curr_hash, p, 8); p += 8;

                size_t payload = a->text_len + a->encrypted_key_len + a->iv_len + GCM_TAG_LEN + 4;
                if (offset + 88 + payload > (size_t)st.st_size) { corrupted = 1; break; }

                /* Pointers now point past the 88-byte header */
                a->text = base + offset + 88;
                a->encrypted_key = a->text + a->text_len;
                a->iv = a->encrypted_key + a->encrypted_key_len;
                
                memcpy(a->tag, a->iv + a->iv_len, GCM_TAG_LEN);
                
                uint32_t del; 
                memcpy(&del, a->iv + a->iv_len + GCM_TAG_LEN, 4);

                if (del != ALERT_RECORD_DELIMITER) { corrupted = 1; break; }
                
                a->is_mmaped = true; 
                rec->count++; 
                offset += (88 + payload);
            }
            /* --- HEALING LEGACY ALERTS --- */
//            time_t now = time(NULL);
            time_t logical_now = get_cluster_logical_time();
            int healed_count = 0;
            for (int i = 0; i < rec->count; i++) {
                Alert *a = &rec->alerts[i];
                if (a->expire_at == 0) {
                    time_t reasonable_expire = a->create_at + max_alert_ttl;
                    if (reasonable_expire < logical_now + 3600) {
                        reasonable_expire = logical_now + 3600;
                    }
                    a->expire_at = reasonable_expire;
                    healed_count++;
                }
            }
            if (healed_count > 0) {
                log_event("INFO", -1, NULL, 0,
                          "[HEAL] Recipient %s: healed %d legacy eternal alerts (expire_at was 0)",
                          b64, healed_count);
            }
            /* Сортируем массив строго по возрастанию ID и ВСЕГДА
             * детерминированно пересчитываем цепочку хешей от нулевого элемента.
             * Это гарантирует, что одинаковый набор алертов на ЛЮБОЙ ноде
             * даст абсолютно одинаковые хеши, исправляя любые исторические расхождения на диске. */
            if (rec->count > 0) {
                qsort(rec->alerts, rec->count, sizeof(Alert), cmp_alert_id_asc);
                alert_chain_recompute_all(rec);
                if (use_disk_db) {
                    alert_db_sync(rec);
                }
            } else {
                rec->last_hash = 0;
            }

            rec->waste_count = 0;
            for (int i = 0; i < rec->count; i++) {
                if (!rec->alerts[i].active) {
                    rec->waste_count++;
                } else if (rec->alerts[i].expire_at != 0 && 
                           rec->alerts[i].expire_at <= logical_now) {
                    rec->waste_count++;
                }
            }
            rec->used_size = offset;
             
            if (fstat(rec->fd, &st) == 0) {
                size_t disk_size = st.st_size;
                if (disk_size > rec->used_size * 4 && disk_size > 10 * 1024 * 1024) {
                    if (verbose) fprintf(stderr, 
                        "Auto-vacuum: %s disk=%.1fMB used=%.1fKB\n",
                        b64, disk_size/1048576.0, rec->used_size/1024.0);
                    alert_db_sync(rec);
                }
            }
            
            if (corrupted) {
                if (verbose) fprintf(stderr, "Auto-healing corrupted database (88-byte format): %s\n", b64);
                alert_db_sync(rec);
                /* После alert_db_sync mmap пересоздаётся, и last_hash нужно пересчитать.
                 * Хотя qsort уже был выполнен выше, alert_db_sync мог изменить rec->count
                 * (удалить повреждённые записи), поэтому last_hash мог устареть. */
                if (rec->count > 0) {
                    rec->last_hash = rec->alerts[rec->count - 1].curr_hash;
                } else {
                    rec->last_hash = 0;
                }
            }
        }
    }
    closedir(dir);
    return 0;
}

/**
 * Performs database compaction (Vacuum).
 * Removes only physically expired alerts while preserving deactivated ones (tombstones)
 * to maintain hash chain integrity across the P2P network.
 * 
 * @param rec Pointer to the recipient structure.
 * @return 1 if file was deleted, 0 on success, -1 on error.
 */
int alert_db_sync(Recipient *rec) {
    char filename[512], tmp[512];
    char *hash_b64 = base64_encode(rec->hash, PUBKEY_HASH_LEN);
    if (!hash_b64) return -1;
    snprintf(filename, sizeof(filename), "%s/alerts/%s.alerts", gorgona_data_dir, hash_b64);
    snprintf(tmp, sizeof(tmp), "%s/alerts/%s.alerts.tmp", gorgona_data_dir, hash_b64);
//    time_t now = time(NULL);
    time_t logical_now = get_cluster_logical_time();
    int t_fd = open(tmp, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (t_fd < 0) {
        free(hash_b64);
        return -1;
    }
    size_t packed_size = 0;
    int j = 0;
    /* Filter expired records; keep deactivated ones to preserve chain continuity */
    for (int i = 0; i < rec->count; i++) {
        Alert *a = &rec->alerts[i];
        /* 
         * Критерии физического удаления:
         * Алерт истек по времени (expire_at != 0 && <= now)
         * ИЛИ это старый tombstone (active == 0 и старше max_alert_ttl)
         * Это предотвращает бесконечное раздувание файла отозванными алертами,
         * сохраняя при этом недавние tombstones для целостности P2P-цепи.
         */
        bool is_time_expired = (a->expire_at != 0 && a->expire_at <= logical_now);
        bool is_old_tombstone = (!a->active && (logical_now - a->create_at > max_alert_ttl));
        if (is_time_expired || is_old_tombstone) {
            if (!a->is_mmaped) {
                free(a->text); free(a->encrypted_key); free(a->iv);
            }
            continue; /*Пропускаем запись, она не попадет в новый файл */
        }
        /* Shift valid records in memory array */
        if (i != j) rec->alerts[j] = rec->alerts[i];
        uint64_t v64;
        /* Write 88-byte fixed header */
        v64 = a->id; write(t_fd, &v64, 8);
        v64 = (uint64_t)a->create_at; write(t_fd, &v64, 8);
        v64 = (uint64_t)a->unlock_at; write(t_fd, &v64, 8);
        v64 = (uint64_t)a->expire_at; write(t_fd, &v64, 8);
        v64 = (uint64_t)a->active;    write(t_fd, &v64, 8);
        v64 = (uint64_t)a->text_len;   write(t_fd, &v64, 8);
        v64 = (uint64_t)a->encrypted_key_len; write(t_fd, &v64, 8);
        v64 = (uint64_t)a->iv_len;     write(t_fd, &v64, 8);
        /* Persistent hash chain links */
        v64 = a->content_hash; write(t_fd, &v64, 8);
        v64 = a->prev_hash;    write(t_fd, &v64, 8);
        v64 = a->curr_hash;    write(t_fd, &v64, 8);
        /* Write variable payload */
        write(t_fd, a->text, a->text_len);
        write(t_fd, a->encrypted_key, a->encrypted_key_len);
        write(t_fd, a->iv, a->iv_len);
        write(t_fd, a->tag, 16);
        uint32_t del = ALERT_RECORD_DELIMITER; 
        write(t_fd, &del, 4);
        packed_size += (88 + a->text_len + a->encrypted_key_len + a->iv_len + 16 + 4);
        j++;
    }
    rec->count = j;
    /* Хэш-цепь не обнуляем — пересчитываем только связи при удалении протухших, 
     * либо просто берем хвост сохраненной цепи */
    rec->waste_count = 0;
    if (rec->count > 0) {
        rec->last_hash = rec->alerts[rec->count - 1].curr_hash;
    } else {
        rec->last_hash = 0;
    }
    /* После vacuum последний алерт мог измениться (если алерт с максимальным ID истёк).
     * Пересчитываем last_hash, чтобы он указывал на реальный хвост цепи.
     * Без этого SYNC_CHAIN будет отправлять мусорный last_hash пирам → шторм. */
    if (rec->count > 0) {
        rec->last_hash = rec->alerts[rec->count - 1].curr_hash;
    } else {
        rec->last_hash = 0;
    }
    fsync(t_fd);
    close(t_fd);
    /* Handle empty recipient storage */
    if (rec->count == 0) {
        if (rec->mmap_ptr) munmap(rec->mmap_ptr, rec->mmap_size);
        if (rec->fd >= 0) close(rec->fd);
        rec->fd = -1;
        rec->mmap_ptr = NULL;
        rec->mmap_size = 0;
        rec->used_size = 0;
        unlink(filename); unlink(tmp);
        free(hash_b64);
        return 1;
    }
    /* Atomic swap of the database file */
    if (rec->mmap_ptr) munmap(rec->mmap_ptr, rec->mmap_size);
    if (rec->fd >= 0) close(rec->fd);
    if (rename(tmp, filename) != 0) {
        free(hash_b64);
        return -1;
    }
    /* Re-establish memory mapping */
    rec->fd = open(filename, O_RDWR, 0600);
    if (rec->fd < 0) {
        free(hash_b64);
        return -1;
    }
    ftruncate(rec->fd, packed_size);
    rec->used_size = packed_size;
    rec->mmap_size = packed_size; 
    rec->mmap_ptr = mmap(NULL, rec->mmap_size, PROT_READ | PROT_WRITE, MAP_SHARED, rec->fd, 0);
    if (rec->mmap_ptr == MAP_FAILED) {
        rec->mmap_ptr = NULL;
        free(hash_b64);
        return -1;
    }
    /* Relink memory structures to the new mmap region */
    unsigned char *base = (unsigned char *)rec->mmap_ptr;
    size_t off = 0; 
    for (int i = 0; i < rec->count; i++) {
        Alert *a = &rec->alerts[i];
        unsigned char *p = base + off;
        a->active_ptr = (uint64_t *)(p + 32); 
        a->text = p + 88;
        a->encrypted_key = a->text + a->text_len;
        a->iv = a->encrypted_key + a->encrypted_key_len;
        a->is_mmaped = true;
        off += (88 + a->text_len + a->encrypted_key_len + a->iv_len + 16 + 4);
    }
    free(hash_b64);
    return 0; 
}

/**
 * Smart background vacuum.
 * Checks if the amount of physically expired records justifies a file rewrite.
 * Prevents disk thrashing by using size and percentage thresholds.
 * Additionally forces vacuum for large files with high waste_count
 * (even if some tombstones are still young) to prevent multi-hundred-MB bloat.
 */
void alert_db_background_vacuum(void) {
//    time_t now = time(NULL);
    time_t logical_now = get_cluster_logical_time();
    log_event("DEBUG", -1, NULL, 0,
              "[VACUUM] Background check started: recipients=%d, threshold=%d%%, now=%ld",
              storage_total_recipients(), vacuum_threshold, (long)logical_now);

    for (int sh = 0; sh < g_num_shards; sh++) {
    shard_lock(sh);
    for (int r = 0; r < g_shards[sh].storage.recipient_count; r++) {
        StorageCtx *st = &g_shards[sh].storage;
        Recipient *rec = &st->recipients[r];
        log_event("DEBUG", -1, NULL, 0,
                  "[VACUUM] Recipient[%d]: fd=%d, count=%d, used_size=%zu bytes (%.2f MB), waste_count=%d",
                  r, rec->fd, rec->count, rec->used_size,
                  rec->used_size / (1024.0 * 1024.0), rec->waste_count);

        /* Skip closed, empty or small files */
        if (rec->fd < 0) {
            log_event("DEBUG", -1, NULL, 0, "[VACUUM] Recipient[%d]: SKIP - fd < 0", r);
            continue;
        }
        if (rec->count == 0) {
            log_event("DEBUG", -1, NULL, 0, "[VACUUM] Recipient[%d]: SKIP - count == 0", r);
            continue;
        }
        if (rec->used_size < 5 * 1024 * 1024) {
            log_event("DEBUG", -1, NULL, 0,
                      "[VACUUM] Recipient[%d]: SKIP - used_size < 5MB (%.2f MB)",
                      r, rec->used_size / (1024.0 * 1024.0));
            continue;
        }

        /* Calculate reclaimable space.
         * Tombstones younger than max_alert_ttl are intentionally kept
         * for P2P hash-chain integrity. */
        size_t reclaimable_size = 0;
        int expired_count = 0;
        int total_with_expire = 0;
        int reclaimable_count = 0;

        for (int i = 0; i < rec->count; i++) {
            size_t rec_size = 88 + rec->alerts[i].text_len +
                              rec->alerts[i].encrypted_key_len +
                              rec->alerts[i].iv_len + GCM_TAG_LEN + 4;

            if (rec->alerts[i].expire_at != 0)
                total_with_expire++;

            bool is_time_expired = (rec->alerts[i].expire_at != 0 &&
                                    rec->alerts[i].expire_at <= logical_now);
            bool is_old_tombstone = (!rec->alerts[i].active &&
                                     (logical_now - rec->alerts[i].create_at > max_alert_ttl));

            if (is_time_expired)
                expired_count++;

            if (is_time_expired || is_old_tombstone) {
                reclaimable_size += rec_size;
                reclaimable_count++;
            }
        }

        log_event("DEBUG", -1, NULL, 0,
                  "[VACUUM] Recipient[%d]: expired=%d/%d (with expire_at), "
                  "reclaimable=%d alerts / %zu bytes (%.2f MB)",
                  r, expired_count, total_with_expire,
                  reclaimable_count, reclaimable_size,
                  reclaimable_size / (1024.0 * 1024.0));

        /* --- Decision logic --- */
        int waste_percent_by_size = 0;
        if (reclaimable_size > 0 && rec->used_size > 0)
            waste_percent_by_size = (int)((reclaimable_size * 100ULL) / rec->used_size);

        int waste_percent_by_count = 0;
        if (rec->count > 0)
            waste_percent_by_count = (int)((rec->waste_count * 100) / rec->count);

        bool should_vacuum = false;
        const char *trigger_reason = NULL;

        /* Classic path: enough physically reclaimable bytes */
        if (waste_percent_by_size >= vacuum_threshold) {
            should_vacuum = true;
            trigger_reason = "reclaimable_size";
        }
        /* Aggressive path for large files: high waste_count even if
           some tombstones are still young. Prevents 100+ MB bloat. */
        else if (rec->used_size > 20 * 1024 * 1024 &&
                 waste_percent_by_count >= vacuum_threshold) {
            should_vacuum = true;
            trigger_reason = "waste_count (force)";
        }

        if (should_vacuum) {
            if (strcmp(trigger_reason, "waste_count (force)") == 0) {
                log_event("INFO", -1, NULL, 0,
                          "[VACUUM] TRIGGERED for Recipient[%d] via waste_count (force): "
                          "count_waste=%d%% (threshold=%d%%), used=%.2f MB, "
                          "waste_count=%d/%d (reclaimable_now=%.2f MB, will free what is eligible)",
                          r, waste_percent_by_count, vacuum_threshold,
                          rec->used_size / (1024.0 * 1024.0),
                          rec->waste_count, rec->count,
                          reclaimable_size / (1024.0 * 1024.0));
            } else {
                log_event("INFO", -1, NULL, 0,
                          "[VACUUM] TRIGGERED for Recipient[%d] via reclaimable_size: "
                          "size_waste=%d%% (threshold=%d%%), reclaimable=%.2f MB, "
                          "used=%.2f MB, expired=%d",
                          r, waste_percent_by_size, vacuum_threshold,
                          reclaimable_size / (1024.0 * 1024.0),
                          rec->used_size / (1024.0 * 1024.0),
                          expired_count);
            }
            int sync_result = alert_db_sync(rec);
            if (sync_result == 0) {
                log_event("INFO", -1, NULL, 0,
                          "[VACUUM] Successfully completed for Recipient[%d]", r);
            } else if (sync_result == 1) {
                log_event("INFO", -1, NULL, 0,
                          "[VACUUM] File deleted (empty recipient) for Recipient[%d]", r);
            } else {
                log_event("ERROR", -1, NULL, 0,
                          "[VACUUM] FAILED for Recipient[%d]", r);
            }
        } else {
            if (reclaimable_size == 0) {
                log_event("DEBUG", -1, NULL, 0,
                          "[VACUUM] Recipient[%d]: SKIP - no reclaimable space "
                          "(reclaimable=0, used_size=%zu, waste_count=%d)",
                          r, rec->used_size, rec->waste_count);
            } else {
                log_event("DEBUG", -1, NULL, 0,
                          "[VACUUM] Recipient[%d]: SKIP - size_waste=%d%% count_waste=%d%% "
                          "< threshold %d%%",
                          r, waste_percent_by_size, waste_percent_by_count, vacuum_threshold);
            }
        }
    }
    shard_unlock(sh);
    }

    log_event("DEBUG", -1, NULL, 0, "[VACUUM] Background check completed");
}
