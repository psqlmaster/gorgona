/* 
* BSD 3-Clause License
* Copyright (c) 2025, Alexander Shcheglov
* All rights reserved. 
*/

#ifndef CONFIG_H
#define CONFIG_H
#include <stddef.h>
#define DEFAULT_MAX_ALERTS 1000
#define MAX_CLIENTS 1024
#define DEFAULT_SERVER_PORT 5555
#define DEFAULT_MAX_LOG_SIZE (10 * 1024 * 1024) /* 10 MB */
#define DEFAULT_LOG_LEVEL "info" 
#define DEFAULT_MAX_MESSAGE_SIZE (5 * 1024 * 1024) /* 5 MB by default */
#define DEFAULT_VACUUM_THRESHOLD 25 /* 25% by default */
#define DEFAULT_SYNC_PSK "change-me-immediately"
#define DEFAULT_SYNC_INTERVAL 30 /* min 30 */
#define DEFAULT_MAX_ALERT_TTL 2592000 /* 30 days in seconds*/
#define DEFAULT_DATA_DIR "/var/lib/gorgona"
#define DEFAULT_CONF_DIR "/etc/gorgona"
#define DEFAULT_CONFIG_FILE "/etc/gorgona/gorgonad.conf"
#define DEFAULT_LOG_FILE ""   /* пусто = использовать <data_dir>/gorgonad.log */
#define DEFAULT_VACUUM_CHECK_INTERVAL 300
#define DEFAULT_CHAIN_AUDIT_INTERVAL 0 /* 0 = auto: max(sync_interval*2, 10) */

extern char gorgona_log_file[512];
extern char config_file_path[512];
void read_config(const char *config_path, int *port, int *max_alerts, int *max_clients, size_t *max_log_size,
                 char *log_level, size_t *max_message_size, int *use_disk_db, int *vacuum_threshold,
                 int *sync_interval, int *max_ttl, int *vacuum_check_interval,
                 int *chain_audit_interval); 

#endif
