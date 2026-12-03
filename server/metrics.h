/* server/metrics.h */
#ifndef GORGONA_METRICS_H
#define GORGONA_METRICS_H

#include <stdint.h>

void metrics_init_ssl(void);
void handle_https_metrics_request(int client_sd);

/* Event loop and processing latency counters (exported via Prometheus) */
extern uint64_t m_cmd_count, m_cmd_us_total, m_cmd_us_max;
extern uint64_t m_add_alert_count, m_add_alert_us_total, m_add_alert_us_max;
extern uint64_t m_maint_us_total, m_maint_us_max;
extern uint64_t m_vacuum_us_total, m_vacuum_us_max;
extern uint64_t m_connect_peers_us_total, m_connect_peers_us_max;
extern uint64_t m_alerts_ingested, m_alerts_duplicate, m_alerts_rejected;

uint64_t metrics_now_us(void);
void metrics_record(uint64_t *count, uint64_t *total, uint64_t *maxv, uint64_t us);

#endif
