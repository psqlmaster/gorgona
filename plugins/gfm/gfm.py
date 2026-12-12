#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import subprocess
import threading
import time
import json
import os
import sys
import socket
import re
import configparser
import fcntl
from datetime import datetime, timedelta, timezone

# ==============================================================================
# [ КЛАСС GFM (Gorgona Failover Manager) ]
# ==============================================================================


class GFM:
    def __init__(self):
        """
        Инициализация менеджера отказоустойчивости.
        Загружает конфигурацию, определяет роль узла и подготавливает среду.
        """
        # 1. Загрузка параметров из gfm.conf
        self.load_config()

        # 2. Внутреннее состояние системы
        self.role = "STANDBY"
        self.leader_name = None
        self.last_leader_heartbeat = time.time()
        self.last_monitor_sent = 0
        self.current_lsn = "0/0"
        self.is_running = True

        # Состояние эпох (инициализируется до warmup: process_message их обновляет)
        self.epoch = self._read_int_file(self.epoch_path)
        self.seen_epoch = self._read_int_file(self.seen_epoch_path)
        # Эпоха лидера, чей LEADER_STATUS слушаем (для гейта старта PG)
        self.leader_epoch = 0
        # True после собственного фенсинга: не поднимать PG, пока не узрим лидера
        self.fenced = False
        # Для гейта старта: свежий gorgonad ещё не подтянул историю с пиров,
        # поэтому "ничего не слышно" первые секунды - не аргумент.
        self.started_at = time.time()
        self.last_leader_rx = 0.0
        self.leader_pg_failures = 0
        # Local address peers see us at (mesh-presence for quorum checks)
        self.src_ip = None
        self._local_ips_cache = []
        self._local_ips_ts = 0.0
        self.heard_any_leader = False

        # Observability graph (stage 1, read-only): node -> {parent, lsn, epoch, ts}.
        # Built from REPL_STATUS broadcasts only; never feeds HA decisions.
        self.replication_graph = {}
        self.graph_ttl = max(self.heartbeat_interval * 5, self.heartbeat_ttl)
        self.last_repl_sent = 0
        # MONITOR is sent periodically AND right after important events
        # (send_event) and role changes - operators see a fresh snapshot at once.
        self.monitor_dirty = True

        # 3. Флаги и блокировки
        # Используем RLock (Recursive Lock), чтобы один поток мог захватывать замок несколько раз
        self.lock = threading.RLock()
        self.rebuild_in_progress = False
        # Timestamp of the last finished rebuild (healing cooldown guard).
        self.last_rebuild_done_ts = 0.0
        # Exponential backoff after elections aborted by missing quorum:
        # stop spamming CANDIDATE/aborts every election_timeout in a partition.
        self.election_backoff = 0
        self.election_backoff_until = 0.0
        self.failed_replication_checks = 0
        # История запусков auto_rebuild для эскалации: несколько дешевых
        # ребилдов подряд = автосанация не сходится, следующий - полный.
        self.rebuild_times = []
        # Deadlock escape ("all empty/corrupt"): cycles counter for an empty/corrupt
        # DB without a leader, no-source mode and CRITICAL-event anti-spam.
        self.pg_start_attempts = 0
        self.empty_pg_checks = 0
        self.no_source_mode = False
        self.last_no_source_alert = 0.0

        # 4. Подготовка системного окружения
        self.fix_etc_hosts()
        self.is_witness = self.detect_witness_mode()
        self.psk = self.load_psk_from_config()

        # 5. Определение начальной логической роли на основе реальности
        if self.is_witness == True:
            self.role = "WITNESS"
        else:
            try:
                # Проверяем реальное состояние локальной БД (Master или Standby)
                self.sync_role_with_db()
            except Exception as e:
                self.log("Initial DB sync failed: " + str(e))

        self.log("======================================================")
        self.log("--- GFM DISTRIBUTED CLUSTER MANAGER STARTING ---")
        self.log("Node Name       : " + str(self.node_name))
        self.log("Operation Mode  : " + ("WITNESS (Arbitrator)" if self.is_witness else "DATABASE NODE"))
        self.log("Initial State   : " + str(self.role))
        self.log("Election Timeout: " + str(self.election_timeout) + "s")
        self.log("Audit TTL       : " + str(self.event_ttl) + "s")
        self.log("======================================================")

        # 6. Прогрев (Warmup)
        # Читаем историю меша, чтобы не начинать выборы, если лидер уже есть
        try:
            self.warmup_mesh_state()
        except Exception as e:
            self.log("Warmup notice (it's okay for new clusters): " + str(e))

    # --------------------------------------------------------------------------
    # КОНФИГУРАЦИЯ И СИСТЕМНОЕ ОКРУЖЕНИЕ
    # --------------------------------------------------------------------------

    def load_config(self):
        """
        Загрузка параметров из файла конфигурации.
        Поддерживает передачу пути к конфигу через первый аргумент командной строки.
        """
        # 1. Определение пути к файлу конфигурации
        if len(sys.argv) > 1:
            self.config_full_path = sys.argv[1]
        else:
            self.config_full_path = "/etc/gorgona/gfm.conf"

        # Проверяем существование файла по сохраненному пути
        if not os.path.exists(self.config_full_path):
            print(f"FATAL ERROR: Configuration file {self.config_full_path} not found!")
            sys.exit(1)

        conf = configparser.ConfigParser(inline_comment_prefixes=('#', ';'))
        conf.read(self.config_full_path)

        # Секция [cluster]
        self.my_pub_hash = conf.get("cluster", "my_pub_hash").strip()
        # Короткое имя нужно отдельно: под ним нода известна самой себе (/etc/hosts, sudo).
        self.local_hostname = os.uname()[1]
        # Имя, под которым нода представляется в меше и в status JSON.
        self.node_name = conf.get("cluster", "node_address", fallback="").strip() or self.local_hostname
        self.quorum_total_nodes = conf.getint("cluster", "quorum_total_nodes")
        # Уникальный ID кластера (например, pg_prod_5432) для изоляции логов и статусов
        self.cluster_id = conf.get("cluster", "cluster_id", fallback="default").strip()
        # Читаем список узлов для кворума
        nodes_raw = conf.get("cluster", "quorum_nodes", fallback="")
        self.quorum_nodes = []
        for n in nodes_raw.split(","):
            n = n.strip()
            if ":" in n:
                ip, port = n.split(":", 1)
                self.quorum_nodes.append((ip.strip(), int(port.strip())))

        # Секция [postgresql] (Новая секция для мульти-инстанса)
        self.pg_service = conf.get("postgresql", "service_name", fallback="postgresql").strip()
        self.pg_version = conf.get("postgresql", "pg_version", fallback="17").strip()
        self.pg_instance_name = conf.get("postgresql", "pg_instance_name", fallback="main").strip()
        self.pg_port = conf.get("postgresql", "port", fallback="5432").strip()

        # Секция [timings]
        self.heartbeat_interval = conf.getint("timings", "heartbeat_interval")
        self.max_missing_heartbeats = conf.getint("timings", "max_missing_heartbeats")
        self.monitor_interval = conf.getint("timings", "monitor_interval")

        # Специализированные значения TTL (Time To Live)
        self.heartbeat_ttl = conf.getint("timings", "heartbeat_ttl")
        self.event_ttl = conf.getint("timings", "event_ttl")
        self.default_ttl = conf.getint("timings", "default_ttl")
        # graph_ttl >= heartbeat_ttl: pulses delayed by mesh stalls still
        # arrive before expiring; send_ts keeps silence accounting honest.
        self.graph_ttl = max(self.heartbeat_interval * 5, self.heartbeat_ttl)

        # Динамический расчет таймаута выборов
        self.election_timeout = (self.heartbeat_interval * self.max_missing_heartbeats) + 5
        # How long a node with PRIMARY data waits in silence after boot before
        # self-promoting via the startup gate.
        self.startup_gate_grace = conf.getint("timings", "startup_gate_grace",
                                              fallback=self.election_timeout * 5)

        # Секция [paths]
        base_dir_path = conf.get("paths", "base_dir").strip()
        self.gorgona_bin = conf.get("paths", "gorgona_bin").strip()
        self.psql_bin = conf.get("paths", "psql_bin").strip()
        self.pg_ctl_bin = conf.get("paths", "pg_ctl_bin").strip()
        self.rebuild_script = conf.get("paths", "rebuild_script").strip()

        # Производные пути к файлам и ключам
        self.priv_key_path = os.path.join(base_dir_path, f"{self.my_pub_hash}.key")
        self.pub_key_arg = f"{self.my_pub_hash}.pub"
        self.gorgonad_conf_path = os.path.join(base_dir_path, "gorgonad.conf")

        # Файл статуса содержит ID кластера
        self.status_json_path = os.path.join(base_dir_path, f"status_{self.cluster_id}.json")

        # Эпоха промоута (этап 2.5)
        self.epoch_path = os.path.join(base_dir_path, f"epoch_{self.cluster_id}")
        self.seen_epoch_path = os.path.join(base_dir_path, f"epoch_seen_{self.cluster_id}")
        # Каталог данных PG для гейта старта
        self.pg_data = conf.get("paths", "pg_data", fallback="").strip()
        # pg_controldata: право голоса без запущенного PG (см. data_eligible)
        self.pg_controldata_bin = conf.get("paths", "pg_controldata", fallback="pg_controldata").strip() or "pg_controldata"
        self._cd_cache = {}
        self._cd_ts = 0.0

    def _read_int_file(self, path):
        try:
            with open(path) as f:
                return int(f.read().strip())
        except Exception:
            return 0

    def _write_int_file(self, path, value):
        # Атомично: tmp + rename, чтобы рестарт посреди записи не съел эпоху.
        try:
            tmp = path + ".tmp"
            with open(tmp, "w") as f:
                f.write(str(int(value)))
            os.replace(tmp, path)
        except Exception as e:
            self.log("EPOCH PERSIST ERROR: " + str(e))

    def log(self, msg):
        now = datetime.now()
        timestamp = now.strftime('%Y-%m-%d %H:%M:%S')
        print(f"[{timestamp}] [{self.cluster_id}] [{self.role}] {msg}", flush=True)

    def is_port_open(self, host, port):
        """Проверка доступности TCP порта (замена ping)"""
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            return False

    def _get_local_ips(self):
        now = time.time()
        if self._local_ips_cache and (now - self._local_ips_ts) < 60:
            return self._local_ips_cache
        try:
            ips = subprocess.check_output(["hostname", "-I"], timeout=3).decode().split()
        except Exception:
            ips = self._local_ips_cache or []
        self._local_ips_cache = ips
        self._local_ips_ts = now
        return ips

    def _is_local_host(self, host, local_ips=None):
        """True if a quorum_nodes entry refers to this very node. Entries may
        be DNS names (node-a:5432) or IPs; without resolution the node counts
        ITSELF as a remote peer and an isolated leader never fences."""
        if not host:
            return False
        h = str(host).split(":")[0]
        if h in ("127.0.0.1", "localhost", "::1", self.node_name, self.local_hostname):
            return True
        if local_ips is None:
            local_ips = self._get_local_ips()
        if h in local_ips:
            return True
        try:
            resolved = socket.gethostbyname(h)
            if resolved in ("127.0.0.1", "::1") or resolved in local_ips:
                return True
        except OSError:
            pass
        return False

    def get_src_ip(self):
        """Local IP toward the first remote quorum peer (UDP-connect trick, no
        packets sent). Advertised in statuses so quorum checks can match
        mesh presence against list entries."""
        if self.src_ip:
            return self.src_ip
        ip = ""
        local_ips = self._get_local_ips()
        for pip, pport in self.quorum_nodes:
            if self._is_local_host(pip, local_ips):
                continue
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    s.connect((str(pip), int(pport)))
                    ip = s.getsockname()[0]
                finally:
                    s.close()
            except Exception:
                continue
            if ip:
                break
        if not ip:
            ip = local_ips[0] if local_ips else ""
        if ip and self.pg_port:
            ip = ip + ":" + str(self.pg_port)
        self.src_ip = ip
        return ip

    def mesh_present(self, host, max_age=None):
        """True if a member with this name OR address sent a fresh REPL_STATUS
        (alive on mesh even while its PG is temporarily down: rebuild/fenced).
        quorum_nodes entries may be names (graph key) or IPs (src_ip)."""
        if not host:
            return False
        if max_age is None:
            max_age = self.graph_ttl
        host_clean = str(host).split(":")[0]
        host_resolved = ""
        try:
            host_resolved = socket.gethostbyname(host_clean)
        except OSError:
            pass
        now = time.time()
        with self.lock:
            for n, e in self.replication_graph.items():
                if n == self.node_name:
                    continue  # never count our own graph entry as a peer
                eip = (e.get("ip") or "").split(":")[0]
                if n != host_clean and eip != host_clean and (not host_resolved or eip != host_resolved):
                    continue
                # Возраст - по времени ОТПРАВКИ (задержанная пачка не fresher).
                age_ref = e.get("ts_sent") or e["ts"]
                if now - age_ref < max_age:
                    return True
        return False

    def has_network_quorum(self, presence_max_age=None):
        if self.quorum_total_nodes <= 1:
            return True

        reachable_count = 1
        local_ips = self._get_local_ips()
        seen_peers = set()

        for ip, port in self.quorum_nodes:
            # Skip our own entry by NAME or IP (quorum_nodes often holds DNS
            # names; an IP-only check double-counts self => isolated leader
            # reaches quorum alone and never fences).
            if self._is_local_host(ip, local_ips):
                continue

            try:
                peer_key = (socket.gethostbyname(ip), int(port))
            except OSError:
                peer_key = (ip, int(port))
            if peer_key in seen_peers:
                continue
            seen_peers.add(peer_key)

            if self.is_port_open(ip, port):
                reachable_count += 1
            elif presence_max_age is not None and str(port) == str(self.pg_port) and self.mesh_present(ip, presence_max_age):
                self.log(f"Quorum: {ip}:{port} TCP down but mesh-present, counting alive")
                reachable_count += 1

        needed = (self.quorum_total_nodes // 2) + 1
        if reachable_count >= needed:
            return True
        else:
            self.log(f"QUORUM LOST: {reachable_count}/{self.quorum_total_nodes} nodes reachable. Need {needed}.")
            return False

    def safe_db_query(self, query):
        """
        Безопасное выполнение SQL с защитой от наслоения (flock)
        и жестким тайм-аутом.
        """
        lock_file_path = f"/tmp/gfm_db_query_{self.cluster_id}.lock"

        try:
            with open(lock_file_path, 'w') as f:
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return None

                cmd = [
                    "timeout", "3s",
                    "sudo", "-u", "postgres", self.psql_bin,
                    "-p", str(self.pg_port),
                    "-At", "-c", query
                ]

                result = subprocess.check_output(cmd, stderr=subprocess.DEVNULL).decode().strip()
                return result

        except subprocess.CalledProcessError:
            return None
        except Exception as e:
            self.log(f"Query error: {e}")
            return None

    def fix_etc_hosts(self):
        """Оптимизация /etc/hosts для ускорения работы sudo команд внутри GFM"""
        try:
            with open("/etc/hosts", "r") as f:
                content = f.read()
            if self.local_hostname not in content:
                self.log("Optimizing local hostname resolution in /etc/hosts...")
                with open("/etc/hosts", "a") as f:
                    f.write("\n127.0.0.1 " + self.local_hostname + "\n")
        except Exception as e:
            self.log("Warning: Could not update /etc/hosts: " + str(e))

    def detect_witness_mode(self):
        """Определяет, является ли узел Witness-нодой (отсутствие локальной БД)"""
        if os.path.exists(self.psql_bin) == False:
            return True
        try:
            import pwd
            pwd.getpwnam('postgres')
            return False
        except KeyError:
            return True

    def load_psk_from_config(self):
        """Загружает sync_psk из конфигурации сервера для внутренних статус-запросов"""
        try:
            config = configparser.ConfigParser(inline_comment_prefixes=('#', ';'))
            config.read(self.gorgonad_conf_path)
            for section in config.sections():
                if 'sync_psk' in config[section]:
                    return config[section]['sync_psk'].strip()
        except Exception:
            pass
        return None

    # --------------------------------------------------------------------------
    # МЕТОДЫ РАБОТЫ С POSTGRESQL
    # --------------------------------------------------------------------------

    def sync_role_with_db(self):
        if self.is_witness or self.rebuild_in_progress or self.role == "CANDIDATE":
            return
        res = self.safe_db_query("SELECT pg_is_in_recovery();")
        if res is None:
            return
        if res == "f":
            self.role = "LEADER"
        else:
            self.role = "STANDBY"

    def is_replication_active(self):
        if self.is_witness:
            return True
        if self.role != "STANDBY":
            return True
        res = self.safe_db_query("SELECT count(*) FROM pg_stat_wal_receiver;")
        if res is None:
            return True  # Оптимизм: если база занята, считаем что репликация идет
        try:
            return int(res) > 0
        except Exception:
            return False

    def get_replication_status(self):
        """Краткий статус репликации для MONITOR-телеметрии"""
        if self.is_witness:
            return "n/a"
        if self.role == "LEADER":
            res = self.safe_db_query("SELECT count(*) FROM pg_stat_replication;")
            try:
                return "replicas:" + str(int(res))
            except (TypeError, ValueError):
                return "replicas:?"
        if self.lsn_to_int(self.current_lsn) == 0:
            return "empty"
        if self.is_replication_active():
            return "streaming"
        return "not_streaming"

    def get_pg_lsn(self):
        if self.is_witness:
            return "0/0"

        query = """
        SELECT CASE
            WHEN pg_is_in_recovery() THEN GREATEST(COALESCE(pg_last_wal_receive_lsn(), '0/0'), COALESCE(pg_last_wal_replay_lsn(), '0/0'))
            ELSE pg_current_wal_lsn()
        END;
        """
        res = self.safe_db_query(query)
        return res if res else "0/0"

    def lsn_to_int(self, lsn_string):
        """Конвертирует LSN строку (0/4028E10) в целое число для математического сравнения"""
        if not lsn_string or "/" not in lsn_string:
            return 0
        try:
            parts = lsn_string.split('/')
            high_bits = int(parts[0], 16)
            low_bits = int(parts[1], 16)
            return (high_bits << 32) + low_bits
        except Exception:
            return 0

    def _wait_primary(self, attempts=30):
        """Poll until the local PG answers and reports pg_is_in_recovery()='f'."""
        for _ in range(attempts):
            if self.role != "CANDIDATE":
                return False
            try:
                if self.safe_db_query("SELECT pg_is_in_recovery();") == "f":
                    return True
            except Exception:
                pass
            time.sleep(1)
        return False

    def promote_node(self):
        """Promote and VERIFY the primary role before claiming leadership.
        Returns True only when PostgreSQL itself confirms it is out of
        recovery; on failure the node stays STANDBY and no LEADER_STATUS is
        broadcast."""
        if self.is_witness or self.role != "CANDIDATE":
            return False
        self.log("!!! EMERGENCY ACTION: PROMOTING TO MASTER !!!")
        self.send_event(f"PROMOTION INITIATED for {self.cluster_id}")

        try:
            pg_port_i = int(self.pg_port)
        except (TypeError, ValueError):
            pg_port_i = 5432

        started_as_primary = False
        if self.is_port_open("127.0.0.1", pg_port_i):
            cmd = ["sudo", "-u", "postgres", self.pg_ctl_bin, self.pg_version, self.pg_instance_name, "promote"]
            res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if res.returncode != 0:
                self.log("pg_ctlcluster promote exited with code " + str(res.returncode))
            promoted = self._wait_primary()
        else:
            # PG down (fenced or gate-held): promote-by-startup.
            self.log("Promote target has PG down: clearing standby.signal and starting as primary")
            if self.pg_data:
                try:
                    os.remove(os.path.join(self.pg_data, "standby.signal"))
                except FileNotFoundError:
                    pass
                except Exception as e:
                    self.log("standby.signal removal failed: " + str(e))
            self._strip_recovery_settings()
            res = subprocess.run(["systemctl", "start", self.pg_service], capture_output=True, text=True)
            if res.returncode != 0:
                self.log(f"systemctl start {self.pg_service} failed (rc={res.returncode}): {(res.stderr or '').strip()}")
            started_as_primary = True
            promoted = self._wait_primary(attempts=60)

        # If a superior LEADER_STATUS arrived during _wait_primary(),
        # listener_thread moved self.role to STANDBY. Never override it.
        if self.role != "CANDIDATE":
            self.log("Promotion aborted: another leader emerged during PG startup/promote")
            if started_as_primary:
                subprocess.run(["systemctl", "stop", self.pg_service], stderr=subprocess.DEVNULL)
                self.fenced = True
            return False

        if not promoted:
            self.send_event("PROMOTION FAILED: PostgreSQL did not confirm primary role; standing down")
            self.role = "STANDBY"
            self.monitor_dirty = True
            return False

        self.role = "LEADER"
        self.leader_name = None
        self.leader_pg_failures = 0
        self.fenced = False
        self.monitor_dirty = True
        self._strip_recovery_settings()
        return True

    def _strip_recovery_settings(self):
        if self.pg_data:
            try:
                auto = os.path.join(self.pg_data, "postgresql.auto.conf")
                with open(auto) as f:
                    lines = f.readlines()
                kept = [l for l in lines
                        if not re.match(r"\s*(primary_conninfo|primary_slot_name)\s*=", l)]
                if len(kept) != len(lines):
                    tmp = auto + ".gfmtmp"
                    with open(tmp, "w") as f:
                        f.writelines(kept)
                    os.replace(tmp, auto)
                    try:
                        import pwd
                        pw = pwd.getpwnam("postgres")
                        os.chown(auto, pw.pw_uid, pw.pw_gid)
                    except Exception:
                        pass
                    self.log("Promote cleanup: removed stale recovery settings from postgresql.auto.conf")
            except FileNotFoundError:
                pass
            except Exception as e:
                self.log("Promote cleanup warning: " + str(e))

    def demote_node(self, reason_text):
        if self.is_witness:
            return
        self.log(f"!!! FENCING !!! Reason: {reason_text}")
        subprocess.run(["systemctl", "stop", self.pg_service], stderr=subprocess.DEVNULL)
        self.role = "STANDBY"
        self.leader_name = None
        self.leader_pg_failures = 0
        self.monitor_dirty = True
        self.fenced = True

    # --------------------------------------------------------------------------
    # МЕТОДЫ СЕТЕВОГО ВЗАИМОДЕЙСТВИЯ (LAYER 1 MESH)
    # --------------------------------------------------------------------------

    def gorgona_send(self, message_text, ttl_sec_override=None):
        """Отправка зашифрованного сообщения через бинарный клиент gorgona"""
        actual_ttl = ttl_sec_override if ttl_sec_override is not None else self.default_ttl

        now_utc = datetime.now(timezone.utc)
        start_str = now_utc.strftime('%Y-%m-%d %H:%M:%S')
        expire_time = now_utc + timedelta(seconds=actual_ttl)
        end_str = expire_time.strftime('%Y-%m-%d %H:%M:%S')

        cmd = [self.gorgona_bin, "send", start_str, end_str, message_text, self.pub_key_arg]
        try:
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        except subprocess.TimeoutExpired:
            self.log("Gorgona send timed out after 5s (mesh busy), skipping")
        except Exception as e:
            self.log("Gorgona network error: " + str(e))

    def send_event(self, event_description):
        """Отправляет важное событие в Аудит-лог меша (Audit Log)"""
        msg = "EVENT|" + str(self.cluster_id) + "|" + str(self.node_name) + "|" + str(event_description)
        self.gorgona_send(msg, ttl_sec_override=self.event_ttl)
        self.log("AUDIT: " + str(event_description))
        self.monitor_dirty = True

    def broadcast_status(self):
        if self.role != "LEADER":
            return
        current_lsn_val = self.get_pg_lsn()
        msg = f"LEADER_STATUS|{self.cluster_id}|{self.node_name}|{self.epoch}|{current_lsn_val}|{int(time.time() * 1000)}|{self.get_src_ip()}"
        self.gorgona_send(msg, ttl_sec_override=self.heartbeat_ttl)

    def broadcast_repl_status(self):
        """Stage-1 observability: my edge in the replication tree."""
        if self.is_witness or self.role not in ("LEADER", "STANDBY"):
            return
        parent = "-" if self.role == "LEADER" else (self.leader_name or "?")
        # Стендбай объявляет эпоху активного лидера, иначе возвращающийся старый
        # мастер увидит в графе заниженную эпоху и решит, что его эпоха актуальна.
        eff_epoch = self.epoch if self.role == "LEADER" else max(self.epoch, self.leader_epoch)
        sent_ts = int(time.time() * 1000)
        msg = f"REPL_STATUS|{self.cluster_id}|{self.node_name}|{eff_epoch}|{parent}|{self.current_lsn}|{self.get_src_ip()}|{sent_ts}"
        self.gorgona_send(msg, ttl_sec_override=self.heartbeat_ttl)
        with self.lock:
            self.graph_update(self.node_name, parent, self.current_lsn, eff_epoch, self.get_src_ip(), sent_ts)

    def graph_update(self, node, parent, lsn, epoch, ip="", sent_ts=None):
        self.replication_graph[node] = {"parent": parent, "lsn": lsn, "epoch": epoch,
                                        "ip": ip, "ts_sent": sent_ts, "ts": time.time()}

    def controldata(self):
        """Cached pg_controldata output (works while PG is down)."""
        now = time.time()
        if now - self._cd_ts < 10:
            return self._cd_cache
        info = {}
        if self.pg_data and os.path.exists(os.path.join(self.pg_data, "global", "pg_control")):
            try:
                out = subprocess.check_output(
                    [self.pg_controldata_bin, self.pg_data],
                    stderr=subprocess.DEVNULL, timeout=5).decode(errors="replace")
                for line in out.splitlines():
                    if ":" in line:
                        k, v = line.split(":", 1)
                        info[k.strip()] = v.strip()
            except Exception:
                info = {}
        self._cd_cache = info
        self._cd_ts = now
        return info

    def data_eligible(self):
        """Vote eligibility without a running PG."""
        cd = self.controldata()
        if not cd or not cd.get("Database system identifier"):
            return False
        if cd.get("Latest checkpoint location", "0/0") == "0/0":
            return False
        return cd.get("Database cluster state", "") in (
            "DB_SHUTDOWNED", "DB_IN_ARCHIVE_RECOVERY", "DB_IN_PRODUCTION")

    def effective_lsn(self):
        """Arbitration LSN: live PG wins; otherwise the pg_control checkpoint."""
        if self.current_lsn and self.lsn_to_int(self.current_lsn) > 0:
            return self.current_lsn
        cd = self.controldata()
        if cd.get("Database system identifier"):
            return cd.get("Latest checkpoint location", "0/0")
        return "0/0"

    def _send_time(self, ts_str):
        """Unix-time из сообщения (ms если >= 1e12, иначе секунды)."""
        try:
            t = float(ts_str)
        except (TypeError, ValueError):
            return None
        if t >= 1e12:
            t = t / 1000.0
        now = time.time()
        if t > now + 10 or t < now - 3600:
            return None
        return float(t)

    def best_graph_source(self):
        """Freshest graph entry holding data (lsn>0), excluding self."""
        now = time.time()
        best, best_ts = None, 0.0
        with self.lock:
            for n, e in self.replication_graph.items():
                if n == self.node_name or now - e["ts"] > self.graph_ttl:
                    continue
                if self.lsn_to_int(e.get("lsn", "0/0")) > 0 and e["ts"] > best_ts:
                    best, best_ts = n, e["ts"]
        return best

    def graph_prune(self):
        now = time.time()
        for n in [k for k, v in self.replication_graph.items() if now - v["ts"] > self.graph_ttl]:
            del self.replication_graph[n]

    def graph_children(self, node):
        return sorted(n for n, v in self.replication_graph.items() if v["parent"] == node)

    def graph_level(self, node):
        """Hops to the root ('-'); -1 for orphans/cycles."""
        seen = set()
        cur, level = node, 0
        while True:
            entry = self.replication_graph.get(cur)
            if not entry:
                return -1
            if entry["parent"] == "-":
                return level
            if cur in seen or entry["parent"] == "?":
                return -1
            seen.add(cur)
            cur = entry["parent"]
            level += 1

    def warmup_mesh_state(self):
        """Проверка истории меша перед запуском HA цикла (избежание ложных выборов)"""
        self.log("Warmup: Listening live mesh for an active leader status...")
        cmd = ["stdbuf", "-oL", self.gorgona_bin, "listen", "new", self.my_pub_hash]
        window = min(self.election_timeout, 20)
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=window)
            res = p.stdout
        except subprocess.TimeoutExpired as e:
            res = (e.stdout or b"")
            if isinstance(res, bytes):
                res = res.decode(errors="replace")
        except Exception as e:
            self.log("Warmup notice: live listen failed (" + str(e) + ")")
            return
        for line in res.splitlines():
            if "|" in line and not line.startswith(("Server:", "Received", "Alert ID", "Timestamps", "Status:", "Decrypted")):
                self.process_message(line.strip())

    def auto_rebuild(self, target_master_host, reason_description, set_leader=True, force=False):
        """Процедура автоматического запуска ребилда базы (Patroni-style self-healing)"""
        with self.lock:
            if self.is_witness == True or self.rebuild_in_progress == True:
                return
            is_fenced = self.fenced

        # Не запускаем ребилд и не сжигаем счётчик эскалации (rebuild_times),
        # если целевой мастер сам ещё поднимается и не открыл PG-порт.
        # Проверка вынесена за self.lock, чтобы 2s таймаут сокета не тормозил listener.
        # Для fenced-узла не откладываем, чтобы он не завис заблокированным.
        if not is_fenced:
            try:
                _tp = int(self.pg_port)
            except (TypeError, ValueError):
                _tp = 5432
            if not self.is_port_open(str(target_master_host), _tp):
                self.log(f"Auto-rebuild deferred: target {target_master_host}:{_tp} is not accepting connections yet.")
                return

        with self.lock:
            if self.is_witness == True or self.rebuild_in_progress == True:
                return
            self.rebuild_in_progress = True
            self.fenced = False

        now_ts = time.time()
        self.rebuild_times = [t for t in self.rebuild_times if now_ts - t < 300]
        force_full = "full" if (len(self.rebuild_times) >= 2 or force) else ""
        self.rebuild_times.append(now_ts)

        self.log("!!! AUTO-REBUILD TRIGGERED !!! Target Master: " + str(target_master_host))
        if force_full:
            self.send_event("ESCALATED FULL REBUILD from Master: " + str(target_master_host))
        self.send_event("Starting REBUILD cycle from Master: " + str(target_master_host) + ". Reason: " + reason_description)

        def run_recovery_task():
            rc = None
            try:
                if os.path.exists(self.rebuild_script):
                    cmd = ["/bin/bash", self.rebuild_script, self.config_full_path, str(target_master_host)]
                    if force_full:
                        cmd.append("full")
                    res = subprocess.run(
                        cmd,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL
                    )
                    rc = res.returncode
                    if rc != 0:
                        self.log("Rebuild script exited with code " + str(rc))
            except Exception as e:
                self.log("Background recovery thread error: " + str(e))
                self.send_event("RECOVERY FAILED: " + str(e))
            finally:
                self.log("Recovery process finished. RESYNCING node status.")
                with self.lock:
                    self.rebuild_in_progress = False
                    self.last_rebuild_done_ts = time.time()
                time.sleep(10)
                self.sync_role_with_db()
                if self.is_replication_active():
                    self.rebuild_times = []
                if self.role == "STANDBY" and rc == 0:
                    self.send_event("RECOVERY COMPLETED. Node is back in cluster.")
                elif rc not in (0, None):
                    self.send_event("RECOVERY FAILED: rebuild script exit code " + str(rc))

        recovery_thread = threading.Thread(target=run_recovery_task, daemon=True)
        recovery_thread.start()

        with self.lock:
            self.role = "STANDBY"
            if set_leader:
                self.leader_name = target_master_host

    # --------------------------------------------------------------------------
    # ОБРАБОТКА СЕТЕВЫХ СОБЫТИЙ (LISTENER & BRAIN)
    # --------------------------------------------------------------------------

    def listener_thread(self):
        """Основной поток: Слушает зашифрованный меш и ловит статусы соседей"""
        self.log("Mesh Listener Thread active on hash " + str(self.my_pub_hash))
        cmd = ["stdbuf", "-oL", self.gorgona_bin, "listen", "new", self.my_pub_hash]
        while self.is_running:
            self._listener_pass(cmd)
            if self.is_running:
                self.log("Mesh Listener stream ended, reconnecting in 2s...")
                time.sleep(2)

    def _listener_pass(self, cmd):
        proc = None
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
            is_content_on_next_line = False

            for line in proc.stdout:
                if self.is_running == False:
                    break

                raw_line = line.strip()
                if not raw_line:
                    continue

                if "|" in raw_line and ("LEADER_STATUS|" in raw_line or "CANDIDATE|" in raw_line or "REPL_STATUS|" in raw_line):
                    self.process_message(raw_line)
                    is_content_on_next_line = False
                elif "Decrypted Content:" in raw_line:
                    is_content_on_next_line = True
                    continue
                elif is_content_on_next_line == True:
                    if "|" in raw_line:
                        self.process_message(raw_line)
                    is_content_on_next_line = False

            if not self.is_running and proc.poll() is None:
                proc.terminate()
            proc.wait()
        except Exception as e:
            self.log("CRITICAL ERROR: Mesh Listener Thread crashed: " + str(e))
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except Exception:
                    pass

    def process_message(self, raw_payload):
        """Бизнес-логика разрешения конфликтов и обработки сигналов меша"""
        if raw_payload.startswith(("EVENT|", "MONITOR|")):
            return

        # Observability-only branch: graph bookkeeping, no HA state touched.
        if "REPL_STATUS|" in raw_payload:
            idx_r = raw_payload.find("REPL_STATUS|")
            parts = raw_payload[idx_r:].split("|")
            # REPL_STATUS|cid|node|epoch|parent|lsn|src_ip|send_ts
            if len(parts) >= 6 and parts[0] == "REPL_STATUS" and parts[1] == self.cluster_id:
                _, _cid, r_node, r_epoch, r_parent, r_lsn = parts[:6]
                r_ip = parts[6] if len(parts) > 6 else ""
                r_sent = self._send_time(parts[7]) if len(parts) > 7 else None
                if r_node != self.node_name:
                    with self.lock:
                        self.graph_update(r_node, r_parent, r_lsn, int(r_epoch) if r_epoch.isdigit() else 0, r_ip, r_sent)
            return

        # Поля: type|cid|node|epoch|lsn|send_ts|src_ip.
        idx = max(raw_payload.find("LEADER_STATUS|"), raw_payload.find("CANDIDATE|"))
        if idx < 0:
            return
        parts = raw_payload[idx:].split("|")
        if len(parts) < 3:
            return
        msg_type, msg_cid, s_name = parts[0], parts[1], parts[2]

        def _field(i, default=""):
            v = parts[i].strip() if len(parts) > i else ""
            return v if v else default

        s_epoch_str = _field(3, "0")
        s_epoch = int(s_epoch_str) if s_epoch_str.isdigit() else 0
        s_lsn = _field(4, "0/0")
        s_ts_str = _field(5)
        _s_src = _field(6)

        if s_name == self.node_name:
            return
        if msg_cid != self.cluster_id:
            return

        if s_epoch > self.seen_epoch:
            self.seen_epoch = s_epoch
            self._write_int_file(self.seen_epoch_path, s_epoch)

        with self.lock:
            # --- СЦЕНАРИЙ 1: Получен статус действующего Лидера ---
            if msg_type == "LEADER_STATUS":
                now_t = time.time()
                # Устаревшая заявка от зомби-лидера с меньшей эпохой - мимо.
                if self.role == "LEADER" and s_epoch < self.epoch:
                    self.log("Stale LEADER_STATUS from " + s_name + " (epoch " + str(s_epoch) + " < ours " + str(self.epoch) + "). Ignored.")
                    return
                # Безусловно отбрасываем статусы старше уже известной эпохи лидера
                if self.role in ("STANDBY", "CANDIDATE") and s_epoch < self.leader_epoch:
                    self.log("Ignoring older-epoch LEADER_STATUS from " + s_name +
                             " (" + str(s_epoch) + " < leader epoch " + str(self.leader_epoch) + ")")
                    return
                # Кандидат на более свежей эпохе игнорирует устаревшего лидера
                # ДО обновления last_leader_rx / leader_name / last_leader_heartbeat.
                if self.role == "CANDIDATE" and self.epoch > s_epoch:
                    self.log("Ignoring stale leader pulse from " + s_name + " (epoch " + str(s_epoch) + " < my candidacy epoch " + str(self.epoch) + ")")
                    return

                sent = self._send_time(s_ts_str)
                eff = sent if sent is not None else now_t
                if eff > self.last_leader_heartbeat:
                    self.last_leader_heartbeat = eff
                if sent is None or (now_t - sent) < max(self.heartbeat_interval * 2, 15):
                    self.last_leader_rx = now_t
                self.leader_name = s_name
                self.leader_epoch = s_epoch
                self.heard_any_leader = True

                if self.role == "CANDIDATE":
                    self.log("Leader pulse heard from " + s_name + ". Election aborted.")
                    self.role = "STANDBY"

                elif self.role == "LEADER":
                    my_lsn_val = self.lsn_to_int(self.get_pg_lsn())
                    rem_lsn_val = self.lsn_to_int(s_lsn)

                    if s_epoch > self.epoch:
                        i_am_inferior = True
                        conflict_reason = "epoch " + str(s_epoch) + " beats mine " + str(self.epoch)
                    elif s_epoch == self.epoch:
                        i_am_inferior = (
                            rem_lsn_val > my_lsn_val or
                            (rem_lsn_val == my_lsn_val and s_name < self.node_name)
                        )
                        conflict_reason = "LSN/name tie-break at epoch " + str(s_epoch)
                    else:
                        i_am_inferior = False
                        conflict_reason = "stale peer (epoch " + str(s_epoch) + ")"

                    if i_am_inferior:
                        self.demote_node("Superior leader found: " + s_name + " (" + conflict_reason + ")")
                        self.auto_rebuild(s_name, "Rejoining as replica (split-brain resolution)")
                    else:
                        self.log("Conflict with " + s_name + ". I have priority (" + conflict_reason + "). Staying Master.")

            # --- СЦЕНАРИЙ 2: Кто-то другой хочет стать Лидером ---
            elif msg_type == "CANDIDATE":
                if self.role == "STANDBY":
                    # Если соперник уже идёт на выборы и имеет не худший LSN,
                    # откладываем собственный старт на окно кампании, чтобы не
                    # разгонять epoch при сдвиге тиков на 1-2 секунды.
                    my_lsn_val = self.lsn_to_int(self.effective_lsn())
                    rem_lsn_val = self.lsn_to_int(s_lsn)
                    rival_better = rem_lsn_val > my_lsn_val or (rem_lsn_val == my_lsn_val and s_name < self.node_name)
                    if rival_better and s_epoch >= self.seen_epoch:
                        self.election_backoff_until = max(self.election_backoff_until, time.time() + 12)
                elif self.role in ("LEADER", "CANDIDATE"):
                    if s_epoch > self.epoch:
                        is_stronger = True
                    elif s_epoch < self.epoch:
                        is_stronger = False
                    else:
                        my_lsn_val = self.lsn_to_int(self.get_pg_lsn())
                        rem_lsn_val = self.lsn_to_int(s_lsn)
                        is_stronger = rem_lsn_val > my_lsn_val or (rem_lsn_val == my_lsn_val and s_name < self.node_name)

                    if is_stronger and self.role == "CANDIDATE" and s_epoch > self.epoch:
                        self.log("Rival CANDIDATE " + s_name + " (epoch " + str(s_epoch) + ") noted; continuing own election.")
                    elif is_stronger:
                        if self.role == "LEADER":
                            self.log("Challenged by CANDIDATE " + s_name + " (epoch " + str(s_epoch) + "); rebutting with status pulse.")
                            self.broadcast_status()
                        else:
                            self.log("Yielding candidacy to superior node: " + s_name)
                            self.role = "STANDBY"
                            self.election_backoff_until = max(self.election_backoff_until, time.time() + 12)

    def check_pg_startup(self):
        """Гейт старта PG (этап 2.5b)"""
        if self.is_witness or not self.pg_data or self.rebuild_in_progress or self.fenced:
            return
        if (self.no_source_mode
                and os.path.exists(os.path.join(self.pg_data, "PG_VERSION"))):
            return
        try:
            pg_port = int(self.pg_port)
        except (TypeError, ValueError):
            return
        if self.is_port_open("127.0.0.1", pg_port):
            self.pg_start_attempts = 0
            return

        if os.path.exists(os.path.join(self.pg_data, "standby.signal")):
            self.log("Startup gate: starting PG (standby data).")
            self.pg_start_attempts += 1
            subprocess.run(["systemctl", "start", self.pg_service], stderr=subprocess.DEVNULL)
            # A rewind rejoin racing a fresh promote can leave a WAL-corrupt
            # dir that never boots; escalate to full basebackup quickly
            # instead of waiting out the six-attempt desperate path.
            if self.pg_start_attempts >= 2 and (time.time() - self.last_rebuild_done_ts) < 300:
                src = self.leader_name or self.best_graph_source()
                if src:
                    self.log("PG will not start after recent rebuild: escalating to full")
                    self.send_event("ESCALATED FULL REBUILD: post-rebuild PG startup failure")
                    self.auto_rebuild(src, "Post-rebuild PG startup failure", force=True)
            return

        if not self.heard_any_leader and (time.time() - self.started_at) < self.startup_gate_grace:
            fast_ok = False
            if (time.time() - self.started_at) >= self.election_timeout:
                now_t = time.time()
                needed = 1 if self.quorum_total_nodes <= 1 else (self.quorum_total_nodes // 2) + 1
                fresh_max_age = self.heartbeat_interval * 3
                with self.lock:
                    fresh_peers = [
                        e for n, e in self.replication_graph.items()
                        if n != self.node_name
                        and e.get("ts_sent") is not None
                        and (now_t - e["ts_sent"]) < fresh_max_age
                    ]
                has_other_leader = any(
                    e.get("parent") == "-"
                    or e.get("parent") not in (None, "?", self.node_name)
                    for e in fresh_peers
                )
                max_peer_epoch = max((e.get("epoch", 0) for e in fresh_peers), default=0)
                max_cluster_epoch = max(self.seen_epoch, max_peer_epoch)
                if (1 + len(fresh_peers) >= needed
                        and not has_other_leader
                        and max_cluster_epoch <= self.epoch):
                    fast_ok = True
                    self.log(
                        f"Startup gate: fast-booting primary (mesh peers={len(fresh_peers)}, "
                        f"need={needed}, cluster_epoch={max_cluster_epoch} <= ours={self.epoch})."
                    )
            if not fast_ok:
                return

        silence = time.time() - self.last_leader_heartbeat
        if (self.leader_name and self.leader_epoch > self.epoch
                and silence < self.election_timeout * 3):
            self.log("Startup gate: refusing to boot as primary; leader " + str(self.leader_name) +
                     " epoch " + str(self.leader_epoch) + " > ours " + str(self.epoch))
            self.send_event("STARTUP GATE: deferred to higher-epoch leader " + str(self.leader_name))
            self.auto_rebuild(self.leader_name, "Startup gate: higher-epoch leader exists")
            return

        self.log("Startup gate: starting PG (primary data, no superior leader seen).")
        self.pg_start_attempts += 1
        subprocess.run(["systemctl", "start", self.pg_service], stderr=subprocess.DEVNULL)

    # --------------------------------------------------------------------------
    # ГЛАВНЫЙ ЦИКЛ УПРАВЛЕНИЯ (HEARTBEAT & ELECTION)
    # --------------------------------------------------------------------------

    def manager_loop(self):
        """Бесконечный цикл HA-проверок (шаг 5 секунд)"""
        last_hb_sent_at = 0

        while self.is_running:
            maint_flag = f"/tmp/gfm_rebuild_in_progress_{self.cluster_id}.flag"
            if os.path.exists(maint_flag):
                time.sleep(5)
                continue

            # 0. Гейт старта PG
            self.check_pg_startup()

            now = time.time()
            self.current_lsn = self.get_pg_lsn()
            # 1. Синхронизируем роль с реальностью Postgres
            if not self.is_witness and not self.rebuild_in_progress:
                try:
                    self.sync_role_with_db()
                except Exception:
                    pass

            my_lsn_val = self.lsn_to_int(self.current_lsn)
            silence_time = now - self.last_leader_heartbeat

            # --- ЛОГИКА ЛИДЕРА ---
            if self.role == "LEADER":
                try:
                    _pp = int(self.pg_port)
                except (TypeError, ValueError):
                    _pp = 5432
                if self.is_port_open("127.0.0.1", _pp):
                    self.leader_pg_failures = 0
                else:
                    self.leader_pg_failures += 1
                    if self.leader_pg_failures >= 3:
                        self.demote_node("Local PostgreSQL unreachable on leader")
                        time.sleep(5)
                        continue

                if not self.has_network_quorum(presence_max_age=self.graph_ttl):
                    self.demote_node("FENCING: Isolated from quorum. Stopping to prevent Split-Brain.")
                    time.sleep(5)
                    continue

                self.leader_name = None
                if os.path.exists(f"/tmp/gfm_force_leader_{self.cluster_id}.flag"):
                    try:
                        os.remove(f"/tmp/gfm_force_leader_{self.cluster_id}.flag")
                    except OSError:
                        pass
                if (now - last_hb_sent_at) > self.heartbeat_interval:
                    self.broadcast_status()
                    last_hb_sent_at = now

            # --- ЛОГИКА РЕПЛИКИ (STANDBY) ---
            if self.role == "STANDBY":
                last_hb_sent_at = 0
                if self.leader_name and silence_time > self.election_timeout * 2:
                    self.log("Dropping stale leader_name " + str(self.leader_name) + " (silent for " + str(int(silence_time)) + "s)")
                    self.leader_name = None

                force_flag = f"/tmp/gfm_force_leader_{self.cluster_id}.flag"
                if os.path.exists(force_flag):
                    try:
                        os.remove(force_flag)
                    except OSError:
                        pass
                    self.send_event("MANUAL LEADERSHIP REQUESTED via force flag")
                    self.last_leader_heartbeat = 0.0
                    self.rebuild_in_progress = False
                    self.start_election()

                # ПРИОРИТЕТ 1: Выборы (если лидера нет слишком долго)
                if silence_time > self.election_timeout:
                    if not self.is_witness and not self.rebuild_in_progress:
                        if (self.election_backoff
                                and silence_time > self.election_timeout
                                and time.time() < self.election_backoff_until
                                and self.has_network_quorum(presence_max_age=self.heartbeat_interval * 3)):
                            self.log("Election backoff cleared: quorum reachable again")
                            self.election_backoff = 0
                            self.election_backoff_until = 0.0
                        if (my_lsn_val > 0 or self.data_eligible()) and time.time() >= self.election_backoff_until:
                            self.log("TIMEOUT: No pulse from leader for " + str(int(silence_time)) + "s. Initiating election.")
                            self.rebuild_in_progress = False
                            self.start_election()
                        else:
                            if int(now) % 60 == 0:
                                self.log("Standby mode: Database is empty. Waiting for a master...")

                # ПРИОРИТЕТ 2: Ребилд (если лидер слышен, но репликация сломана)
                elif not self.is_witness and not self.rebuild_in_progress and self.leader_name and (time.time() - self.last_rebuild_done_ts) > 30:
                    try:
                        _p2 = int(self.pg_port)
                    except (TypeError, ValueError):
                        _p2 = 5432
                    if self.fenced and silence_time < self.election_timeout:
                        # Quorum is back: the leader is audible on mesh again,
                        # so isolation ended - rejoin as replica (pg_rewind path).
                        self.log("Fenced standby hears leader " + str(self.leader_name) + ": rejoining as replica")
                        self.auto_rebuild(self.leader_name, "Unfence: leader audible after quorum restore")
                    elif not self.is_port_open("127.0.0.1", _p2):
                        self.failed_replication_checks = 0
                    elif my_lsn_val == 0 or self.is_replication_active() == False:
                        self.failed_replication_checks += 1
                        if self.failed_replication_checks < 3:
                            self.log(f"Replication check failed ({self.failed_replication_checks}/3). Waiting for retry...")
                        else:
                            if silence_time < 30:
                                self.log("LOOP TRIGGER: Replication check failed 3 times. Automatic recovery starting...")
                                self.auto_rebuild(self.leader_name, "Confirmed replication failure")
                                self.failed_replication_checks = 0
                    else:
                        self.failed_replication_checks = 0

                # PRIORITY 3 (escape from the "all empty/corrupt" deadlock)
                try:
                    _p = int(self.pg_port)
                except (TypeError, ValueError):
                    _p = 5432
                pg_up = self.is_port_open("127.0.0.1", _p)
                db_empty_live = pg_up and my_lsn_val == 0
                data_broken = (not pg_up) and self.pg_start_attempts >= 6
                if (not self.is_witness and not self.rebuild_in_progress
                        and (db_empty_live or data_broken)
                        and (time.time() - self.last_rebuild_done_ts) > 30):
                    self.empty_pg_checks += 1
                    if self.empty_pg_checks >= 6:
                        self.empty_pg_checks = 0
                        if self.leader_name and silence_time < self.election_timeout:
                            src, is_ldr = self.leader_name, True
                        else:
                            src, is_ldr = self.best_graph_source(), False
                        if src:
                            self.no_source_mode = False
                            self.log("DESPERATE RECOVERY: DB empty/corrupt. Rebuilding from source " + str(src))
                            self.auto_rebuild(src, "Desperate recovery", set_leader=is_ldr)
                        elif time.time() - self.last_no_source_alert > 900:
                            self.no_source_mode = True
                            self.last_no_source_alert = time.time()
                            self.send_event("CRITICAL: local DB empty/corrupt, no recoverable source in cluster - manual restore needed")
                elif my_lsn_val > 0:
                    self.empty_pg_checks = 0
                    self.no_source_mode = False

            # Observability tick (stage 1)
            if not self.is_witness and (now - self.last_repl_sent) > self.heartbeat_interval:
                self.broadcast_repl_status()
                self.last_repl_sent = now

            # 4. Атомарное обновление локального JSON статуса (для Stheno UI)
            try:
                with self.lock:
                    self.graph_prune()
                    my_parent = self.replication_graph.get(self.node_name, {}).get("parent")
                    graph_obj = {n: v["parent"] for n, v in self.replication_graph.items()}
                status_obj = {
                    "node": str(self.node_name),
                    "role": str(self.role),
                    "lsn": str(self.current_lsn),
                    "leader": str(self.leader_name),
                    "rebuild_active": self.rebuild_in_progress,
                    "parent": my_parent,
                    "level": self.graph_level(self.node_name) if my_parent is not None else -1,
                    "children": self.graph_children(self.node_name),
                    "gen": self.epoch,
                    "graph": graph_obj,
                    "update_time": time.time()
                }
                tmp_status = self.status_json_path + ".tmp"
                with open(tmp_status, "w") as f:
                    json.dump(status_obj, f, indent=4)
                os.replace(tmp_status, self.status_json_path)
            except Exception:
                pass

            # 5. MONITOR телеметрия
            if (now - self.last_monitor_sent) > self.monitor_interval or self.monitor_dirty:
                repl_status = self.get_replication_status()
                _t = time.time()
                monitor_msg = ("MONITOR|%s.%03d|" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(_t)), int((_t % 1) * 1000)) + str(self.cluster_id) + "|" + str(self.node_name) + "|" +
                               str(self.epoch) + "|" + str(self.role) + "|" + str(self.current_lsn) + "|" + repl_status + "|" + self.get_src_ip())
                self.gorgona_send(monitor_msg)
                self.last_monitor_sent = now
                self.monitor_dirty = False

            time.sleep(5)

    def start_election(self):
        """Протокол проведения выборов кандидата"""
        if self.is_witness:
            return

        if not self.has_network_quorum(presence_max_age=self.heartbeat_interval * 3):
            self.log("ELECTION ABORTED: No network quorum. Cannot guarantee majority.")
            base = self.election_backoff if self.election_backoff else self.election_timeout
            self.election_backoff = min(base * 2, 300)
            self.election_backoff_until = time.time() + self.election_backoff
            return

        self.role = "CANDIDATE"
        self.fenced = False
        self.election_backoff = 0
        self.election_backoff_until = 0.0
        self.epoch = max(self.epoch, self.seen_epoch) + 1
        self._write_int_file(self.epoch_path, self.epoch)
        lsn_at_election = self.effective_lsn()
        self.log("ELECTION: Broadcasting candidacy at epoch " + str(self.epoch) + ". Local LSN: " + str(lsn_at_election))
        self.send_event("INITIATING ELECTION at epoch " + str(self.epoch) + ". Local LSN: " + str(lsn_at_election))

        self.gorgona_send(f"CANDIDATE|{self.cluster_id}|{self.node_name}|{self.epoch}|{lsn_at_election}|{int(time.time() * 1000)}|{self.get_src_ip()}", ttl_sec_override=20)

        # Окно ожидания для оспорений (10 секунд)
        time.sleep(10)

        if self.role == "CANDIDATE" and (time.time() - self.last_leader_rx) < 12:
            self.log("ELECTION ABORTED at promotion: leader pulses received during candidacy window (delivery stall, not failure).")
            self.role = "STANDBY"
            return

        if self.role == "CANDIDATE":
            self.log("ELECTION WON: No superior nodes found. Seizing leadership at epoch " + str(self.epoch))
            if self.promote_node():
                self.broadcast_status()
            else:
                self.log("Promotion not confirmed; remaining STANDBY, no LEADER_STATUS sent")


# ==============================================================================
# [ ТОЧКА ВХОДА (MAIN) ]
# ==============================================================================

if __name__ == "__main__":
    gfm_daemon = GFM()

    if not os.path.exists(gfm_daemon.priv_key_path):
        print("FATAL ERROR: Control key " + gfm_daemon.priv_key_path + " not found!")
        print("Please check your MY_PUB_HASH in gfm.conf")
        sys.exit(1)

    listener = threading.Thread(target=gfm_daemon.listener_thread, daemon=True)
    listener.start()

    try:
        gfm_daemon.manager_loop()
    except KeyboardInterrupt:
        gfm_daemon.is_running = False
        print("\nGFM shutdown initiated by user.")
        sys.exit(0)
    except Exception as fatal_e:
        print("\nGFM CRASHED: " + str(fatal_e))
        sys.exit(1)