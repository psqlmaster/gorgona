<p align="center">
  <a href="http://gorgonad.mooo.com" target="_blank" rel="noopener noreferrer">
    <img src="gorgona.jpg" alt="Gorgona" width="100%">
  </a>
</p>

[![Live Demo](https://img.shields.io/badge/Live%20Demo-gorgonad.mooo.com-brightgreen?style=flat-square&logo=googlechrome&logoColor=white)](http://gorgonad.mooo.com)
[![GitHub release (latest by date)](https://img.shields.io/github/v/release/psqlmaster/gorgona?style=flat-square&color=blue)](https://github.com/psqlmaster/gorgona/releases)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-orange?style=flat-square)](license.txt)
[![Security Policy](https://img.shields.io/badge/Security-Policy-238636?style=flat-square&logo=github)](SECURITY.md)
[![GitHub repo size](https://img.shields.io/github/repo-size/psqlmaster/gorgona?style=flat-square&color=yellow&label=size)](https://github.com/psqlmaster/gorgona)
[![Language: C11](https://img.shields.io/badge/Language-C11-00599C?style=flat-square&logo=c)](https://en.cppreference.com/w/c/11)
[![Dependencies: OpenSSL only](https://img.shields.io/badge/Dependencies-OpenSSL%20only-brightgreen?style=flat-square)](Makefile)
#### Gorgona Chain. Decentralized P2P Cron & Remote Execution Engine. End-to-End Encrypted, Time-Locked, and Resilient.  

---

#### Quick Start Gorgona Stheno 

![Gorgona Stheno demo: send a time-locked alert from the CLI, it unlocks on the dashboard at unlock_at](docs/demo.gif)

> **Note:** Use the following credentials for demo access at [https://gorgonad.mooo.com/](https://gorgonad.mooo.com/):
> - **Username:** `demo`
> - **Password:** `demo`

##### Install / Update -> Gorgona Stheno

One command does both: it installs the container on the first run and
updates it afterwards. Your settings in `/etc/gorgona` and
`/var/lib/gorgona` are **never deleted**.

```bash
curl -fsSL https://raw.githubusercontent.com/psqlmaster/gorgona/master/gorgona_stheno_install.sh | sudo bash
```

> ℹ️ Docker must already be installed. If it is not, the script tells you
> and stops - it does not install Docker for you.

- [Gorgona Stheno -> Web UI Documentation ↗](docs/Gorgona_Stheno.md)

---

### Cryptographically Deterministic Immutable Ledger

Every alert ingested into `gorgona` forms an unbreakable, mathematically provable linear ledger. Computing at **30+ GB/s** via XXH3, the mesh continuously enforces cryptographic continuity without blockchain overhead:

$$H_i = \text{XXH3-64}\Big(\text{ID}_i \;\parallel\; H_{i-1} \;\parallel\; \text{XXH3-64}(\text{Payload}_i)\Big)$$

| Argument | Type | Description |
| :--- | :--- | :--- |
| **$H_i$** | `uint64` | **Current Link Hash** - The immutable cryptographic fingerprint of this specific alert. |
| **$\text{ID}_i$** | `uint64` | **Monotonic Snowflake ID** - Strictly ordered 64-bit integer encoding cluster millisecond pulse and node sequence. |
| **$H_{i-1}$** | `uint64` | **Cryptographic Ancestor Anchor** - Hash of the immediate predecessor. Anchors to sliding-window history even across memory compaction. |
| **$\text{Payload}_i$** | `bytes` | **Zero-Knowledge Envelope** - Hash digest of raw E2E encrypted components: $(\text{Ciphertext} \parallel \text{EncryptedKey} \parallel \text{IV} \parallel \text{AuthTag})$. |

> 🛡️ **Zero-Drift Guarantee:** If a single bit in history, payload, or ordering is altered or dropped across the P2P mesh, $H_i \neq H_{peer}$. The background Anti-Entropy engine immediately detects the fork, locates the common ancestor, and autonomously heals the ledger.

--- 

- [Quick Start Gorgona Stheno](#quick-start-gorgona-stheno) 
  - [Gorgona Stheno -> Web UI Documentation ↗](docs/Gorgona_Stheno.md)
- [Introduction](#introduction)
- [Project Overview & Deep Dive (DeepWiki) ↗](https://deepwiki.com/psqlmaster/gorgona/1-gorgona:-overview)
- [Features](#features)
- [Plugins](#plugins)
  - [Proxmox integration: A lightweight bridge](#proxmox-bridge)
  - [Resilient P2P Telemetry for Prometheus Monitoring](plugins/prom_push/readme.md)
  - [Gorgona Python Sender Plugin](plugins/sender_python/readme.md)
  - [Gorgona stheno bridge http](plugins/stheno_bridge_http/readme.md)
  - [Distributed PostgreSQL High-Availability manager with LSN-based consensus and automated self-healing.](plugins/gfm/readme.md)
- [Advantages](#advantages)
- [Quick Start](#quick-start)
- [Installation](#installation)
  - [Install Client and Server](#install-client-and-server)
- [Configuration](#configuration)
  - [Server Configuration (gorgonad.conf)](#server-configuration-gorgonadconf)
  - [Client Configuration (gorgona.conf)](#client-configuration-gorgonaconf)
      - [Service Installation (systemd)](#service-installation-systemd)
      - [Service Installation (FreeBSD rc.d) ↗](FreeBSD/readme.md#4-setting-up-the-background-service-rcd)
- [Usage](#usage)
  - [Flags](#flags)
  - [Generate Keys](#generate-keys)
  - [Send Message](#send-message)
  - [Listen for Messages](#listen-for-messages)
  - [Run Server](#run-server)
- [Flowchart of Server Operation](#flowchart-of-server-operation)
- [Advanced Use Case: The Dead Man's Switch (DMS)](#advanced-use-case-the-dead-mans-switch-dms)
- [Monitoring & Observability](#monitoring--observability)
- [Future Plans & Evolution](#future-plans--evolution)
- <a href="#testing">Testing <img src="https://img.shields.io/badge/YouTube-Demo-red?logo=youtube" height="18" style="vertical-align:middle;"></a>
- [More examples](#more-examples)

---
#### Introduction

`gorgona` is a secure, end-to-end encrypted messaging and telemetry mesh system featuring cryptographic time-locks and automated expiration. Using RSA for key exchange and AES-GCM for content encryption, the network operates in zero-knowledge mode: nodes only route and store ciphertext without access to plaintext, making it ideal for scheduled disclosures, emergency fail-safes, and sensitive telemetry.

The ecosystem comprises three core components:
* **`gorgonad`**: The high-performance mesh daemon responsible for distributed storage, peer synchronization, and encrypted alert delivery.
* **`gorgona`**: An autonomous intelligent CLI client featuring self-healing connectivity with parallel non-blocking peer probes, a single-session batch queue (`send --batch`), asynchronous command execution under `-e`, and local deduplication for exactly-once execution.
* **`gorgona_stheno`**: A containerized web gateway and management dashboard providing a real-time alert stream, multi-key subscription controls, robust snapshot synchronization, and authenticated webhook dispatching.

#### Features

- **[Immutable Hash Chaining ↗](docs/replication.md)**: Every alert is cryptographically linked to its predecessor using the **XXH3-64** algorithm. This creates a verifiable ledger of messages where any alteration of historical data (even directly in the `mmap` files) is immediately detected and rejected by the mesh.
- **Dual-Layer Cryptography**: Total security isolation.
    - **Layer 1 (Command Plane)**: End-to-End security using RSA-OAEP for key transport and AES-256-GCM for content. The server acts as a "blind carrier" and never sees raw data.
    - **Layer 2 (Management Plane)**: Administrative traffic (PEX, Sync, Heartbeats) is encapsulated in a secondary AES-256-GCM layer keyed by a cluster-wide PSK.
- **Intelligent Mesh Networking**: High-speed P2P backbone with automated Peer Exchange (**PEX**). Nodes dynamically discover the cluster topology via gossip protocol, allowing the mesh to expand without manual configuration.
- **Hybrid Operation Modes**:
    - **Smart Mesh Mode**: Enabled by providing a `sync_psk` in the client config. The client uses the Layer 2 Management Plane to discover the full cluster topology via PEX, monitors peer health (Gorgona Score), and automatically switches to the fastest available node.
    - **Legacy Mode**: Active when `sync_psk` is omitted or commented out. The client acts as a traditional point-to-point utility, connecting strictly to the single IP/Port defined in the configuration.
- **Execution Sovereignty**: Uses a memory-mapped persistent history log (`<data_dir>/history.log`, default: `/var/lib/gorgona/history.log`) to ensure that even if the client jumps between different servers, a unique Snowflake command is executed exactly once.
- **Batch Queue Ingestion**: `gorgona send --batch` streams thousands of time-locked messages over one authenticated session at ~1600 msg/s, with per-line error attribution and recipient key caching.
- **Non-blocking Command Execution**: under `-e`, decrypted commands run in forked children while the listener keeps receiving; execution timeouts still report back to the alert sender.
- **Performance-Based Routing (Gorgona Score)**: Real-time health monitoring using RTT latency and rolling-average throughput. The system autonomously prioritizes high-performance paths and suppresses "toxic" (slow or unstable) nodes.
- **Continuous Anti-Entropy (Exponential Tail Sampling)**: Nodes don't just sync by MaxID; they perform a recursive "Common Ancestor" search using hash samples. This allows the system to autonomously "heal" gaps in history and reconcile divergent branches (forks) with minimal network traffic.
- **Time-Locked Execution**: A decentralized "crypto-cron" with 1ms precision. Encrypted payloads are strictly time-bound: they unlock exactly at `unlock_at` and are automatically purged after `expire_at`.
- **Autonomous Self-Healing**: Built-in persistence for active peers via `<data_dir>/peers.cache` (default: `/var/lib/gorgona/peers.cache`). Nodes can bootstrap themselves and rebuild the entire mesh map even if the primary seed nodes are permanently unavailable.
- **Anti-Replay Protection**: Integrated defense against network packet re-injection using cryptographic Proof-of-Knowledge handshakes, staleness filters, and sliding-window deduplication.
- **Hybrid Protocol Sniffer**: A versatile engine that detects and handles binary length-prefixed packets (for high-speed data) and plain-text commands (for interactive diagnostics and health checks).
- **Flexible & Efficient Storage**: High-speed In-Memory mode or `mmap`-backed disk persistence. Features automatic ring-buffer management and "Vacuum" auto-compaction to keep the database lean and fast.
    - **Resilient Mmap Persistence**: Uses a robust 88-byte header format to store metadata and XXH3 hashes. Features automatic **Re-chaining** logic: if an alert is "backfilled" from the past, the system automatically recalculates and re-signs all subsequent hashes to maintain ledger continuity.
- **Fast & Lightweight**: Zero-dependency implementation in pure C99/C11 with OpenSSL. Engineered for high concurrency, low latency, and a minimal resource footprint in critical infrastructure.
    - **XXH3-64 Integration**: Chaining logic uses the ultra-fast XXH3 hashing algorithm (30+ GB/s), ensuring that mathematical integrity checks add zero measurable latency to alert ingestion and replication.
- **Authorized Message Revocation**: Scheduled tasks can be cancelled before they unlock. The revocation process uses RSA digital signatures to prove ownership to the mesh nodes. Since servers are "blind carriers", only the holder of the private key can authorized the deletion of a message across the entire P2P network.

#### plugins    

##### proxmox bridge
- **Proxmox VE (8.2+)** integration: A lightweight bridge that receives Webhook notifications and forwards them to the Gorgona P2P Mesh Network -> [View Setup Guide](plugins/proxmox/readme.md)

##### prom_push plugin for gorgona
- [View Setup Guide](plugins/prom_push/readme.md)

##### Gorgona stheno bridge http
- [View Setup Guide](plugins/stheno_bridge_http/readme.md)

##### Distributed PostgreSQL High-Availability manager with LSN-based consensus and automated self-healing.
- [Distributed PostgreSQL High-Availability manager with LSN-based consensus and automated self-healing.](plugins/gfm/readme.md)

#### Advantages

- **High Availability**: If one server goes down, messages are preserved and accessible via other replicated nodes.
- **Uncompromised Security**: Messages remain confidential even if the server is breached.
- **Versatile Use Cases**: Ideal for personal reminders, corporate alerts, whistleblower tools, or automated data releases.
- **Scalable Architecture**: P2P replication allows building a fault-tolerant network without a single point of failure.
- **No Third-Party Reliance**: Operates locally or via direct client-server communication.
- **Flexible Storage Options**: Run in memory-only mode for high-speed, ephemeral operations or enable disk persistence for durability without losing alerts on server restarts.

#### Resilience & Bootstrapping

Gorgona is designed to survive total infrastructure failures:
- **Peer Caching**:  Discovered nodes are persisted to `<data_dir>/peers.cache` (default: `/var/lib/gorgona/peers.cache`). If the primary server in the config is down, the client will attempt to reach the mesh using all known historical addresses.
- **Execution Idempotency**: he client tracks processed Alert IDs in a high-performance text-based log at `<data_dir>/history.log` (default: `/var/lib/gorgona/history.log`). This log prevents command re-runs when transitioning between mesh nodes.
- **Penalty Box**: If a node misbehaves or drops the connection during handshake, the client applies a temporary 5-minute "penalty," automatically excluding it from the connection race to favor stable providers.

#### Multi-Platform support (Embedded Friendly)

Gorgona is engineered for standard Linux servers and restricted embedded systems:
- **FreeBSD & OPNsense Native**: Native build system via `gmake` (Clang), dedicated `rc.d` service supervisor, and CrowdSec automation -> [View FreeBSD Guide](FreeBSD/readme.md).
- **Native OpenWrt support**: Cross-compiled binaries available for `x86_64` and `aarch64` (OpenWrt 23.05/24.10).
- **OpenBMC ready**: Extremely low footprint and zero-dependency C implementation make it ideal for Baseboard Management Controllers (BMC).
- **Storage longevity**: Optimized `mmap` I/O significantly reduces Flash memory wear-leveling cycles on routers and IoT devices.


#### Accessing the Dashboard

1. **Open your browser** and go to: `https://<your-server-ip>:8000/`
   > **Note:** Make sure to use **HTTPS**, as it is required for modern browser features like Desktop Notifications and the Clipboard API.

2. **Handling the SSL Warning:**
   Since the system uses a self-signed certificate generated during installation, your browser will display a security warning (e.g., *"Your connection is not private"*).
   * **In Chrome/Edge:** Click **Advanced** and then click **Proceed to <your-ip> (unsafe)**.
   * **In Firefox:** Click **Advanced**, then click **Accept the Risk and Continue**.

3. **Login Credentials:**
   * **Default Login:** `admin`
   * **Default Password:** `admin`
   *(It is highly recommended to change your password in the Preferences menu after the first login.)*

4. **Enable Features:**
   Once logged in, the browser may ask for permission to **Show Notifications**. Click **Allow** to receive real-time desktop alerts.

---

#### Quick Start

```bash
sudo apt update && sudo apt install -y libssl-dev git gcc make && \
git clone https://github.com/psqlmaster/gorgona.git && \
cd gorgona && make clean && make && sudo mkdir -p /etc/gorgona /var/lib/gorgona && \
printf "[server]\nip = 46.138.247.148\nport = 7777\nsync_psk = BQQCyN8zo4La2lRSIQ2jLp5imEa0JzdXp2PKogP3\n" | sudo tee /etc/gorgona/gorgona.conf >/dev/null && \
sudo mv RWTPQzuhzBw=.pub RWTPQzuhzBw=.key /etc/gorgona/ && sudo cp ./gorgona /usr/bin && sudo mkdir -p /var/lib/gorgona && \
sudo gorgona listen last 4 RWTPQzuhzBw=
```

### Installation

Minimal source-only checkout for building (skips `test/`, `plugins/`, `docs/` blobs entirely):

```bash
git clone --filter=blob:none --sparse https://github.com/psqlmaster/gorgona.git && \
cd gorgona && git sparse-checkout init --cone && git sparse-checkout set common client server
```

> `init --cone` is required on git older than 2.37 (e.g. Astra Linux 1.7 ships
> git 2.30): there `sparse-checkout set` defaults to non-cone patterns and
> checks out only the listed directories, dropping root-level files including
> the `Makefile`, so `make` fails with "No rule to make target 'clean'".
> Cone mode always keeps root files; on git >= 2.37 the flag is a no-op.
>
> Do not add `--depth 1` here: shallow clones fetch no tags, so `make` cannot
> resolve the version via `git describe` and stamps binaries with `0.0.0`.
> A blobless clone without `--depth` still stays small (~0.6 MB of history)
> and keeps the `gorgona-v*` / `gorgonad-v*` tags that carry the version.

Install dependencies (OpenSSL required):

- On Debian/Ubuntu: `sudo apt update && sudo apt install -y libssl-dev git gcc make`
- On Fedora: `sudo dnf install openssl-devel`
- On REDOS: `sudo yum install openssl11 openssl11-devel`
- On centos: `sudo yum install -y git gcc make pkgconfig check check-devel openssl-devel`
- On macOS: `brew install openssl`
- On FreeBSD / OPNsense: `pkg install -y gmake git` *(Clang & OpenSSL included in base system)*. See [FreeBSD Build Guide](FreeBSD/readme.md).

> Note: Tested on Debian, Fedora, Centos and RED OS.
> Binary Compatibility
> Official `.deb` packages are built on **Debian 12 (Bookworm)**. 
> While they are compatible with most modern Linux distributions, for older systems or non-Debian distros, it is recommended to build from source.

Build the project:

```bash
make clean && make
```

Builds `gorgona` (client) and `gorgonad` (server). One binary only: `make client` or `make server`. Clean: `make clean`. Rebuild: `make rebuild`.

For clangd or any other indexer, generate the compilation database from the real
build flags (it is not committed; regenerate it after adding a source file):

```bash
make compile-commands
```

#### Install Client and Server
[releases](https://github.com/psqlmaster/gorgona/releases) 📦

```bash
sudo dpkg -i ./gorgona_<version>_amd64.deb
sudo dpkg -i ./gorgonad_<version>_amd64.deb
```
---

#### Configuration

All configuration files are located in `/etc/gorgona/`.

##### Server Configuration (gorgonad.conf)
Controls the `gorgonad` daemon behavior.
```ini
# vim /etc/gorgona/gorgonad.conf
[server]
port = 7777                                            # Listen port
max_alerts = 1000                                      # Max alerts stored per key (systemctl reload gorgonad)
max_alert_ttl = 7776000                                # (90 days) lifetime in seconds (systemctl reload gorgonad)
max_clients = 1024                                     # Connection slot ceiling; slots are allocated on demand up to this limit (systemctl reload gorgonad; decrease closes excess slots)
max_log_size = 10                                      # Log rotation size in MB (systemctl reload gorgonad)
log_level = info                                       # info, error, or debug (systemctl reload gorgonad)
max_message_size = 5                                   # Max message size in MB (systemctl reload gorgonad)
use_disk_db = true                                     # Enable persistent storage (requires restart to change)
vacuum_threshold_percent = 50                          # Auto-cleanup threshold for deleted records (systemctl reload gorgonad)
vacuum_check_interval = 300                            # Check the status every 300 seconds (5 minutes) 
# paths
data_dir = /var/lib/gorgona                            # Base directory for DB, cache, and logs
conf_dir = /etc/gorgona                                # Directory for config files and TLS certs
log_file = /var/log/gorgona/gorgonad.log               # Optional; if log_file is not specified, <data_dir>/gorgonad.log (default: /var/lib/gorgona/gorgonad.log)

[replication]
# If sync_psk is set, the client joins the Layer 2 Mesh:
# 1. Automatically discovers new nodes and updates <data_dir>/peers.cache
# 2. Uses parallel probes (Happy Eyeballs) to find the fastest entry point
# 3. Prioritizes 127.0.0.1 if a local sidecar daemon is running
# support (systemctl reload gorgonad)
sync_psk = BQQCyN8zo4La2lRSIQ2jLp5imEa0JzdXp2PKogP3    # P2P cluster authentication key
sync_interval = 60                                     # Mesh maintenance frequency (sec) (systemctl reload gorgonad)
chain_audit_interval = 0                               # Peer chain-tip reconciliation period; 0 = auto max(sync_interval*2, 10)s (systemctl reload gorgonad)
peer = 46.138.247.148:7777                              # Remote peer address(seed) to sync with
#peer = node-beta.gorgona.local:7777                   # Remote peer (FQDN/DNS format)
```

##### Client Configuration (gorgona.conf)
Controls the `gorgona` client and Remote Command Execution (RCE) mappings.
```ini
[server]
ip = 46.138.247.148 
port = 7777
sync_psk = BQQCyN8zo4La2lRSIQ2jLp5imEa0JzdXp2PKogP3    # P2P cluster authentication key (optionally)
# Static failover nodes, tried when the primary ip/port is unreachable.
# One per line (`peer`) or comma-separated (`peers`); both are repeatable.
# peer = 46.138.247.149:7777
# peers = 46.138.247.150:7777, 46.138.247.151:7777

# paths (optional - defaults shown below)
data_dir = /var/lib/gorgona                            # Base directory for history.log, peers.cache, sticky_node
conf_dir = /etc/gorgona                                # Directory for *.pub, *.key files
# log_file = /var/log/gorgona/gorgona.log              # Optional: output for daemon-exec (default: /dev/null)
# log_level = info                                     # info, error, or debug 

# Per-key command sections (Recommended)
[exec_commands:RWTPQzuhzBw=]
<key> = <script_path> time_limit = <sec>
start_app = /usr/local/bin/app_start.sh time_limit = 60

# Global commands (Available to all keys)
[exec_commands]
sysadmin = /usr/local/bin/gorgona_sysadmin.sh time_limit = 10
status = /usr/bin/uptime

# send-file section
[sync]
max_file_size = 10485760        # 10 MB limit to prevent overflow 
# Synchronization section for a specific trusted key 
[sync:<pubkey>]
dir = /etc/nginx/conf.d         # The root synchronization folder for this key 
direction = rw                  # ro (read-only), wo (write-only), rw (read-write) 
on_change = nginx -s reload     # Command after the file has been successfully synchronized 
```

- Create dir for file `/var/lib/gorgona/peers.cache`
```bash
sudo mkdir -p /var/lib/gorgona
```
---

#### Service Installation (systemd)
If not using the `.deb` package, install manually:

##### Manual Service Installation (without .deb package)
```bash
sudo mkdir -p /etc/gorgona /var/lib/gorgona/alerts
# Optional: create separate log directory if you plan to use log_file = /var/log/gorgona/gorgonad.log
# sudo mkdir -p /var/log/gorgona
```

- server service configuration
```bash    
vim /etc/systemd/system/gorgonad.service
```
```ini
[Unit]
Description=Gorgona Distributed Alert Server
After=network.target

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=/var/lib/gorgona
ExecStart=/usr/bin/gorgonad
ExecReload=/bin/kill -HUP $MAINPID
KillSignal=SIGTERM
TimeoutStopSec=20
StandardOutput=journal
StandardError=journal
Restart=on-failure
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```
```bash
systemctl daemon-reload
systemctl enable gorgonad
systemctl start gorgonad
```
Verify:
```bash
systemctl status gorgonad
tail -f /var/log/gorgona/gorgonad.log
```

- client service configuration
```bash
vim /etc/systemd/system/gorgona.service
```
```ini
[Unit]
Description=Gorgona Message Listener
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
# Basic startup (with the default configuration in /etc/gorgona/gorgona.conf) 
ExecStart=/usr/bin/gorgona -e listen new BTW9V5jVztY=
# Running with a custom configuration:
#ExecStart=/usr/bin/gorgona -c /etc/gorgona/gorgona-node2.conf -e listen new BTW9V5jVztY=
# Debug mode:
#ExecStart=/usr/bin/gorgona -ve listen new

Restart=always
RestartSec=5
StartLimitBurst=10
StartLimitIntervalSec=300
User=root

# stdout/stderr (verbose logs, connection errors) 
StandardOutput=journal
StandardError=journal

KillMode=mixed
TimeoutStopSec=30

# The output of daemon-exec commands (the -d flag) is controlled via the log_file setting in the configuration: 
# [server]
# log_file = /var/log/gorgona/gorgona_service.log

[Install]
WantedBy=multi-user.target
```

##### Service Installation on FreeBSD / OPNsense (rc.d)
For FreeBSD and OPNsense, use the native `rc.d` daemon supervisor:
See the **[FreeBSD rc.d Service Guide](FreeBSD/readme.md#4-setting-up-the-background-service-rcd)**.

---
#### Usage

```bash
gorgona [-v|--verbose] [-e|--exec] [-d|--daemon-exec] [-c|--conf <path>] [-h|--help] [-V|--version] <command> [arguments]
```
---

#### Anti-Replay Protection

Gorgona includes a dual-layer defense mechanism to prevent attackers from capturing and re-sending encrypted command packets:

1. **Staleness Filter**: The server rejects any message where the `unlock_at` timestamp is older than 120 seconds from the current server time. This prevents the re-injection of old captured traffic.
2. **Binary Deduplication**: The server maintains a sliding window of the last 50 payloads per recipient. Since AES-GCM ensures a unique ciphertext for every legitimate encryption (due to unique IVs), any identical binary payload is instantly flagged as a replay attack and rejected.

If an attack is detected, the server logs the event as a `WARN` (including client IP) and returns a specific error to the sender:
`Error: Replay attack detected (duplicate payload)`

---
#### Flags

- `-v, --verbose`: Enables verbose output for debugging.
- `-e, --exec`: For 'listen' command: execute messages as system commands (requires `pubkey_hash_b64`).
  - If the `[exec_commands]` section in `/etc/gorgona/gorgona.conf` is empty, all decrypted messages are executed.
  - If `[exec_commands]` contains entries (e.g., `app start = /path/to/script.sh`), only messages matching a key are executed by running the corresponding script.
  - **Execution Limits**: You can specify an optional `time_limit = N` (in seconds) in the config file. If the command exceeds this time, it will be forcefully terminated (requires the `timeout` utility). 
    *Example: `app start = /usr/local/bin/script.sh time_limit = 10`*
  - `-d, --daemon-exec`: Used with `-e/--exec` for 'listen' command: executes messages as background daemons (via `fork()` + `setsid()`).
        Output from executed commands is written to the file specified by the `log_file` key in the configuration (e.g., `log_file = /var/log/gorgona.log` in `[server]` section of `gorgona.conf`).
        If `log_file` is not set, command output is discarded (`/dev/null`).
  - The `time_limit` also applies to background processes, preventing "zombie" or frozen scripts from accumulating.
- `-c, --conf <path>`: Path to configuration file (default: `/etc/gorgona/gorgona.conf`).
        Allows running multiple client instances with isolated state directories and separate execution mappings.
        Example: `gorgona -c /etc/gorgona/gorgona-node2.conf -ed listen new KEY=`
- `-h, --help`: Displays help message.
- `-V, --version`: Current version.

---

> Note: Flags `-v` and `-e` can be combined (e.g., `-ve`) for verbose output during command execution.

#### Generate Keys

```bash
sudo gorgona genkeys
```

Generates an RSA key pair in `<conf_dir>/` (default: `/etc/gorgona/`), creating `hash.pub` (public key) and `hash.key` (private key), where `hash` is the base64-encoded hash of the public key.

The `hash` in name file `hash.pub` is used to specify the sender in the `listen` command; if omitted, messages for all `*.pub` keys in `/etc/gorgona/` are retrieved.

To decrypt messages, the recipient must have the sender’s `hash.key` private key in `/etc/gorgona/`, which must be securely shared by the user.

**Key Permissions**: Private keys (`*.key`) should be readable only by the owner (`chmod 600`). Public keys (`*.pub`) can be world-readable (`chmod 644`). Check permissions with:

```bash
ls -la /etc/gorgona
```

#### Send Message 
- (datetime UTC) or date -u '+%Y-%m-%d %H:%M:%S'

```bash
# gorgona send <data unlock message> <data expired> "Your message" "recipient.pub"
gorgona send "YYYY-MM-DD HH:MM:SS" "YYYY-MM-DD HH:MM:SS" "Your message" "recipient.pub"
```

Use `-` for `<message>` to read from stdin. 
The public key file is the filename in `<conf_dir>/` (default: `/etc/gorgona/`), e.g., `RWTPQzuhzBw=.pub`.

**Examples**:

```bash
gorgona send "$(date -u '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+30 days' '+%Y-%m-%d %H:%M:%S')" "hello world" "RWTPQzuhzBw=.pub"
gorgona send "$(date -u -d '+30 seconds' '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+30 days' '+%Y-%m-%d %H:%M:%S')" "Message in the future for you my dear friend RWTPQzuhzBw=" "RWTPQzuhzBw=.pub"
cat message.txt | gorgona send "$(date -u '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+30 days' '+%Y-%m-%d %H:%M:%S')" - "RWTPQzuhzBw=.pub"
```

**Batch queue mode** - send many messages over ONE connection with a single AUTH.
Reads `UNLOCK|EXPIRE|PUBKEY|MESSAGE` lines from stdin (the message may contain `|`; `#` lines are comments):

```bash
for ((i=0;i<5;i++)); do echo "$(date -u '+%Y-%m-%d %H:%M:%S')|$(date -u -d '+60 minutes' '+%Y-%m-%d %H:%M:%S')|4YzEYpwB9hc=.pub|ping $i"; done | gorgona send --batch
```

Output:

```
batch: 5 ok, 0 failed via 192.168.1.200
```

~1600 msg/s per session versus ~300 msg/s for repeated one-shot `send` calls (5x+). Recipient keys are parsed once per distinct pubkey and cached for the whole run.

#### Listen for Messages

```bash
gorgona listen <mode> [<count>] [pubkey_hash_b64]
```

**Modes**:
- `live`:   Only active messages (`unlock_at <= now`).
- `all`:    All non-expired messages, including locked.
- `lock`:   Only locked messages (`unlock_at > now`).
- `single`: Only active messages for the given `pubkey_hash_b64`.
- `last`:   the most recent [<count>] message(s), (count defaults to 1), optionally filtered by pubkey_hash_b64
- `new`:    Only new messages received after connection, optionally filtered by `pubkey_hash_b64`.

If `pubkey_hash_b64` is provided, filters by it (mandatory for `single` and `last`).

#### send-file
```bash
send-file [<unlock> <expire>] <filepath> <pubkey>
    Sends a file (LZ4-compressed + encrypted). Times are optional (default: now … now+1h).
    Optional: --name <relative_path> to set the name on the receiver side.
```

#### Revoke (Cancel) Message

```bash
gorgona revoke <alert_id> <pubkey_hash_b64>
```
**Cancels a previously sent time-locked message.**
- The client signs the alert_id using the private key associated with the pubkey_hash_b64.
- The server verifies the signature and, if valid, deactivates the message in its database and propagates a REVOKE_PUSH command to all other nodes in the mesh.
- Any active listeners will instantly remove the task from their pending execution queue.

**Examples**:

```bash
# Examples: Listen modes
gorgona listen single RWTPQzuhzBw=     # Gets the message from single key
gorgona listen last RWTPQzuhzBw=       # Gets the last 1 message
gorgona listen last 3 RWTPQzuhzBw=     # Gets the last 3 messages
gorgona listen new RWTPQzuhzBw=        # Receives only new messages from the moment of connection
gorgona listen new                     # Receives only new messages for all keys since connection
# Time-Locked Command Execution (cron-like)
# Start listener in lock mode - it will execute the command exactly at unlock time
gorgona -e listen lock RWTPQzuhzBw=
# In another terminal: send a command that unlocks in 10 seconds
gorgona send "$(date -u -d '+10 seconds' '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+30 days' '+%Y-%m-%d %H:%M:%S')" "{ date; uptime; }" "RWTPQzuhzBw=.pub"
# After ~10s the listener with -e executes the decrypted command at unlock_at
# Same lock mode but without execution: decrypt & display at unlock time
# Start listener (no -e) - message is queued and shown when unlocked
gorgona listen lock RWTPQzuhzBw=
# Send the same message (unlocks in 10s) from another terminal
gorgona send "$(date -u -d '+10 seconds' '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+30 days' '+%Y-%m-%d %H:%M:%S')" "test message" "RWTPQzuhzBw=.pub"
# After ~10s the listener without -e prints: "Unlocked pending message ID=..." and the decrypted text
gorgona -ed listen new RWTPQzuhzBw=     # Listens for new messages and executes them as background daemons
gorgona -edv listen lock RWTPQzuhzBw=  # Executes locked commands in background (log_file must be set in gorgona.conf)
# 1. Send a command to reboot the server in 1 hour
# Output will provide the Alert ID, e.g., 170112816685056
gorgona send "$(date -u -d '+1 hour' '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+2 days' '+%Y-%m-%d %H:%M:%S')" "sudo reboot" "RWTPQzuhzBw=.pub"
# send-file 
gorgona send-file /etc/nginx/conf.d/site.conf RWTPQzuhzBw=.pub
gorgona send-file --name conf.d/new_name_site.conf /etc/nginx/conf.d/site.conf RWTPQzuhzBw=.pub
gorgona send-file "$(date -u '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+30 minutes' '+%Y-%m-%d %H:%M:%S')" --name test_nginx1.conf /home/su/Downloads/test_nginx.conf RWTPQzuhzBw=.pub
# for send-file add section in receiver to gorgona.conf
#[sync]
#max_file_size = 10485760        # 10 MB limit to prevent overflow 
# Synchronization section for a specific trusted key 
#[sync:<pubkey>]
#dir = /etc/nginx/conf.d         # The root synchronization folder for this key 
#direction = rw                  # ro (read-only), wo (write-only), rw (read-write) 
#on_change = nginx -s reload     # Command after the file has been successfully synchronized 
#
# 2. If the maintenance was successful and reboot is no longer needed, cancel it:
gorgona revoke 170112816685056 RWTPQzuhzBw=
```

- You can check server status from any device using standard telnet/nc
```bash 
echo "help" | nc localhost 7777
```
```txt
--- Gorgona Node Help ---
Commands: help, info, status <psk>
```
- Get cluster status
```bash
cmd="status BQQCyN8zo4La2lRSIQ2jLp5imEa0JzdXp2PKogP3"; echo "$cmd" | nc 46.138.247.148 7777
```
**Output:**
```ini
--- Gorgona Node [46.138.247.148 7777] Detailed Status ---
Version: 3.5.16 | Host: gorgona-1
Uptime: 12d 4h 09m (since 2026-04-05 09:12:44 UTC)
Health: OK
Connections:
  - Clients (authenticated):   3 / 1024 slots (pool 1024)
  - Peers (authenticated):     1 / 1 configured
  - Awaiting PSK auth:         0 (this session included)
Storage Metrics:
  - Mode: Persistent (Disk) @ /var/lib/gorgona | free 21.3 GB of 46.6 GB
  - Recipients (Keys): 4 | window cap/key: 1000 | keys at cap: 1
  - Records held: 3202 = live 3180 (locked 12) + expired 9 + tombstones 13
  - Busiest key: 1000 / 1000 records | 0 keys with stale chain hashes
  - DB footprint: 2.45 MB | waste total 41 recs (1.3%), worst key 41 / trigger 500
  - Vacuum check every 300 sec, last rewrite 4h
Cluster Pulse:
  - MaxID 167001095340032: 2026-04-17 21:29:11 UTC (8s ago, minted by node 641)
  - Wall clock minus pulse: +8 s (idle fallback beyond 120 s)
  - History starts from: 2026-04-05 12:51:59 UTC (12d old)
Traffic since start:
  - Alerts: ingested 18842 | duplicates 310 | rejected 4
  - Latency: cmd avg 0.11 ms max 42.7 ms | add_alert avg 0.09 ms max 18.4 ms
  - Maintenance max 6.1 ms | vacuum max 22.9 ms | peer connect max 3.2 ms
  - Queues: event 0 msgs | out 0 msgs / 0.0 KB
Operational Configuration:
  - Max Alerts per Key: 1000
  - Max Alert TTL: 7776000 seconds (90.0 days)
  - Max Message Size: 2 MB
  - Logging Level: info | Log file: /var/log/gorgona/gorgonad.log (3.8 MB of 10 MB)
  - Sync interval: 300 sec | Chain audit: every 600 sec (auto)
--- L2 Cluster Topology (known 2 | up 2, wait 0, dead 0 | seeds 1, cache 1, pex 0) ---
  UP   SEED  46.138.247.148:7777        score  1.19 | rtt    2.0 ms | spd     0.0 KB/s | seen 12s   | in sync
  UP   CACHE mesh-node-2:7777 (192.168.1.10) score  0.32 | rtt   45.0 ms | spd     0.0 KB/s | seen 3m    | 4s behind | sync active
```

`Health:` lists only real problems (no authenticated peers, idle cluster pulse,
stale chain hashes, vacuum pending, low disk space, unauthenticated flood, queue
backlog). The `lag` part of a topology line is the difference between our MaxID
and the highest id that peer reported over L2, expressed as time: snowflake ids
carry milliseconds, so an id delta is not a record count.

#### Run Server

```bash
gorgonad [-v|--verbose] [-h|--help] [-V|--version] [-c|--conf <path>]
```
The server reads settings from `/etc/gorgona/gorgonad.conf` by default, or from a custom path specified via `-c/--conf`. If the config file is missing, built-in defaults are used (port = 5555, max alerts = 1000, max clients = 1024, log_level = "info", use_disk_db = false, data_dir = /var/lib/gorgona, conf_dir = /etc/gorgona).

Use `-h` or `--help` for configuration help.

### Configuration paths

| Key | Default | Description |
|---|---|---|
| `data_dir` | `/var/lib/gorgona` | Base directory for DB, cache (`peers.cache`), and logs |
| `conf_dir` | `/etc/gorgona` | Directory for TLS certificates (`server.crt`, `server.key`) |
| `log_file` | `<data_dir>/gorgonad.log` | Optional: override default log path |

Example: run a second instance with a separate config:
```bash
sudo gorgonad -c /etc/gorgona/gorgonad-node2.conf

- Use `-v` for verbose mode, example:

```bash
strace -e network gorgona -v listen new RWTPQzuhzBw=
```

Notes:
- A header `[exec_commands:KEY]` binds all key/value lines inside to `required_key=KEY`. Only messages decrypted with the matching private key (i.e., whose `pubkey_hash_b64` equals `KEY`) may execute those commands when `-e/--exec` is used.
- `[exec_commands]` (without suffix) is the global section - commands there are available to messages from any key.
- This format is both human-editable and easy to generate with configuration management tools (Ansible, Chef, etc.).

Backward compatibility:
- The parser also accepts the older minimal form `key = <value>` inside `[exec_commands]` (legacy), but using per-key sections is recommended.

##### Wrapper Script Support for Complex Commands
- For complex shell commands with pipes, variables, or dynamic content, use wrapper scripts instead of inline commands. 
- This avoids shell escaping issues and provides better maintainability. Arguments from gorgona messages are passed to the script as $1, $2, $3...

**Example: Remote Service & Log Manager**
- /usr/local/bin/gorgona_sysadmin.sh
```bash
#!/bin/bash

# Arguments: $1=action, $2=service, $3=parameter (optional)
# Usage examples:
#   sysadmin restart nginx
#   sysadmin logs postgres 100
#   sysadmin status sshd
#   sysadmin kill zombie 5

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

ACTION="${1:-help}"
SERVICE="${2:-}"
PARAM="${3:-}"

TIMESTAMP=$(date -u '+%Y-%m-%d %H:%M:%S')
PUBKEY="RWTPQzuhzBw=.pub"

case "$ACTION" in
    restart)
        RESULT=$(systemctl restart "$SERVICE" 2>&1 && echo "✓ $SERVICE restarted" || echo "✗ Failed to restart $SERVICE")
        ;;
    status)
        RESULT=$(systemctl status "$SERVICE" --no-pager 2>&1 | head -10)
        ;;
    logs)
        LINES="${PARAM:-50}"
        RESULT=$(journalctl -u "$SERVICE" --no-pager -n "$LINES" 2>&1)
        ;;
    kill)
        PATTERN="${PARAM:-$SERVICE}"
        RESULT=$(pkill -9 -f "$PATTERN" 2>&1 && echo "✓ Processes killed" || echo "✗ No processes found")
        ;;
    disk)
        # Use CHECK_PATH to avoid overwriting the system PATH variable
        CHECK_PATH="${SERVICE:-/}"
        RESULT=$(du -sh "$CHECK_PATH" 2>&1 && df -h "$CHECK_PATH" 2>&1 | tail -1)
        ;;
    help|*)
        RESULT="Available: restart|status|logs|kill|disk <service> [param]"
        ;;
esac

echo "[$TIMESTAMP] $ACTION $SERVICE $PARAM
$RESULT" | /usr/bin/gorgona send "$TIMESTAMP" "$(date -u -d '+1 day' '+%Y-%m-%d %H:%M:%S')" - "$PUBKEY"
```
**Make it executable:**
```bash
chmod +x /usr/local/bin/gorgona_sysadmin.sh
```
**Configure exec_commands**
- Edit /etc/gorgona/gorgona.conf:
```ini
[server]
ip = 46.138.247.148
port = 7777

[exec_commands]
sysadmin = /usr/local/bin/gorgona_sysadmin.sh
```
**Usage Examples**
```bash
# Terminal 1: Start listener to execute commands at the exact 'unlock' moment
gorgona -e listen lock RWTPQzuhzBw=

# Terminal 2: Send a command to unlock exactly in 60 seconds
gorgona send "$(date -u -d '+60 seconds' '+%Y-%m-%d %H:%M:%S')" \
             "$(date -u -d '+1 day' '+%Y-%m-%d %H:%M:%S')" \
             "systemctl restart nginx" "RWTPQzuhzBw=.pub"
# example output:
# Decrypted message:
# [2026-03-01 14:49:48] restart nginx 
# ✓ nginx restarted

# Get last 100 lines of postgres logs
gorgona send "$(date -u '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+1 hour' '+%Y-%m-%d %H:%M:%S')" \
"sysadmin logs nginx 3" "RWTPQzuhzBw=.pub" && gorgona listen new
# example output:
# Decrypted message:
# [2026-03-01 14:49:21] logs nginx 3
# Feb 27 16:34:09 hostname nginx[1738727]: 2026/02/27 16:34:09 [warn] 1738727#1738727: conflicting server name "hostname.org" on 0.0.0.0:443, ignored
# Feb 27 16:34:09 hostname nginx[1738735]: 2026/02/27 16:34:09 [warn] 1738735#1738735: conflicting server name "hostname.org" on 0.0.0.0:80, ignored
# Feb 27 16:34:09 hostname nginx[1738735]: 2026/02/27 16:34:09 [warn] 1738735#1738735: conflicting server name "hostname.org" on 0.0.0.0:443, ignored

# Check sshd service status
gorgona send "$(date -u '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+1 hour' '+%Y-%m-%d %H:%M:%S')" \
"sysadmin status sshd" "RWTPQzuhzBw=.pub" && gorgona listen new
# example output:
# Decrypted message:
# sysadmin status sshd
# Received message: Pubkey_Hash=RWTPQzuhzBw=
# ID: 150268099387392
# Metadata (local): Create=2026-03-01 17:42:27, Unlock=2026-03-01 17:42:27, Expire=2026-03-02 17:42:27
# Decrypted message:
# [2026-03-01 14:42:27] status sshd 
# ● ssh.service - OpenBSD Secure Shell server
#      Loaded: loaded (/lib/systemd/system/ssh.service; enabled; preset: enabled)
#      Active: active (running) since Fri 2026-02-27 16:34:11 MSK; 2 days ago
#        Docs: man:sshd(8)
#              man:sshd_config(5)
#     Process: 1738962 ExecStartPre=/usr/sbin/sshd -t (code=exited, status=0/SUCCESS)
#    Main PID: 1738963 (sshd)
#       Tasks: 1 (limit: 153344)
#      Memory: 3.3M
#         CPU: 91ms

# Kill all zombie processes
gorgona send "$(date -u '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+1 hour' '+%Y-%m-%d %H:%M:%S')" \
"sysadmin kill zombie" "RWTPQzuhzBw=.pub" && gorgona listen new

# Check disk usage of /var/log
gorgona send "$(date -u '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+1 hour' '+%Y-%m-%d %H:%M:%S')" \
"sysadmin disk /var/log" "RWTPQzuhzBw=.pub" && gorgona listen new
# example output:
# Decrypted message:
# [2026-03-01 14:36:04] disk /var/log 
# 2.1G	/var/log
# /dev/mapper/pve-root   94G   63G   27G  71% /

# Listen and execute automatically
gorgona -ed listen new RWTPQzuhzBw=
```

> **Pro Tip: Debugging**
> Running `gorgonad -v` (verbose) will print **all** levels (including DEBUG) to your terminal in real-time, regardless of the `log_level` set in the config file. This is ideal for troubleshooting without bloating your `gorgonad.log`.

---

### Flowchart of Server Operation

Since 3.5.8 the server runs a multi-threaded reactor: one **connection thread** on an `epoll` loop (level-triggered with a per-slot interest cache) handles socket lifecycle, framing and outbound flushes; **M core workers** (one per storage shard) consume typed event queues and execute command handlers. All mutations of a recipient key are routed to the shard owning `xxh3_64(pubkey_hash) % M`, so per-key hash chains stay deterministic while disk I/O and chain computation parallelize across cores. Lock order is fixed: SHARD -> SRV (conn/mesh). Connection slots are allocated dynamically from a free list up to `max_clients`. A full engineering write-up with benchmarks is here: [From select() to multi-core](https://sqlmaster.mooo.com/en/posts/from-select-to-multi-core-refactoring-the-gorgona-server-without-losing-hash-chain-determinism/).

```mermaid
graph TD
    A[("Start Server")] --> B{epoll event on conn thread}
    B -->|New Connection| C["Accept: dynamic slot from free list, O_NONBLOCK"]
    B -->|Data Received| D{Buffered frame reader}
    B -->|Timer tick| REPL_MGR["Peer manager / maintenance"]

    D -->|AUTH frame| AUTHX["Applied inline on conn thread (SRV lock)"]
    D -->|Other binary frame| RROUTE{"Route by recipient hash field"}
    RROUTE -->|SEND/REPL/REVOKE/SYNC_*| Q1[("Shard queue 0..M-1")]
    RROUTE -->|MGMT/SYNC/LISTEN slow path| Q0[("Conn/mesh lane queue")]

    Q1 --> W1["Core worker: SHARD lock -> handle_command"]
    Q0 --> W2["Core worker: SRV-scoped handlers, no shard lock"]

    W1 --> CHAIN["Chain insert/rebuild under shard mutex<br/>per-worker snowflake IDs"]
    CHAIN --> ENQ["notify_subscribers / enqueue_message<br/>(SRV lock, order SHARD -> SRV)"]
    W2 --> ENQ

    ENQ --> L["Per-subscriber outbound queue"]
    B -->|Socket writable| O["process_out: flush OutBuffer chain"]
    O --> P{close_after_send or close_requested?}
    P -->|Yes| Q["Graceful close on conn thread only"]
    REPL_MGR -->|PING/PEX/SYNC gossip| L

    class A,Q startEnd
    class C,D,AUTHX,CHAIN,ENQ,L,O,REPL_MGR,W1,W2 process
    class B,RROUTE,P decision
```

<details>
<summary><b>Click to view detailed internal logic (Packet parsing, State machine, DB Sync)</b></summary>

---

```ini
[Server Start]
   |
   v
[Initialization]
   - Read configuration (default: /etc/gorgona/gorgonad.conf, or path from -c/--conf)
   - Initialize contexts: StorageCtx per shard (g_shards[M]), ConnCtx (dynamic slot pool + fd->slot map), MeshCtx
   - Setup Logging: Open <log_file> or <data_dir>/gorgonad.log (Supports: error, info, debug)
   - If use_disk_db == true:
   |  - Load Recipients from <data_dir>/alerts/
   |  - mmap() existing .alerts files into memory
   |  - Scan files for active records -> Set used_size & recipient_count
   |
   v
[Socket Creation]
   - socket(), setsockopt(SO_REUSEADDR), bind(), listen()
   - Set server_fd to O_NONBLOCK
   - Register Signal Handlers (SIGINT/SIGTERM for shutdown, SIGPIPE ignore)
   |
   v
[Conn Thread Main Loop (run_server)]
   |
   |--[1] epoll_wait(g_epfd, ...) - level-triggered, 5s cap.
   |      Interest cache per slot: EPOLLOUT only while out_head != NULL,
   |      EPOLLIN dropped once close_after_send is set; MOD only on change.
   |
   |--[2] Maintenance tick (self-locking): expiry sweep per shard, PING/PEX
   |      gossip, chain-sync audit, vacuum scheduling - SHARD -> SRV order.
   |
   |--[3] Accept drain: accept() until EAGAIN.
   |      - conn_slot_alloc(): free list first, then grow up to max_clients / RLIMIT
   |      - fcntl(O_NONBLOCK) -> initialize Subscriber -> register in epoll
   |
   |--[4] Writable slots: process_out(sub_index, sd) under SRV lock.
   |      - Flush OutBuffer chain; empty queue + close_after_send -> cleanup
   |
   |--[5] Readable slots: process_client_input(sub_index, sd)
   |      |
   |   |      |----> Buffered frame reader: one recv() per wakeup into a 64KB
   |      |     ring, frames and text lines parsed back-to-back from memory.
   |      |     First byte < 32 -> binary length-prefix framing; otherwise
   |      |     text commands (info/version/?) answered inline.
   |      |
   |      |----> Frame complete:
   |      |     - "AUTH|..." applied INLINE on the conn thread under SRV lock,
   |      |       so every later frame of this connection sees auth state
   |      |     - everything else routed to a core worker queue by recipient
   |      |       hash; queue full -> frame_pending, socket paused, retried
   |      |       on the sweep tick (data is never dropped)
   |
   v
[Core Workers (M threads: one queue per shard + slow lane)]
   - Pop event -> validate slot generation under SRV -> shadow-copy Subscriber
   - Storage-scoped frames run under the SHARD mutex against the shadow;
     writes to live subscriber state use short srv_enter sections
   - Per-worker snowflake ID streams; max_alert_id watermarks are atomic CAS-max

[Command Dispatcher (handle_command)]
   |
   |----> [SEND|...]
   |         - Parse fields: hash, unlock_at, expire_at, payload, key, iv, tag
   |         - add_alert() -> Security Checks:
   |            - Layer 1: Staleness Check (Reject if unlock_at is > 120s in the past)
   |            - Layer 2: Binary Deduplication (Compare payload with last 50 alerts)
   |            - If Security Check Fails: Enqueue Error (Stale/Replay) -> return
   |            - If Valid: Save to DB (mmap if enabled) -> Log success
   |         - notify_subscribers():
   |            - Filter active clients by mode (LIVE/ALL/LOCK/NEW) and hash match
   |            - Format ALERT|... message -> enqueue_message() for each match
   |
   |----> [LISTEN|... / SUBSCRIBE ]
   |         - Parse: mode, hash, count
   |         - Update Subscriber mode/pubkey_hash
   |         - send_current_alerts():
   |            - Sort & Filter alerts by ID/mode/timestamps
   |            - For each match: base64_encode() -> enqueue_message()
   |         - If mode == LAST: Set close_after_send = true
   |
   v
[Background Maintenance]
   - Log Rotation: If size > max_log_size -> rename gorgonad.log to .log.1
   - DB Vacuum: If use_disk_db AND waste_count exceeds threshold:
   |  - alert_db_sync(): Rebuild .alerts file (compact) -> remap mmap
   - Logging: log_event(level, ...)
      - If verbose (-v): Always print to stdout (ignore config filters)
      - If log_level matches config (debug/info/error): Write to file
```
</details>

---

**Client Architecture**

The `gorgona` client is a stateless CLI with a self-healing connection engine: it prefers the last known good **sticky node** (`<data_dir>/sticky_node`), falls back to parallel non-blocking probes (Happy Eyeballs) across peers learned from PEX gossip (`peers.cache`), and quarantines failures in a shared penalty table (`/dev/shm/gorgona_penalties`). Exactly-once semantics come from an append-only `history.log` watermark; time-locked payloads wait in an in-RAM pending queue until their `unlock_at` moment. The listener never blocks on user commands (they run in forked children with timeout feedback preserved), reads frames incrementally so a large transfer cannot stall timelock processing, and wakes exactly when the next pending alert unlocks.

```mermaid
graph TD
    CL_START[("Start Client")] --> CL_CONF{PSK set?}
    CL_CONF -->|No| CL_LEGACY["Direct connect to config IP"]
    CL_CONF -->|Yes| CL_STICKY{"Sticky node alive?"}
    CL_STICKY -->|Yes| CL_CONN["Connect (sticky)"]
    CL_STICKY -->|No| CL_PROBE["Parallel Happy-Eyeballs probes<br/>over peers.cache, penalties applied"]
    CL_PROBE --> CL_CONN

    CL_CONN --> CL_MODE{Command}

    CL_MODE -->|send| CL_ENC["RSA-OAEP key transport + AES-256-GCM<br/>SEND frame: hash, unlock_at, expire_at, ciphertext"]
    CL_ENC --> CL_AUTH["AUTH|psk|0|0|0 -> AUTH_SUCCESS|max_alerts|ttl"]
    CL_AUTH --> CL_ACK{"Wait for ACK<br/>(skip unsolicited MGMT gossip)"}

    CL_MODE -->|listen / listen new| CL_SUB["LISTEN|hash|mode|count"]
    CL_SUB --> CL_RECV["ALERT frames from server"]
    CL_RECV --> IDEM{ID already in history.log?}
    IDEM -->|Yes| DROP["Discard duplicate"]
    IDEM -->|No| TL_CHECK{unlock_at in the future?}
    TL_CHECK -->|Yes| PENDING[("In-RAM pending queue")]
    TL_CHECK -->|No| DECRYPT["AES-GCM decrypt, record ID watermark"]
    PENDING -.->|timer reaches unlock_at| DECRYPT
    DECRYPT --> EXECP{-e/--exec?}
    EXECP -->|no| SHOW["Display plaintext"]
    EXECP -->|yes| GATE{"[exec_commands:<key>] / [exec_commands]<br/>match + time_limit"}
    GATE -->|allowed| RUN["Run mapped script (daemonizable)"]
    GATE -->|filtered out| SHOW

    CL_RECV -->|REVOKE| REV["Remove ID from pending queue"]

    CL_MODE -->|send-file / recv-file| FS["Chunked sync per [sync:key]:<br/>dir, direction rw/ro/wo, max_file_size,<br/>on_change hook after apply"]

    class CL_START,DROP startEnd
    class CL_LEGACY,CL_STICKY,CL_CONN,CL_PROBE,CL_ENC,CL_AUTH,CL_SUB,CL_RECV,DECRYPT,SHOW,RUN,FS,REV process
    class CL_CONF,CL_MODE,IDEM,TL_CHECK,EXECP,GATE decision
    class PENDING storage
```

<details>
<summary><b>Click to view detailed client internals</b></summary>

---

```ini
[Connection resolution]
   - No sync_psk in config -> plain connect to [server] ip:port (legacy mode)
   - PSK set:
     1. sticky_node file from the last successful session -> try it first
     2. otherwise load peers.cache (PEX gossip topology), probe candidates
        with parallel non-blocking connect() + select(timeout); failures are
        marked bad in /dev/shm/gorgona_penalties and skipped for a cooldown

[Send path]
   - Encrypt: random AES-256 key -> GCM over the payload; AES key wrapped
     with recipient RSA-OAEP public key
   - Frame: SEND|<pubkey_hash_b64>|unlock_at|expire_at|text_b64|key_b64|iv_b64|tag_b64
   - AUTH inline first (client advertises 0|0|0 caps), then the SEND frame
   - Wait for "Alert ID: ... added successfully"; unsolicited MGMT/PEX frames
     that land in between are skipped, never mistaken for the ACK

[Listen path]
   - LISTEN|<hash>|<mode>|<count>; modes: new (live), last N (history), lock, all
   - history.log watermark: every delivered alert ID is recorded; on restart
     and on re-delivery through another node the ID check drops duplicates
   - Time-locked alerts (unlock_at > mesh time) are parked in a RAM pending
     list with their ciphertext; a per-loop timer fires them at unlock_at
   - REVOKE frames from the server remove IDs from the pending list before
     they ever execute (signature was verified server-side by the owner key)
   - -e/--exec: decrypted text is matched against [exec_commands:<key>] and
     global [exec_commands] mappings; a rule may carry time_limit <sec> and
     maps to a script path, not a free-form shell line. Empty section means
     "run every decrypted message" only when explicitly configured so

[File sync]
   - Per-key [sync:<pubkey>] sections: dir root, direction (ro/wo/rw),
     max_file_size cap, on_change hook executed after a file lands
   - Files travel as chunked frames through the same encrypted pipeline,
     so replication and hash chaining protect them exactly like alerts
```
</details>

---

#### Advanced Use Case: The Dead Man's Switch (DMS)

Gorgona’s combination of **Time-Locking**, **P2P replication**, and **Revocation** allows you to build a resilient "Dead Man's Switch" for infrastructure and personal security.

##### Scenario: Infrastructure "Self-Healing" Insurance
Imagine a critical service where, if the management console or the administrator becomes unavailable (e.g., due to a network partition, kidnapping, or total system failure), an emergency script must be executed.

1.  **Arming the Switch**: A cron job on your secure admin node sends a time-locked execution command to the Gorgona mesh every hour with a lock time of `Now + 4 hours`.
    ```bash
    # Task: Restore from backup if not cancelled
    gorgona send "$(date -u -d '+4 hours' '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+1 days' '+%Y-%m-%d %H:%M:%S')" "sysadmin restore_emergency" "key.pub"
    ```
2.  **The Heartbeat**: Every hour, the cron job also sends a `revoke` command for the *previous* Alert ID.
3.  **The Drop**: If the admin node goes offline, the `revoke` command is never sent. 
4.  **Autonomous Execution**: After 4 hours, the Gorgona mesh (which has replicated the task across all nodes) reaches the `unlock_at` time. The target servers, listening via `gorgona -e listen lock`, receive and execute the emergency script simultaneously.

**Why this is unique**: 
Unlike centralized DMS services, Gorgona is **mathematically honest**. No single server admin can "peek" at your emergency script or prevent its execution once it's in the mesh, unless they have your private key to sign a revocation.

---
#### Monitoring & Observability

`gorgona` features an integrated metrics exporter compatible with **Prometheus**. This allows for real-time tracking of the P2P network state, node load, and message distribution intensity.

**Key Metrics Tracked:**
- **Active Alerts**: Total count of live and locked messages.
- **P2P Synchronization**: MaxID tracking across the cluster to ensure data consistency.
- **Node Health (Gorgona Score)**: Real-time RTT, throughput, and penalty status for all peers.
- **Resource Usage**: Memory-mapped storage size and disk waste (vacuum status).
- **Storage breakdown**: `gorgona_alerts_live_total`, `_expired_total`, `_tombstone_total`, `_locked_total`, plus `gorgona_keys_at_window_cap` and `gorgona_keys_chain_dirty`.
- **Vacuum pressure**: `gorgona_db_waste_worst_key_records` against `gorgona_vacuum_waste_trigger_records` (the trigger is per key, not global), and `gorgona_last_vacuum_timestamp`.
- **Connections**: `gorgona_clients_pending_auth` counts sockets that have not passed PSK auth.
- **Peer watermark**: `gorgona_peer_max_id{target=...}` is the highest alert id that peer reported over L2; compare it with `gorgona_max_id_pulse` to see replication lag.

The exporter and the `status <psk>` command read one shared snapshot (`node_stats_collect`), so their numbers always agree.

##### Secure Access to Metrics
The metrics endpoint operates over HTTPS. Before starting the server, you must generate the required certificates:
```bash
bash server/gen_server_certs.sh
```

Access to metrics is protected by HTTP Basic Auth. Use `gorgona` as the username and your `sync_psk` as the password:
```bash
curl -k -u gorgona:BQQCyN8zo4La2lRSIQ2jLp5imEa0JzdXp2PKogP3 https://46.138.247.148:7777/metrics
```

##### Grafana Dashboard

| Gorgonad cluster visualization | Gorgona Bridge |
|:---:|:---:|
| [![Grafana Dashboard](docs/grafana.png)](http://46.138.247.148:59999/d/ad7rr5j/gorgona-cluster-core-metrics) | [![Prometheus Push](docs/gorgona_prom_push.png)](http://46.138.247.148:59999/d/adc5txg/multi-host-node-monitor-pushgateway) |
|  | gorgona/plugins/prom_push|

The dashboard provides insights into:
- **Cluster Pulse**: The propagation speed of data between nodes.
- **Network Topology**: Visual status of "UP", "DEAD", and "PENALIZED" peers.
- **Throughput Metrics**: Real-time I/O performance of the distributed database.

---

#### Future Plans & Evolution

`gorgona` has evolved from a standalone server into a **fully decentralized, distributed system**. The current version features a custom, zero-dependency Active-Active P2P replication engine with mutual state reconciliation and automatic self-healing connections.

**Current Milestones Achieved:**
- **Decentralized Sync**: Multi-node synchronization without external databases (Zero external dependencies).
- **Mutual History Reconciliation**: Automatic "catch-up" logic for nodes returning from offline state.
- **Idempotent Data Flow**: Collision-free alert propagation using Snowflake IDs.
- **Self-Optimizing Mesh**: Implementing **Peer Exchange (PEX)** and automated **Service Discovery**. This eliminates manual `/etc/` peer updates, allowing nodes and clients to dynamically learn the full cluster topology from a single entry point. [See p2p mash](docs/roadmap_p2p_mash.md).
- **Performance-Driven Routing**: Real-time monitoring of **Effective Throughput (Bytes/sec)**. Moving beyond simple Pings to intelligent traffic steering that prioritizes peers based on actual hardware performance (Disk/CPU) and network health.
- **Authorized Revocation**: Implemented RSA-signed cancellation of scheduled tasks with global mesh propagation (Tombstones logic).
- **Symmetric Sidecar Mesh**: Achieving ultimate resilience by deploying Gorgonad on every node as a local proxy. [See prom_push](plugins/prom_push/readme.md).

- **High-Concurrency Engine**: `select()` replaced by an `epoll` reactor with a dynamic slot pool (10k+ concurrent connections measured), conn/core thread split and shard-parallel command execution keyed by recipient hash. Permutation-invariance tests guarantee chain determinism is preserved at any shard count. [Detailed write-up with benchmarks](https://sqlmaster.mooo.com/en/posts/from-select-to-multi-core-refactoring-the-gorgona-server-without-losing-hash-chain-determinism/).

**Next Frontiers:**
- **State Root Consistency**: Merkle tree over per-key chains with epoch rollover for global cross-node verification of mesh state.
- **Snowflake Oracle Protocol**: Implementing pairing-based threshold cryptography (BLS) to ensure time-locked payloads remain mathematically undecryptable until a verifiable P2P consensus of $K$-of-$N$ nodes reconstructs the decryption key upon reaching a target Snowflake ID. [White Paper: The Snowflake Oracle Protocol](docs/snowflake_oracle_protocol.md)

- **Consensus Hardening**: Exploring lightweight **Raft** or **Paxos** implementations for atomic cluster-wide configuration changes and state synchronization.

#### Suggestions and contributions are welcome!
---

##### Testing

Watch the quick demo on YouTube:

| Gorgona Stheno, part1 | Gorgona Stheno, part2 |
|:---:|:---:|
| <a href="https://youtu.be/oyzwiag1Fcc"><img src="https://img.youtube.com/vi/oyzwiag1Fcc/maxresdefault.jpg" width="90%" style="max-width:250px"></a> | <a href="https://youtu.be/ojyTizkcEQQ"><img src="https://img.youtube.com/vi/ojyTizkcEQQ/maxresdefault.jpg" width="90%" style="max-width:250px"></a> |

```bash
# To run the test suite, use the following command:
make clean && make test
```

#### More examples
```bash
# send
lsblk | gorgona send "$(date -u '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+30 days' '+%Y-%m-%d %H:%M:%S')" - "RWTPQzuhzBw=.pub"
# Server response: Alert added successfully

# get
gorgona listen last RWTPQzuhzBw=
# Received message: Pubkey_Hash=RWTPQzuhzBw=
# Metadata: Create=2025-10-08 08:39:52, Unlock=2025-09-28 18:44:00, Expire=2025-12-30 09:00:00
# Decrypted message: [output of lsblk]

# send command message
gorgona send "$(date -u '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+30 days' '+%Y-%m-%d %H:%M:%S')" "echo \$(date)" "RWTPQzuhzBw=.pub"

# listen execute command message
gorgona -e listen new RWTPQzuhzBw=
# Server response: Subscribed to new for the specified key
# Received message: ...
# Executing command: echo $(date)
# Sat Oct 11 10:32:49 PM MSK 2025
# Command return code: 0
```

 >**Hack for the most patient** - if you want not only to run a command on a remote host but also to receive its output, do it like this:

 ```bash
 gorgona send "$(date -u '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+30 days' '+%Y-%m-%d %H:%M:%S')" "iostat -d | \
 gorgona send \"2025-09-28 21:44:00\" \"2030-12-30 12:00:00\" - \"RWTPQzuhzBw=.pub\"" "IcUimbs6LZY=.pub"
 ```

- If we listen on that channel:
 ```bash
 gorgona listen new RWTPQzuhzBw=
 gorgona listen last RWTPQzuhzBw=
 ```

 - we immediately get a reply with the output of `iostat`.
 **Added service for listen messages in mode `--exec`**:
 ```bash
 sudo tee /tmp/mkdir.sh  /dev/null << 'EOF'
 mkdir -p /tmp/test/test1/test2/test3 && cd /tmp/test/test1/test2/test3 && pwd | \
 gorgona send "2025-10-05 18:42:00" "2030-10-09 09:00:00" - "RWTPQzuhzBw=.pub"
 EOF
 
 chmod +x /tmp/mkdir.sh
 
 sudo tee /etc/gorgona/gorgona.conf  /dev/null << 'EOF'
 [server]
 ip = 46.138.247.148 
 port = 7777
 [exec_commands]
 mkdir testdir = /tmp/mkdir.sh
 EOF
 
 sudo tee /etc/systemd/system/gorgona.service  /dev/null << 'EOF'
 [Unit]
 Description=gorgona Message Listener
 After=network-online.target
 Wants=network-online.target
 
 [Service]
 Type=simple
 ExecStart=/usr/bin/gorgona -ed listen new RWTPQzuhzBw=  ##### -d process is daemon #####
 Restart=always
 RestartSec=5
 StartLimitBurst=10
 StartLimitIntervalSec=300
 User=root
 StandardOutput=journal
 StandardError=journal
 KillMode=mixed
 TimeoutStopSec=30
 # Output of daemon-exec commands is controlled via log_file in gorgona.conf:
 # [server]
 # log_file = /var/log/gorgona_service.log
 
 [Install]
 WantedBy=multi-user.target
 EOF
 
 sudo chmod 644 /etc/systemd/system/gorgona.service && \
 sudo systemctl daemon-reload && \
 sudo systemctl enable gorgona && \
 sudo systemctl start gorgona
 ```

```bash
# in new terminal, only mkdir
gorgona send "$(date -u '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+30 days' '+%Y-%m-%d %H:%M:%S')" "mkdir testdir" "RWTPQzuhzBw=.pub"

# mkdir & output message
gorgona listen new RWTPQzuhzBw= & pid=$!; gorgona send "$(date -u '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+30 days' '+%Y-%m-%d %H:%M:%S')" "mkdir testdir" "RWTPQzuhzBw=.pub"; sleep 2; kill $pid
```
- Time-Locked Command Execution (Cron-like)
```sh
# Start listener in lock mode - it will execute the command exactly at unlock time (v - verbose mode)
gorgona -ev listen lock RWTPQzuhzBw=
# In another terminal Send a command that unlocks alert in 10 seconds
gorgona send "$(date -u -d '+10 seconds' '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+30 days' '+%Y-%m-%d %H:%M:%S')" "{ date; uptime; }" "RWTPQzuhzBw=.pub"
# Check and compare the time after 10 seconds. 
```
- Server Status via Telnet
```bash
❯ telnet 46.138.247.148 7777
Trying 46.138.247.148...
Connected to 46.138.247.148.
Escape character is '^]'.
info
Gorgona Node | Uptime: 0d 1h 29m
Goodbye Sir.
Connection closed by foreign host.
```
> **Note:** Server status, metrics, and logs are now tied to `data_dir` and `conf_dir` from the configuration file. Use `gorgonad -c <path>` to run multiple instances with isolated state directories.

- example starting service
```sh
# vim /etc/systemd/system/greenplum.service
[Unit] 
Description=Greenplum Database Cluster 
After=network.target 
Wants=network-online.target 
 
[Service] 
Type=forking 
User=gpadmin 
Group=gpadmin 
Environment=GPHOME=/usr/lib/gpdb 
Environment=MASTER_DATA_DIRECTORY=/data1/master/gpseg-1 
Environment=PATH=/usr/lib/gpdb/bin:/usr/local/bin:/usr/bin:/bin 
Environment=LD_LIBRARY_PATH=/usr/lib/gpdb/lib 
Environment=LC_ALL=en_US.UTF-8 
ExecStart=/usr/lib/gpdb/bin/gpstart -a 
ExecStop=/usr/lib/gpdb/bin/gpstop -aM fast 
PIDFile=/data1/master/gpseg-1/postmaster.pid 
TimeoutSec=300 
 
[Install] 
WantedBy=multi-user.target
```
```sh
# vim /etc/gorgona/gorgona.conf
[exec_commands]
start greenplum = /bin/systemctl start greenplum
stop greenplum  = /bin/systemctl stop greenplum
```
---

The end



