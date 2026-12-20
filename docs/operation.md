# Agent operation

The agent polls its Linux host and local Docker Engine once per second. It buffers one-second samples in memory and commits them to SQLite once per minute in a single transaction. SQLite retains the raw samples for 30 days by default. Host and Docker sampling continue without a Nodeye server. The optional uptime push listener is disabled by default.

## gRPC contract

The agent dials `nodeye.agent.v1.AgentGateway/OpenSession` on the server with the enrollment token as Bearer metadata. The URL scheme selects HTTP or HTTPS for that outbound connection. Self-hosted agents accept HTTP by default. Cloud credentials require HTTPS outside loopback. The UUID prefix identifies the enrollment. The server sends `WatchTelemetry` after validating the agent hello. The agent sends one-second samples, one-second heartbeats, and inventory on connection and when it changes.

The server acknowledges the highest contiguous sequence after committing it. A reconnect replays up to 120 samples from the same process boot. Older unavailable sequences are reported as a gap. The agent continues to collect its own SQLite metrics if the server is unreachable.

Docker log tail and follow streams use the same connection, are bounded, and are scoped by exact container ID. The agent journals Docker container operations in SQLite and reports an unknown outcome when an interrupted operation cannot be confirmed.

When the agent runs in Docker, it prepares the configured image and starts a detached worker from its current image. The agent pulls by default and can also use the locally cached image when Re-pull image is disabled. The worker uses the local Docker socket and the agent's mounted SQLite directory to replace the container, recover the original on failure, and record the result. Docker automatically removes the worker after it exits. The same flow supports updating the agent itself. Keep the agent database on a writable bind mount or Docker volume and bind-mount the Docker socket. Stop and Remove are unavailable for Nodeye agent containers. Native agents can recreate managed containers directly.

Docker prune requests also use a local SQLite journal. An agent that reconnects can return a previously recorded result by request ID. A result lookup only reads the journal. Prune journal entries expire after seven days.

Agent diagnostics use the time zone from the server's **Settings → General**. The agent starts in UTC and retains the last received time zone while reconnecting. Set `TZ` to an IANA name such as `Asia/Manila` to override the server time zone for this agent. Logs go to stderr and default to `INFO`, including Docker operations and telemetry gaps. Set `NODEYE_LOG_LEVEL=debug` in the agent environment for metric history, image checks, and Docker log-stream diagnostics. Use `docker compose logs -f agent` to follow the service.

Connection retries identify whether the failure happened during connect, `OpenSession`, or streaming. The log includes the gRPC status and, when available, the HTTP status or HTTP/2 error. Cloudflare Ray IDs and challenge indicators from response headers can help match a failure to a gateway event.

## Uptime monitoring

Choose an agent for each monitor in the server console. HTTP, DNS, and other checks use that agent's network and DNS. An agent keeps running its latest assignments during a connection interruption and can replay up to 512 unacknowledged results after reconnecting. During a graceful shutdown, it saves those results beside its SQLite database and restores them at startup for the same enrollment. The connected self-hosted server or Cloud workspace stores monitor results and alerts.

Monitor groups summarize active checks on the same agent. A group reports Down when any active member is down, Pending while member results are incomplete, and Up when all active members are up.

- HTTP(S) checks support accepted status codes, same-origin redirects, headers and body, TLS expiry alerts, keyword matching, and JSONPath comparisons. WebSocket checks perform an upgrade. DNS checks can use the system resolver or a specified IP and compare a record value.
- Network and service checks include TCP, ICMP, NTP, SMTP, MQTT, RabbitMQ, RADIUS, SNMP, SIP OPTIONS, Steam, and GameDig. Kafka monitors produce a message to an existing partition on a plaintext broker. PostgreSQL, MySQL/MariaDB, Redis, MongoDB, and SQL Server use their native protocols.
- SFTP uses OpenSSH with the agent user's configured key and known-hosts file. System service, PM2, and Tailscale checks require their respective local tools and runtimes. gRPC keyword checks require `grpcurl` on the agent and server reflection on the gRPC target. Browser monitors use a sandboxed Chromium executable named `chromium` on the agent. Oracle monitors use `sqlplus` with an `oracle://username:password@host:1521/service` target. GameDig uses the [Rust GameDig game IDs](https://github.com/gamedig/rust-gamedig/blob/main/GAMES.md).
- For Push monitors, set `uptime_push_bind` on the agent to a private listen address. Set `uptime_push_url` to the origin that push senders can reach if it differs from the listen address or the listener binds to an unspecified IP. Copy the token-bearing URL from the monitor details. A GET or POST reports success by default. Use `?status=down` to report a failure. The check fails when a healthy push does not arrive within its interval. Keep the URL private.

## Sampling

Linux procfs supplies host CPU, memory, swap, uptime, and load averages. The agent reads interface IP addresses and network counters when host networking is enabled. Storage uses filesystem block counts for the host root and mounted local disks, or for explicitly configured paths. Docker inventory and stats come from the Docker Unix socket. Docker CPU telemetry includes both the Engine convention of 100% per logical core and the share of total host CPU capacity used by the server console. Working-set memory excludes reclaimable file cache where the Engine reports it. Rates use the elapsed time between usable observations, with no rate for the first reading or after a counter reset. Container metric absence and unavailable inventory are represented independently.

On supported Linux hosts, the agent also collects process activity, temperature, and GPU readings. The native Apple Silicon agent reports GPU utilization. See the [GPU setup guide](installation.md#gpu-monitoring) for driver and container requirements.

If a poll overruns its budget, the agent stores available readings and omits the rest. Missed cycles are skipped to avoid overlapping polls. Each minute’s transaction writes the buffered samples and prunes expired samples. Startup also prunes expired samples. A graceful shutdown flushes a partial minute. After a failed transaction the next flush retries the buffered samples, up to 120 samples in memory. Once that buffer fills, the oldest samples are dropped. An abrupt exit can lose samples still in memory. The `metric_batches.batch` column holds serialized `MetricBatch` messages.

The agent lists containers directly from Docker each second, including assigned IPv4 and IPv6 addresses by network. Docker events and Nodeye actions schedule fresh image, volume, and network reads and a disk usage scan. Network inventory includes Docker-reported subnets and gateways. Periodic reads recover from missed events. The agent keeps the current inventory in memory for its live connection.

## Disk usage

In the mobile app, open a server, select **Storage**, then choose a mounted filesystem. The Linux agent lists files and folders by allocated space, largest first. Each folder size includes its contents. The agent stays on the selected filesystem and does not follow symbolic links.

## Vulnerability monitoring

In the mobile app, open a server's settings, turn on **Enable vulnerability checks**, and save. Open **Vulnerability** to see the latest results, filter by **Docker** or **Host**, or select **Scan now**. Select a result to compare the installed version with the fixed version when one is available.

The Docker agent includes Trivy. Vulnerability checks are off until enabled for an individual enrolled server in the Nodeye mobile app. The connected server schedules an initial scan, a daily scan at midnight in the configured account or installation time zone, and manual scans. Scans have a 30-minute time limit. Individual failed targets are skipped and the remaining targets are scanned within that time limit. Failed or incomplete scans retry after an hour, up to three times. The next daily scan takes priority over pending retries and starts a new retry cycle. A successful container replacement requests a scan of its new image on agents that support targeted scans. The server updates that image in the latest report. When vulnerability monitoring is enabled, the agent checks the vulnerability and Java databases hourly and before each scan, using Trivy’s database freshness metadata. The hourly checks continue across temporary server disconnects. The databases are stored in the persistent `trivy-cache` directory next to its SQLite database.

The Docker image defaults to the digest-pinned [Trivy 0.77.0 release](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0). The image includes Trivy’s [Apache 2.0 license](licenses/trivy/LICENSE) and [Aqua Security notice](licenses/trivy/NOTICE) under `/usr/share/doc/nodeye-agent/trivy/`.

Set `TRIVY_VERSION` in `.env` (see `.env.example`) or pass `--build-arg TRIVY_VERSION=0.77.0` to the Docker build to select a version. The GitHub container workflow accepts the same repository variable. When changing the pinned release, check its license and notice against the bundled copies. Rebuild the agent image to apply the change.

The host scan reads distribution-specific operating-system package metadata from the configured host root (the `/host` read-only mount in the Docker installation). It uses Trivy's OS-only package mode to avoid recursive filesystem traversal through home directories, NAS volumes, and other unrelated data. Docker image scans include operating-system packages and application libraries. The scanner checks local image IDs currently referenced by containers, including stopped containers, and reuses results for containers sharing an image. The vulnerability list shows targets with findings or scan failures. New scans report High and Critical severity findings using precise detection and excluding vulnerabilities marked `not_affected`. Native installations require Trivy on the agent user's PATH.

Both backends store the latest report. Each scan produces at most one notification summarizing newly detected critical findings. Previously notified findings are remembered by server, container name or host package identity, and vulnerability ID. The mobile alert preference defaults to enabled. Container updates use the existing Docker recreation operation. A confirmed replacement queues another scan when checks are enabled, even if the mobile app has disconnected. Host package scans are read-only.

Trivy diagnostics are streamed through the agent log as they arrive. Each request is identified by its server-issued scan UUID, with log entries for database refreshes, host and Docker scans, image IDs, result counts, cancellations, timeout or exit status, and report delivery. Diagnostic stdout from version checks and database downloads is logged alongside stderr. Scan JSON is captured for the report, and sensitive authentication details are redacted from diagnostics. Set `NODEYE_LOG_LEVEL=debug` to include Trivy debug messages.
