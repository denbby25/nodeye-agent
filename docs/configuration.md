# Configuration

On native Linux, copy [agent.example.toml](../agent.example.toml) to `agent.toml` to customize defaults. The image reads [its bundled configuration](../docker/agent.toml). Set `NODEYE_AGENT_CONFIG` to select another file. Environment variables override the corresponding TOML keys. Set only one of `NODEYE_AGENT_SERVER_KEY` and `NODEYE_AGENT_SERVER_KEY_FILE`. Both take precedence over a TOML key.

| TOML | Environment variable | Purpose |
| --- | --- | --- |
| — | `NODEYE_AGENT_CONFIG` | Configuration file path. Defaults to `agent.toml` in the working directory for native runs. The image sets `/etc/nodeye/agent.toml`. |
| — | `NODEYE_AGENT_HEALTH_SOCKET` | Local Unix socket that reports healthy while the agent has an established server session. Unset for native runs. The image sets `/run/nodeye-agent-health.sock`. |
| `server_url` | `NODEYE_AGENT_SERVER_URL` | Outbound gRPC origin, including the scheme and any non-default port. Defaults to `https://api.nodeye.app`. |
| `server_key` | `NODEYE_AGENT_SERVER_KEY` | Server-issued enrollment token. Supply it here, in TOML, or through a token file. |
| — | `NODEYE_AGENT_SERVER_KEY_FILE` | Read the enrollment key from a file. Accepts one trailing newline. |
| `allow_insecure_server` | `NODEYE_AGENT_ALLOW_INSECURE_SERVER` | Allow cleartext HTTP for self-hosted servers. Defaults to `true`. Set `false` to require HTTPS. Cloud credentials require HTTPS outside loopback. |
| `server_ca_file` | `NODEYE_AGENT_SERVER_CA_FILE` | PEM file containing the additional CA used to verify the server. |
| `docker_socket` | `NODEYE_AGENT_DOCKER_SOCKET` | Docker socket path. Defaults to `/var/run/docker.sock`. |
| `host_proc` | `NODEYE_AGENT_HOST_PROC` | Host procfs path. Defaults to `/proc` locally and `/host/proc` in Docker. |
| `host_sys` | `NODEYE_AGENT_HOST_SYS` | Host sysfs path for NIC link speeds, temperatures, and GPU metrics. Defaults to `/sys` locally and `/host/sys` in Docker. Mount the whole sysfs tree read-only so class links can resolve to their device files. |
| `monitor_host_network` | `NODEYE_AGENT_MONITOR_HOST_NETWORK` | Host interface counters and throughput. Defaults to `true`. Use host networking in Docker to collect host counters. Interface addresses are always reported. |
| `host_root` | `NODEYE_AGENT_HOST_ROOT` | Agent-visible mount of the host root used for disk discovery. Defaults to `/host` in Docker, with support for the previous `/host/root` bind. Native Linux uses `/` by default. |
| `storage_paths` | `NODEYE_AGENT_STORAGE_PATHS` | Override automatic disk discovery with agent-visible filesystem paths. The environment form is comma-separated. An empty list disables disk collection. |
| `database_path` | `NODEYE_AGENT_DATABASE_PATH` | SQLite file. Defaults to `nodeye-agent.sqlite3` locally and `/var/lib/nodeye/agent.sqlite3` in Docker. |
| `retention_days` | `NODEYE_AGENT_RETENTION_DAYS` | Number of days of raw samples to retain. Defaults to 30. |
| `event_retention_days` | `NODEYE_AGENT_EVENT_RETENTION_DAYS` | Days of server events to keep in `<database_path>.<enrollment>.events.sqlite3`. Defaults to 30 and must be positive. |
| `docker_concurrency` | `NODEYE_AGENT_DOCKER_CONCURRENCY` | Maximum containers queried concurrently during a polling cycle. Defaults to 16. |
| `poll_timeout_ms` | `NODEYE_AGENT_POLL_TIMEOUT_MS` | Per-cycle collection budget from 1 to 999 ms. Defaults to 850 ms. |
| `uptime_push_bind` | `NODEYE_AGENT_UPTIME_PUSH_BIND` | Optional agent listen address for private push checks. |
| `uptime_push_url` | `NODEYE_AGENT_UPTIME_PUSH_URL` | Optional HTTP(S) origin the agent advertises to push senders. Requires a push listener. |
| — | `DOCKER_CONFIG` | Directory containing Docker registry credentials in `config.json`. Defaults to `/var/lib/nodeye/docker` in the agent image and the agent user’s `$HOME/.docker` for native runs. |
| — | `NODEYE_LOG_LEVEL` | Log level. Defaults to `info`. Use `debug` for connection, chart history, and Docker diagnostics. |
| — | `TZ` | IANA time zone override for diagnostics. The agent uses UTC until it receives the server time zone. |

For a self-hosted server, use the origin shown in the server console. For HTTPS, the agent verifies certificates against public roots and optionally the PEM file set by `NODEYE_AGENT_SERVER_CA_FILE`. The agent accepts plain HTTP for self-hosted servers by default. Agent images built with the previous HTTP default require `NODEYE_AGENT_ALLOW_INSECURE_SERVER=true` when using HTTP.

The agent reconnects with backoff if the stream ends. The connected agent can start, stop, restart, recreate, and remove containers through its Docker socket. Stop and Remove are disabled for Nodeye agent containers. A bridge-networked agent needs a published port only when a push listener is enabled and senders need to reach it from outside the container network.

For container overrides, add variables under `services.agent.environment` in a local `compose.override.yaml`. Compose reads `.env` for interpolation. An entry there reaches the container only when the Compose file references it. For a private CA, also bind-mount the PEM file read-only at the configured container path.

## Server events

Collection starts with new records. The agent follows the host system journal with `journalctl` and falls back to readable system logs such as `auth.log`, `secure`, `messages`, and `syslog`. It also reads separate audit, Fail2ban, and package logs when available. Keep the database directory persistent so journal cursors, file offsets, and pending login notifications survive restarts. The Docker image uses the existing read-only host mount.

All categories use `event_retention_days` (30 days by default). Failed logins, blocked IPs, authentication, security, firewall, kernel, network, services, containers, scheduled tasks, web, database, mail, and other events each keep up to 100,000 rows. When a category exceeds its limit, the agent removes its oldest rows first. The remaining categories have no row limit.

The review counts failed attempts and distinct blocked IPs over the retention window, including events removed by row limits. Failed attempts expire in one-minute groups. Each IP expires after its last block leaves the window. An IP can remain in that count after its ban expires. SSH checks cover global settings. The native agent tries `sshd -T`. For mounted hosts the agent reads explicit directives and standard configuration snippets. Unresolved settings stay unverified.

Successful login notifications use OpenSSH and Dropbear authentication records and recognized console or desktop login sessions. Routine cron, sudo, and service sessions do not trigger them. An automated client using a real SSH account can produce the same authentication record as a person.

## Private container registries

For a native agent, use `docker login` as the agent user or set `DOCKER_CONFIG` to a directory containing the login configuration. The agent uses the matching registry credentials for pulls and image-update checks. Docker credential helpers work when their executables and credential stores are accessible to the agent process.

For an agent running in Docker, use `docker login` on the monitored host as the user running Docker Compose. Bind-mount that user's Docker configuration directory read-only at the default location in the container:

```yaml
services:
  agent:
    volumes:
      - "${HOME}/.docker:/var/lib/nodeye/docker:ro"
```

If you authenticate with `sudo docker login`, use `/root/.docker` as the mount source. For a dedicated configuration directory, authenticate using `docker --config /path/to/registry-config login registry.example.com` with a read-only registry token and use that directory as the mount source. The configuration must contain usable inline credentials or a credential helper available inside the agent container. Keep the host directory private. Registry credentials stay on the agent host.

In the container recreation confirmation, disable **Re-pull image** to use the configured image already available on the Docker host. Automatic updates always pull.

## Host network and disks

The Compose service uses the Linux host network so interface addresses and traffic counters describe the monitored host. If the server publishes port 4100 on the same host, use `http://127.0.0.1:4100` as the agent URL. To use a Compose service name such as `http://server:4100`, place both services on the same Compose bridge network by removing `network_mode: host` from the agent service. Set `NODEYE_AGENT_MONITOR_HOST_NETWORK: "false"` in bridge mode. The agent then reports its container's interface addresses. CPU, memory, uptime and disk readings still come from the host mounts.

The root bind uses `rslave` propagation so newly mounted local disks can be discovered. To select disks explicitly, use paths visible inside the container, such as `NODEYE_AGENT_STORAGE_PATHS=/host,/host/mnt/data`. On VM-backed Docker, Linux metrics describe the VM. When the host filesystem is shared with the VM using virtiofs, disk discovery prefers that shared filesystem.
