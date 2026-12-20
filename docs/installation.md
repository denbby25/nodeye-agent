# Install Nodeye Agent

## Enroll a Linux host

1. Open **Add server** in your Nodeye console. Copy the server origin and enrollment token from the installation dialog. Save a name to activate the enrollment. Use a separate enrollment for each host.
2. On the monitored host, open a checkout or extracted copy of this repository. Run the following commands from the directory containing `compose.yaml`. Use Docker Engine with Linux containers, the Compose plugin, and a working Docker builder.
3. Verify that the host can reach the server origin. Use HTTPS in production. A reverse proxy in front of a self-hosted server must support HTTP/2 gRPC streaming. Ordinary monitoring needs only an outbound connection.

The supplied Compose service uses the host network, a read-only host filesystem mount for disk discovery, and the local Docker socket. Access to that socket permits host-level Docker actions even when the socket is mounted read-only. Use this setup on a host where the enrolled Nodeye operators are trusted to manage containers.

## Start with Compose

On first install, create the enrollment key file with private permissions.

```sh
umask 077
mkdir -p secrets
touch secrets/enrollment_key
chmod 700 secrets
chmod 600 secrets/enrollment_key
```

Using your text editor, paste only the enrollment token on the first line of `secrets/enrollment_key`. The Cloud agent uses its built-in HTTPS origin. For a self-hosted server, set the server URL in `.env`. If the agent uses host networking and the server publishes port 4100 on the same host, use the published loopback address.

```dotenv
NODEYE_AGENT_SERVER_URL=http://127.0.0.1:4100
```

The agent accepts self-hosted HTTP by default. For agent images built with the previous default, add `NODEYE_AGENT_ALLOW_INSECURE_SERVER: "true"` under the agent service's `environment` for HTTP. The Compose service mounts the token as a file. Keep it private when sharing diagnostic output. For a self-hosted server with a private CA, save the public CA certificate as `ca.pem` and add a local `compose.override.yaml` before starting.

```yaml
services:
  agent:
    environment:
      NODEYE_AGENT_SERVER_CA_FILE: /etc/nodeye/ca.pem
    volumes:
      - ./ca.pem:/etc/nodeye/ca.pem:ro
```

```sh
docker compose config --quiet
docker compose up -d --build
docker compose logs --tail=50 -f agent
```

Look for `SQLite ready and migrations checked` and then `Connected to server`. Open the enrolled host in the console and confirm that the timestamp and metrics advance. Press Ctrl-C to stop following logs. The detached service continues running.

For private registries, the supplied Compose service mounts `${HOME}/.docker` read-only at `/var/lib/nodeye/docker`. See [registry credential setup](configuration.md#private-container-registries).

For optional [vulnerability monitoring](operation.md#vulnerability-monitoring), the Docker image includes Trivy. For a native installation, make the `trivy` executable available on the agent service’s `PATH`. Checks are off by default.

## Storage and upgrades

The named volume `agent-data` holds metrics and Docker operation journals at `/var/lib/nodeye`. Keep the same Compose project name and volume across upgrades. If migrating from a previous Docker run, point the volume at the existing agent data volume and stop the old agent before starting this one. Run only one agent per enrollment and database.

Stop the service before copying a SQLite backup so the database and WAL files are consistent. After updating the checkout, run `docker compose up -d --build` and verify the connection again. Use `docker compose down` to remove the service while preserving its volume. To apply a replacement enrollment token, update the file and run `docker compose up -d --force-recreate`.

## Native Linux

With Docker available on the build machine, `./build-linux.sh` produces `target/linux/nodeye-agent` for the Docker daemon's architecture. Set `DOCKER_DEFAULT_PLATFORM=linux/amd64` or `linux/arm64` for another supported target. The binary requires a Debian Bookworm-compatible glibc and OpenSSL 3 runtime libraries. Alternatively, build directly on Linux with the pinned Rust toolchain, a C/C++ toolchain, CMake, Perl, pkg-config and OpenSSL development headers.

```sh
cargo build --release --locked
```

For a native Cargo build, install and configure the binary as follows. For a Docker-built binary use `target/linux/nodeye-agent` as the source in the first command.

```sh
sudo install -m 0755 target/release/nodeye-agent /usr/local/bin/nodeye-agent
sudo install -d -m 0700 /etc/nodeye /var/lib/nodeye
sudo install -m 0600 agent.example.toml /etc/nodeye/agent.toml
sudo install -m 0600 secrets/enrollment_key /etc/nodeye/enrollment_key
```

Set `server_url` in `/etc/nodeye/agent.toml` to the enrolled origin and `database_path` to `"/var/lib/nodeye/agent.sqlite3"`. Run under a service account with read access to the configuration and key, write access to the state directory, and access to the Docker socket if managing Docker. The example installation above assigns the files to root. To verify that installation in the foreground, run the following command.

```sh
sudo env NODEYE_AGENT_CONFIG=/etc/nodeye/agent.toml \
  NODEYE_AGENT_SERVER_KEY_FILE=/etc/nodeye/enrollment_key \
  /usr/local/bin/nodeye-agent
```

Verify the connection in the console. For unattended operation, configure your service manager to run the same binary and environment and restart it on failure. SIGINT and SIGTERM flush pending samples before exit.

## GPU monitoring

On Linux, the agent collects the utilization, VRAM, temperature, and power readings available from supported drivers. In Docker, keep the full read-only `/sys:/host/sys:ro` mount for AMD and Intel devices. For NVIDIA, make the GPU devices and the driver's NVML library visible to the agent. The driver and device determine which readings are available.

For Intel `i915` devices without a sysfs utilization reading, the agent uses the busiest GPU engine over each sample interval. Grant the agent access to system-wide performance counters. With a Docker Engine that supports `PERFMON`, add this to the agent service and recreate the container with the updated image.

```yaml
services:
  agent:
    cap_add:
      - PERFMON
```

If you use a custom seccomp profile, allow `perf_event_open` for the agent. Native Linux installations can run the agent under a service account with `CAP_PERFMON`.

## Apple Silicon GPU monitoring

Build and run the agent directly on the Mac using its pinned Rust toolchain. Enroll the Mac with a separate token. The native agent collects Apple M-series GPU utilization from the macOS I/O Registry. The Linux Docker image runs inside a VM and only sees devices exposed to that VM.

```sh
cargo build --release --locked
NODEYE_AGENT_SERVER_KEY_FILE="$PWD/secrets/enrollment_key" \
  ./target/release/nodeye-agent
```

Set `NODEYE_AGENT_SERVER_URL` for a self-hosted server. The Apple Silicon GPU publishes utilization. CPU, memory, disk I/O, and network counters that rely on Linux procfs or sysfs are unavailable on native macOS.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Agent cannot find the self-hosted server | Set the agent URL to the published address when using host networking. Compose service names resolve on the shared Compose bridge network. |
| Key file error or invalid enrollment token | Check the file exists, the agent can read it, and it contains the complete token from the console. |
| `Unauthenticated` during session setup | Verify the enrollment was saved, is still active, and belongs to the configured server. |
| TLS or HTTP/2 error | Check the hostname, CA chain, gRPC proxy configuration, and outbound reachability from the agent. |
| Missing Docker metrics | Check Docker is running and the configured socket path and permissions match the host. |
| Missing or unexpected host metrics | Check the host network, procfs, sysfs, and root mounts. On VM-backed Docker installations, Linux CPU and memory describe the VM. |

See the [configuration reference](configuration.md) for custom storage paths, development HTTP, and private push listeners. Optional monitor types require their corresponding executables in the agent's runtime. See [uptime monitoring](operation.md#uptime-monitoring).
