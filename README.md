<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.png">
    <img src="docs/brand/logo-light.png" width="84" height="84" alt="">
  </picture>
</p>

<h1 align="center">Nodeye Agent</h1>

<p align="center">Nodeye Agent is a lightweight monitoring agent for <a href="https://nodeye.app/">Nodeye</a> that helps you monitor and manage your Linux servers and Docker containers from a single dashboard.</p>

<p align="center">
  <a href="https://nodeye.app/">Nodeye</a> ·
  <a href="#install-with-docker">Install with Docker</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="LICENSE">Apache License 2.0</a>
</p>

Track system performance, view container logs, monitor service availability, and manage Docker containers remotely. The agent continuously collects system metrics, even when disconnected from the Nodeye server, so you don't lose visibility into your infrastructure.

## Install with Docker

On a Linux Docker host, replace `YOUR_TOKEN_HERE` in the `docker run` command or `compose.yaml` with your Nodeye enrollment token.

Both examples use `https://api.nodeye.app` by default. For a self-hosted server, use the origin shown in your console. Pass `-e NODEYE_AGENT_SERVER_URL=https://monitor.example.org` before the image name in `docker run`, or add `NODEYE_AGENT_SERVER_URL: https://monitor.example.org` to the Compose `environment`.

The read-only `/sys:/host/sys` mount lets the agent read temperatures from Linux hardware monitor and thermal-zone drivers. Temperature charts populate when the Linux host exposes readable sensors. The agent also reports root disk throughput and per-container block I/O rates when the corresponding counters are available.

### Docker run

```sh
docker run -d --name nodeye-agent --restart unless-stopped --network host \
  -e NODEYE_AGENT_SERVER_KEY=YOUR_TOKEN_HERE \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v /:/host:ro,rslave \
  -v /proc:/host/proc:ro \
  -v /sys:/host/sys:ro \
  -v nodeye-agent-data:/var/lib/nodeye \
  -v "${HOME}/.docker:/var/lib/nodeye/docker:ro" \
  ghcr.io/denbby25/nodeye-agent:latest

docker logs -f nodeye-agent
```

### Docker Compose

Save this as `compose.yaml`.

```yaml
services:
  agent:
    image: ghcr.io/denbby25/nodeye-agent:latest
    container_name: nodeye-agent
    restart: unless-stopped
    network_mode: host
    environment:
      NODEYE_AGENT_SERVER_KEY: YOUR_TOKEN_HERE
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - /:/host:ro,rslave
      - /proc:/host/proc:ro
      - /sys:/host/sys:ro
      - nodeye-agent-data:/var/lib/nodeye
      - "${HOME}/.docker:/var/lib/nodeye/docker:ro"

volumes:
  nodeye-agent-data:
    name: nodeye-agent-data
```

```sh
docker compose up -d
docker compose logs -f agent
```

### Basic Docker environment variables

| Variable                            | Value or default                                                                                          |
| ----------------------------------- | --------------------------------------------------------------------------------------------------------- |
| `NODEYE_AGENT_SERVER_URL`           | Your Nodeye server origin. Defaults to `https://api.nodeye.app`.                                          |
| `NODEYE_AGENT_SERVER_KEY`           | Required enrollment token from the Nodeye console.                                                        |
| `NODEYE_AGENT_MONITOR_HOST_NETWORK` | Defaults to `true`. Use host networking for host traffic counters. Set to `false` with bridge networking. |
| `NODEYE_AGENT_RETENTION_DAYS`       | Days of local history to retain. Defaults to `30`.                                                        |
| `NODEYE_LOG_LEVEL`                  | Defaults to `info`. Use `debug` for diagnostics.                                                          |

See the [configuration reference](docs/configuration.md) for other settings and the [installation guide](docs/installation.md) for private CAs, Compose, and native Linux installation.

## Run locally in Docker

To use a local image, build it from this checkout and replace the GHCR image name in either example with `nodeye-agent:local`.

```sh
docker build -t nodeye-agent:local .
```

## Mobile activity history

The agent records the ten highest CPU and resident-memory readings every ten seconds. The mobile chart drawers rank processes by their highest recorded value in the selected period. Process samples follow the local history retention setting.

The agent also keeps the latest 200 container, image, volume, and network events reported by Docker Engine. The mobile Events page retrieves the selected server’s history from its connected agent. History starts when the updated agent begins collecting it.

## Uptime monitoring

Assign checks to this agent from the Nodeye console. Targets are reached from the agent’s network. See [supported checks and their runtime requirements](docs/operation.md#uptime-monitoring).

## GPU monitoring

The agent collects supported utilization, VRAM, temperature, and power readings per GPU. AMD and Intel use the existing read-only host sysfs mount. Intel readings depend on the driver and may be limited to temperature and power. On integrated graphics, reported power can cover the whole chip.

For NVIDIA, install the host driver and [NVIDIA Container Toolkit](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html). Add `--gpus all -e NVIDIA_DRIVER_CAPABILITIES=utility` to the agent's `docker run` options, or add the following to the agent's Compose service and recreate it. The `utility` capability provides NVML to the agent.

```yaml
services:
  agent:
    environment:
      NVIDIA_DRIVER_CAPABILITIES: utility
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: all
              capabilities: [gpu]
```

The Compose service name must match the existing agent service. On native Linux, the agent uses NVML from the installed NVIDIA driver. GPU monitoring is optional and starts automatically when readable metrics are available.

## Documentation

- [Configuration](docs/configuration.md)
- [Sampling, uptime checks, and reconnect behavior](docs/operation.md)
- [Reporting a security issue](SECURITY.md)
- [Building and contributing](CONTRIBUTING.md)

## License

Available under the [Apache License 2.0](LICENSE).
