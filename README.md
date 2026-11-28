# Nodeye Agent

Nodeye Agent is the metrics collector for [Nodeye](https://nodeye.app/). It samples Linux host and Docker container metrics once per second, keeps 30 days of history in local SQLite by default, and connects outbound to Nodeye over gRPC. Sampling continues while the server is offline.

From the Nodeye console, you can view metrics and container logs, run uptime checks, and manage containers on the enrolled host.

## Install with Docker

On a Linux Docker host, open **Add server** in the Nodeye console. Copy the enrollment token and save a server name to activate the enrollment. In Bash or Zsh, paste the token at the prompt to set `SERVER_KEY`.

```sh
printf 'Enrollment token: '
read -rs SERVER_KEY
printf '\n'
export SERVER_KEY
```

Both examples use `https://api.nodeye.app` by default. For a self-hosted server, use the origin shown in your console. Pass `-e NODEYE_AGENT_SERVER_URL=https://monitor.example.org` before the image name in `docker run`, or add `NODEYE_AGENT_SERVER_URL: https://monitor.example.org` to the Compose `environment`.

### Docker run

```sh
docker run -d --name nodeye-agent --restart unless-stopped --network host \
  -e NODEYE_AGENT_SERVER_KEY="${SERVER_KEY}" \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v /:/host:ro,rslave \
  -v /proc:/host/proc:ro \
  -v /sys:/host/sys:ro \
  -v nodeye-agent-data:/var/lib/nodeye \
  ghcr.io/denbby25/nodeye-agent:latest

docker logs -f nodeye-agent
```

### Docker Compose

Use this `compose.yaml` with the same `SERVER_KEY` from your shell.

```yaml
services:
  agent:
    image: ghcr.io/denbby25/nodeye-agent:latest
    container_name: nodeye-agent
    restart: unless-stopped
    network_mode: host
    environment:
      NODEYE_AGENT_SERVER_KEY: ${SERVER_KEY:?Set SERVER_KEY to your enrollment token}
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - /:/host:ro,rslave
      - /proc:/host/proc:ro
      - /sys:/host/sys:ro
      - nodeye-agent-data:/var/lib/nodeye

volumes:
  nodeye-agent-data:
    name: nodeye-agent-data
```

```sh
docker compose up -d
docker compose logs -f agent
```

Use a numbered image tag such as `1.0.0` to pin the installation to that release. The Docker socket lets the enrolled server manage containers on the host. Use a Nodeye server you trust. Keep the data volume when replacing the container so the agent keeps its history.

### Basic Docker environment variables

| Variable | Value or default |
| --- | --- |
| `NODEYE_AGENT_SERVER_URL` | Your Nodeye server origin. Defaults to `https://api.nodeye.app`. |
| `NODEYE_AGENT_SERVER_KEY` | Required enrollment token from the Nodeye console. |
| `NODEYE_AGENT_MONITOR_HOST_NETWORK` | Defaults to `true`. Use host networking for host traffic counters. Set to `false` with bridge networking. |
| `NODEYE_AGENT_RETENTION_DAYS` | Days of local history to retain. Defaults to `30`. |
| `NODEYE_LOG_LEVEL` | Defaults to `info`. Use `debug` for diagnostics. |

See the [configuration reference](docs/configuration.md) for other settings and the [installation guide](docs/installation.md) for private CAs, Compose, and native Linux installation.

## Run locally in Docker

To use a local image, build it from this checkout and replace the GHCR image name in either example with `nodeye-agent:local`.

```sh
docker build -t nodeye-agent:local .
```

## Uptime monitoring

Assign checks to this agent from the Nodeye console. Targets are reached from the agent’s network. See [supported checks and their runtime requirements](docs/operation.md#uptime-monitoring).

## Documentation

- [Configuration](docs/configuration.md)
- [Sampling, uptime checks, and reconnect behavior](docs/operation.md)
- [Reporting a security issue](SECURITY.md)
- [Building and contributing](CONTRIBUTING.md)

## License

Available under the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
