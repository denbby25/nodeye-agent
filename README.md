# Nodeye Agent

Nodeye Agent is the metrics collector for [Nodeye](https://nodeye.app/). It samples Linux host and Docker container metrics once per second, keeps 30 days of history in local SQLite by default, and connects outbound to Nodeye over gRPC. Sampling continues while the server is offline.

From the Nodeye console, you can view metrics and container logs, run uptime checks, and manage containers on the enrolled host.

## Install with Docker

On a Linux Docker host, open **Add server** in the Nodeye console. Copy the enrollment token and save a server name to activate the enrollment. Create a private file, then paste the token into it with a text editor.

```sh
umask 077
mkdir -p secrets
touch secrets/enrollment_key
chmod 700 secrets
chmod 600 secrets/enrollment_key
```

Run the published image from the same directory. For Nodeye Cloud, the command uses `https://api.nodeye.app` by default. For a self-hosted server, add `-e NODEYE_AGENT_SERVER_URL=https://monitor.example.org` before the image name and use the origin shown in your console.

```sh
docker run -d --name nodeye-agent --restart unless-stopped --network host \
  -e NODEYE_AGENT_SERVER_KEY_FILE=/run/secrets/enrollment_key \
  -e NODEYE_AGENT_MONITOR_HOST_NETWORK=true \
  --mount "type=bind,src=$PWD/secrets/enrollment_key,dst=/run/secrets/enrollment_key,readonly" \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v /:/host:ro,rslave \
  -v /proc:/host/proc:ro \
  -v /sys:/host/sys:ro \
  -v nodeye-agent-data:/var/lib/nodeye \
  ghcr.io/denbby25/nodeye-agent:latest

docker logs -f nodeye-agent
```

Use a numbered image tag such as `1.0.0` to pin the installation to that release. The Docker socket lets the enrolled server manage containers on the host. Use a Nodeye server you trust. Keep the data volume when replacing the container so the agent keeps its history.

### Basic Docker environment variables

| Variable | Value or default |
| --- | --- |
| `NODEYE_AGENT_SERVER_URL` | Your Nodeye server origin. Defaults to `https://api.nodeye.app`. |
| `NODEYE_AGENT_SERVER_KEY_FILE` | Path to the mounted enrollment token inside the container. |
| `NODEYE_AGENT_MONITOR_HOST_NETWORK` | Set to `true` with `--network host` to collect host network counters. Defaults to `false` in Docker. |
| `NODEYE_AGENT_RETENTION_DAYS` | Days of local history to retain. Defaults to `30`. |
| `NODEYE_LOG_LEVEL` | Defaults to `info`. Use `debug` for diagnostics. |

See the [configuration reference](docs/configuration.md) for other settings and the [installation guide](docs/installation.md) for private CAs, Compose, and native Linux installation.

## Run locally in Docker

On a Linux Docker host, save a server enrollment in Nodeye. From this checkout, put its token in `secrets/enrollment_key` and its server origin in `.env` as `NODEYE_AGENT_SERVER_URL`. Then start the agent and follow its logs.

```sh
docker compose up -d --build
docker compose logs -f agent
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
