# Nodeye Agent

Nodeye Agent monitors a Linux host and its Docker containers. It samples once per second, keeps 30 days of history in local SQLite by default, and connects outbound to Nodeye over gRPC. Sampling continues while the server is offline.

From the Nodeye console, you can view metrics and container logs, run uptime checks, and manage containers on the enrolled host.

## Run locally in Docker

On a Linux Docker host, save a server enrollment in Nodeye. From this checkout, put its token in `secrets/enrollment_key` and its server origin in `.env` as `NODEYE_AGENT_SERVER_URL`. Then start the agent and follow its logs.

```sh
docker compose up -d --build
docker compose logs -f agent
```

The agent can manage the host through the Docker socket. Enroll it with a server you trust. The [installation guide](docs/installation.md) covers file permissions, private CAs, verifying the connection, upgrading, and native Linux installation.

## Uptime monitoring

Assign checks to this agent from the Nodeye console. Targets are reached from the agent’s network. See [supported checks and their runtime requirements](docs/operation.md#uptime-monitoring).

## Documentation

- [Configuration](docs/configuration.md)
- [Sampling, uptime checks, and reconnect behavior](docs/operation.md)
- [Reporting a security issue](SECURITY.md)
- [Building and contributing](CONTRIBUTING.md)

## License

Available under the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
