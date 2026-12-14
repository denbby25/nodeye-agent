# Security policy

## Report a vulnerability privately

Go to [GitHub Security Advisories](https://github.com/denbby25/nodeye-agent/security/advisories) and select **Report a vulnerability** if available. Otherwise, email [support@nodeye.app](mailto:support@nodeye.app) to arrange a private channel. Keep vulnerability details and fixes out of public issues and pull requests while maintainers investigate.

## What to include

- Agent version or commit, OS and architecture, install method, and the connected Server version or Cloud if relevant.
- The affected Agent function, the access or role needed, and what host data or operation could be exposed.
- The conditions and steps that let maintainers confirm the issue in a local setup. For a dependency warning, explain how the affected code is used by Nodeye.

Remove enrollment tokens, push URLs, registry credentials, and identifying host or container data from attachments and logs.

## Affected versions and scope

Start with the newest Agent build you can test. Tell us the exact version, image digest, or commit where you observed the issue. Choose this repository for issues in the Agent’s outbound session, host or Docker access, uptime checks, or local history.

## Operating guidance

An enrollment gives the connected Nodeye service access to Agent telemetry and supported Docker operations. Access to the Docker socket permits host-level Docker actions. Use HTTPS with certificate verification. If an enrollment token is exposed, revoke it in the Nodeye console and restart the Agent with a new enrollment. See the [installation guide](docs/installation.md) for file-mounted tokens and private CAs.
