# Security

## Report a vulnerability

Use **Security → Report a vulnerability** on the GitHub repository if private reporting is enabled. If that option is unavailable, ask a maintainer for a private contact channel before sharing details. Include the agent version or commit, installation method, and affected feature. Remove enrollment tokens, push URLs, credentials, and private host or container data from reports.

## Agent access

An enrollment authorizes one Nodeye server to request telemetry and Docker operations on a host. Access to the Docker socket grants control of the local Engine. Use HTTPS, verify the server certificate, and restrict access to the enrollment token, Docker socket, and agent data volume.

If an enrollment key is exposed, revoke its enrollment in the Nodeye console, create a new enrollment, and restart the agent with the replacement key. Private CAs and file-mounted enrollment keys are covered in the [installation guide](docs/installation.md).
