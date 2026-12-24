ARG TRIVY_VERSION=0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
FROM ghcr.io/aquasecurity/trivy:${TRIVY_VERSION} AS trivy

FROM rust:1.100-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY state-migrations ./state-migrations
COPY cursor-migrations ./cursor-migrations
COPY connection-migrations ./connection-migrations
COPY event-migrations ./event-migrations
COPY src ./src
RUN cargo build --locked --release

# Ubuntu LTS provides a patched OpenSSH client for SFTP monitoring (CVE-2026-60002).
FROM ubuntu:26.04 AS runtime
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates libssl3t64 libcap2-bin iputils-ping openssh-client systemd \
    && rm -rf /var/lib/apt/lists/*
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
RUN trivy --version

FROM runtime
COPY --from=build /build/target/release/nodeye-agent /usr/local/bin/nodeye-agent
COPY LICENSE /usr/share/doc/nodeye-agent/
COPY docs/licenses/trivy/LICENSE docs/licenses/trivy/NOTICE /usr/share/doc/nodeye-agent/trivy/
COPY docker/agent.toml /etc/nodeye/agent.toml
ENV NODEYE_AGENT_CONFIG=/etc/nodeye/agent.toml
ENV DOCKER_CONFIG=/var/lib/nodeye/docker
ENV NODEYE_AGENT_HEALTH_SOCKET=/run/nodeye-agent-health.sock
LABEL io.nodeye.agent=true
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/usr/local/bin/nodeye-agent", "--healthcheck"]
ENTRYPOINT ["/usr/local/bin/nodeye-agent"]
