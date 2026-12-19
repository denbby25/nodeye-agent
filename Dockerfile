ARG TRIVY_VERSION=0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
FROM ghcr.io/aquasecurity/trivy:${TRIVY_VERSION} AS trivy

FROM rust:1.100-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY src ./src
RUN cargo build --locked --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3 iputils-ping openssh-client && rm -rf /var/lib/apt/lists/*
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
RUN trivy --version
COPY --from=build /build/target/release/nodeye-agent /usr/local/bin/nodeye-agent
COPY LICENSE /usr/share/doc/nodeye-agent/
COPY docs/licenses/trivy/LICENSE docs/licenses/trivy/NOTICE /usr/share/doc/nodeye-agent/trivy/
COPY docker/agent.toml /etc/nodeye/agent.toml
ENV NODEYE_AGENT_CONFIG=/etc/nodeye/agent.toml
LABEL io.nodeye.agent=true
ENTRYPOINT ["/usr/local/bin/nodeye-agent"]
