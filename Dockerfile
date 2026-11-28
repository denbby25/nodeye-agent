FROM rust:1.100-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock build.rs ./
COPY proto ./proto
COPY migrations ./migrations
COPY src ./src
RUN cargo build --locked --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3 iputils-ping openssh-client && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/target/release/nodeye-agent /usr/local/bin/nodeye-agent
COPY LICENSE-MIT LICENSE-APACHE /usr/share/doc/nodeye-agent/
COPY docker/agent.toml /etc/nodeye/agent.toml
ENV NODEYE_AGENT_CONFIG=/etc/nodeye/agent.toml
ENTRYPOINT ["/usr/local/bin/nodeye-agent"]
