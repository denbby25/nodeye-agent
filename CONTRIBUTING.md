# Contributing to Nodeye Agent

Use the Rust toolchain pinned in `rust-toolchain.toml`. Cargo builds the protobuf bindings with a vendored compiler. Linux is the runtime target. Run these checks from the root of the agent checkout.

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Keep startup wiring in `src/main.rs`, outbound gRPC in `src/session/` and `src/session.rs`, and SQLite transactions in `src/repository.rs`. Use typed errors or existing result types at process and protocol boundaries. Add rustdoc for shared contracts and comments for ordering, cancellation, and recovery behavior. Put focused regression tests next to the affected code.

Keep polling independent of the server connection. Bound concurrent work, retries, and queues. Journal Docker mutations before execution and preserve protobuf field numbers for compatibility. Verify changes to Linux sampling or Docker integration on a Linux host or local VM with disposable state.

The Git and Docker ignore files list public sources and build inputs explicitly. Update them when adding a source directory or a new distributable file. Keep real enrollment keys, runtime databases, and local configuration out of examples, logs, and commits.

## Publishing an image

Update the package version in `Cargo.toml` and refresh `Cargo.lock` if the version changed. Once that commit is on `main`, push a Git tag matching the package version in `vMAJOR.MINOR.PATCH` format. For example, for version `1.0.1` run:

```sh
git tag -a v1.0.1 -m 'Nodeye Agent 1.0.1'
git push origin refs/tags/v1.0.1
```

GitHub Actions uses its built-in `GITHUB_TOKEN` to publish `ghcr.io/denbby25/nodeye-agent` for Linux AMD64 and ARM64. Each successful release publishes its numbered tag, such as `1.0.1`, and updates `latest` to the same image. After the first publish, set the package visibility to **Public** in [GitHub package settings](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility) to enable anonymous pulls.

Agent wire bindings and uptime settings come from the shared `nodeye-monitoring` crate. The canonical contract lives at `proto/nodeye/agent/v1/agent.proto` in that checkout. To develop both crates together, set `paths = ["nodeye-monitoring"]` in their common parent’s `.cargo/config.toml`.
