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
