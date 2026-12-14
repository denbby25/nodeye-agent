# Contributing to Nodeye Agent

Small fixes and documentation improvements can go straight to a pull request. For a larger change, open a [feature request](https://github.com/denbby25/nodeye-agent/issues/new?template=2-feature-request.yml) first so we can agree on the behavior.

## Run it locally

Use the [pinned Rust toolchain](rust-toolchain.toml). The [installation guide](docs/installation.md) covers local builds with Compose, on native Linux, and on Apple Silicon for GPU monitoring. Run the Cargo checks from the repository root.

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

## Open a pull request

- Describe the change and how you checked it. Link a related issue if there is one.
- Check Linux sampling and Docker behavior on a Linux host or local VM with disposable state. Report the platform you used.
- Keep sampling independent of the connection and preserve the Docker operation journal. For protocol edits, change the shared monitoring crate and use the [local checkout setup](https://github.com/denbby25/nodeye-server/blob/main/docs/development.md#shared-monitoring-library) to test it with the connected service.
- When adding a source or build file, update the Git and Docker allowlists as needed.

Follow the [code of conduct](CODE_OF_CONDUCT.md) and use the [security policy](SECURITY.md) for private vulnerability reports.

## Maintainer releases

Update the version in `Cargo.toml` and refresh `Cargo.lock`. Once the commit is on `main`, push a matching `vMAJOR.MINOR.PATCH` tag. The [container workflow](.github/workflows/container.yml) publishes AMD64 and ARM64 images to GHCR. The versioned tag publishes the numbered image and pushes to `main` publish `latest`.
