# OSS Scanner build: compile every workspace member and test target, then run
# the test suite exactly as CI does. Everything needing the network is fetched
# before CARGO_NET_OFFLINE is set.
# Same builder image (digest-pinned) as the project's own Dockerfile; the repo
# pins toolchain 1.100.0 in rust-toolchain.toml (MSRV 1.89).
FROM rust:1.100-slim-trixie@sha256:6f14b2b4b278ec0d50aa1d69541c304ce0f95e0f6268487aa9924af1c2e9aebe

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential ca-certificates git libssl-dev pkg-config python3 \
    && rm -rf /var/lib/apt/lists/*

COPY . /src
WORKDIR /src

ENV CARGO_BUILD_JOBS=4

# The image already ships rustc 1.100.0, the version rust-toolchain.toml pins.
# Select it explicitly so rustup does not go to the network for the file's
# extra rustfmt/clippy components (not needed to build or test).
ENV RUSTUP_TOOLCHAIN=1.100.0-x86_64-unknown-linux-gnu

# Fetch all crates, including the mecmcp git dependencies, while the network
# is still available.
RUN rustc --version && cargo fetch --locked

ENV CARGO_NET_OFFLINE=true

# Build all workspace members and every test target (CI: build + test --workspace --locked).
RUN cargo build --locked --workspace --all-targets --all-features \
 && cargo test --locked --workspace --all-features --no-run

# Run the suite as CI does.
RUN cargo test --locked --workspace
