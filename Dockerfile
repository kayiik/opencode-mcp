# syntax=docker/dockerfile:1
FROM docker.io/library/rust:1.89-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools pkg-config \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add x86_64-unknown-linux-musl
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# Optional Cargo features for prototype image variants (e.g. FEATURES=knock).
# Empty (default) builds the shipped opencode-only surface.
ARG FEATURES=""
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    if [ -n "$FEATURES" ]; then \
      cargo build --release --locked --target x86_64-unknown-linux-musl --features "$FEATURES"; \
    else \
      cargo build --release --locked --target x86_64-unknown-linux-musl; \
    fi \
    && cp target/x86_64-unknown-linux-musl/release/opencode-mcp /opencode-mcp

# Node runtime for the OpenBot peer sidecar (openbot feature): the peer is
# a Node subprocess (NativePeerTransport spawns `node <peer binary>`), so
# the runtime image must carry node + the vendored peer bundle. Node image
# digest matches the openbot-mcp facade's pin.
FROM docker.io/library/node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS node

# Runtime base is distroless/cc (glibc + libstdc++): node and the peer's
# node-datachannel native module are glibc binaries, unlike the static
# Rust binary that previously shipped alone on distroless/static.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /opencode-mcp /usr/local/bin/opencode-mcp
COPY --from=node /usr/local/bin/node /usr/local/bin/node
# Vendored peer runtime (see peer/UPSTREAM for the pinned upstream commit
# and scripts/build-peer-bundle.sh for how this tree is regenerated):
# the bundle plus exactly the node_modules the facade's packager selects
# (node-datachannel, detect-libc, @node-datachannel/linux-x64-gnu).
COPY peer/ /opt/openbot-peer/
USER 24165:24165
ENV OPENCODE_MCP_BIND=0.0.0.0:18765 \
    OPENCODE_MCP_DATA_DIR=/data
EXPOSE 18765
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/opencode-mcp", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/opencode-mcp"]
