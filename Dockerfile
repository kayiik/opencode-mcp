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

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /opencode-mcp /usr/local/bin/opencode-mcp
USER 24165:24165
ENV OPENCODE_MCP_BIND=0.0.0.0:18765 \
    OPENCODE_MCP_DATA_DIR=/data
EXPOSE 18765
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/opencode-mcp", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/opencode-mcp"]
