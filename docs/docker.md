# Docker deployment

```sh
docker build -t opencode-mcp .
docker run --rm -p 127.0.0.1:18765:18765   -v "$PWD/data:/data"   -v "$PWD/secrets:/run/secrets/opencode-mcp:ro"   -e OPENCODE_MCP_BASE_URL=https://oc-mcp.example.com   -e OPENCODE_MCP_SECRETS_DIR=/run/secrets/opencode-mcp   -e OPENCODE_MCP_UPSTREAM_ISSUER=https://auth.example.com/application/o/opencode-mcp/   -e OPENCODE_MCP_UPSTREAM_CLIENT_ID=opencode-mcp   -e OPENCODE_MCP_ALLOWED_HOSTS=oc-mcp.example.com   opencode-mcp
```

The image is a multi-stage build: static musl binary on distroless,
non-root (uid 24165), read-only-filesystem compatible (state only in
`/data`), with a built-in healthcheck (`opencode-mcp healthcheck` probes
for the 401 + `resource_metadata` challenge; no shell/curl in the image).

Terminate TLS at your reverse proxy and forward only the dedicated
hostname to the loopback port. Preserve the `Host` header (the service
enforces an allowlist), strip forwarded headers you do not trust, cap the
request body, and do not log query strings (OAuth codes travel there).
Back up `/data` (SQLite registrations + signing key) consistently;
the secrets directory is recoverable from your vault and should not be
backed up with the state.

Resource use is measured and recorded in the release notes / README of the
deployment stack; the service holds no upstream connections at idle.

## Measured size (2026-12-16, x86_64)

- Release binary (stripped, thin LTO): 12 MB.
- Idle RSS of the release binary serving `/mcp` with auth enabled:
  ~9.5 MiB (`VmRSS` after startup and an unauthenticated probe).
- Container image: 15 MB (15,049,970 bytes, measured in CI
  2026-12-16); `scripts/image.sh` prints it on every PR and probes the
  running container's healthcheck.
