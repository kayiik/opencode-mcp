# Server registration & credential provisioning

A registration is only `{name, url, credential_ref, enabled}`. The password
itself lives in a file in the MCP server's secrets directory, named by
`credential_ref`:

```
/run/secrets/opencode-mcp/
  oc0            # plain password file, 0600
  oc8            # or JSON: {"username": "opencode", "password": "..."}
  static-keys.json
  machine-clients.json
```

Provisioning (operator, out of band): copy each OpenCode server's password
from your vault into a `0600` file owned by the service user. The MCP
server never talks to Vaultwarden and needs no vault access. Rotation =
replace the file; the next request uses it (credentials are read per
request, nothing is cached). Removing a registration never touches the
remote server's sessions or data.

Registration validates before saving (unless `validate=false`): URL shape
(http/https, no embedded credentials, no metadata endpoints), credential
file exists, `GET /api/info` succeeds with the credential and reports a
version. A warning is returned if the server also answers unauthenticated
(it may have no password set — OpenCode with no password is fully open).

Seed a fleet at first boot with `OPENCODE_MCP_SEED_SERVERS_FILE`:

```json
[
  {"name": "oc0", "url": "https://oc0.example.dev", "credential_ref": "oc0", "enabled": true},
  {"name": "oc8", "url": "https://oc8.example.dev", "credential_ref": "oc8", "enabled": true}
]
```

Seeds insert only if absent; later admin changes via MCP tools win.

URL normalization: a trailing `/api` is stripped (the V2 API base is
appended internally). Credentials are only ever sent to the registered
origin; redirects are refused rather than followed.
