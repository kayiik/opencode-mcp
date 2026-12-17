use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::util::now_secs;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerRecord {
    pub name: String,
    pub url: String,
    pub credential_ref: Option<String>,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_test: Option<serde_json::Value>,
}

#[derive(Debug, Clone)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PendingAuth {
    pub id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub code_challenge: String,
    pub requested_scopes: Vec<String>,
    pub csrf: String,
    pub upstream_verifier: Option<String>,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct AuthCode {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub subject: String,
    pub scopes: Vec<String>,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct RefreshToken {
    pub client_id: String,
    pub subject: String,
    pub scopes: Vec<String>,
    pub expires_at: i64,
    pub revoked: bool,
}

pub struct Db {
    conn: Mutex<Connection>,
}

impl Db {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS servers(
               name TEXT PRIMARY KEY, url TEXT NOT NULL, credential_ref TEXT,
               enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL,
               updated_at INTEGER NOT NULL, last_test TEXT);
             CREATE TABLE IF NOT EXISTS oauth_clients(
               client_id TEXT PRIMARY KEY, client_name TEXT,
               redirect_uris TEXT NOT NULL, created_at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS pending_auth(
               id TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
               state TEXT, code_challenge TEXT NOT NULL, requested_scopes TEXT NOT NULL,
               csrf TEXT NOT NULL, upstream_verifier TEXT, expires_at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS auth_codes(
               code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
               code_challenge TEXT NOT NULL, subject TEXT NOT NULL, scopes TEXT NOT NULL,
               expires_at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS refresh_tokens(
               token_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, subject TEXT NOT NULL,
               scopes TEXT NOT NULL, expires_at INTEGER NOT NULL,
               revoked INTEGER NOT NULL DEFAULT 0);",
        )?;
        Ok(Db {
            conn: Mutex::new(conn),
        })
    }

    pub fn open_memory() -> anyhow::Result<Self> {
        let db = Db {
            conn: Mutex::new(Connection::open_in_memory()?),
        };
        // Re-run schema creation through a temp path trick: execute directly.
        db.conn.lock().unwrap().execute_batch(
            "CREATE TABLE IF NOT EXISTS servers(
               name TEXT PRIMARY KEY, url TEXT NOT NULL, credential_ref TEXT,
               enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL,
               updated_at INTEGER NOT NULL, last_test TEXT);
             CREATE TABLE IF NOT EXISTS oauth_clients(
               client_id TEXT PRIMARY KEY, client_name TEXT,
               redirect_uris TEXT NOT NULL, created_at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS pending_auth(
               id TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
               state TEXT, code_challenge TEXT NOT NULL, requested_scopes TEXT NOT NULL,
               csrf TEXT NOT NULL, upstream_verifier TEXT, expires_at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS auth_codes(
               code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
               code_challenge TEXT NOT NULL, subject TEXT NOT NULL, scopes TEXT NOT NULL,
               expires_at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS refresh_tokens(
               token_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, subject TEXT NOT NULL,
               scopes TEXT NOT NULL, expires_at INTEGER NOT NULL,
               revoked INTEGER NOT NULL DEFAULT 0);",
        )?;
        Ok(db)
    }

    /// Shared connection for feature-gated modules (knock, muse) that own
    /// their own tables in the same SQLite file.
    #[cfg(any(feature = "knock", feature = "muse"))]
    pub(crate) fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap()
    }

    // ---- servers ----
    pub fn list_servers(&self) -> anyhow::Result<Vec<ServerRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT name,url,credential_ref,enabled,created_at,updated_at,last_test FROM servers ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ServerRecord {
                name: r.get(0)?,
                url: r.get(1)?,
                credential_ref: r.get(2)?,
                enabled: r.get::<_, i64>(3)? != 0,
                created_at: r.get(4)?,
                updated_at: r.get(5)?,
                last_test: r
                    .get::<_, Option<String>>(6)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_server(&self, name: &str) -> anyhow::Result<Option<ServerRecord>> {
        Ok(self.list_servers()?.into_iter().find(|s| s.name == name))
    }

    pub fn upsert_server(
        &self,
        name: &str,
        url: &str,
        credential_ref: Option<&str>,
        enabled: bool,
        only_if_absent: bool,
    ) -> anyhow::Result<bool> {
        let now = now_secs();
        let conn = self.conn.lock().unwrap();
        let sql = if only_if_absent {
            "INSERT OR IGNORE INTO servers(name,url,credential_ref,enabled,created_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,?5)"
        } else {
            "INSERT INTO servers(name,url,credential_ref,enabled,created_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,?5)
             ON CONFLICT(name) DO UPDATE SET url=excluded.url,
               credential_ref=excluded.credential_ref, enabled=excluded.enabled,
               updated_at=excluded.updated_at"
        };
        let n = conn.execute(sql, params![name, url, credential_ref, enabled as i64, now])?;
        Ok(n > 0)
    }

    pub fn remove_server(&self, name: &str) -> anyhow::Result<bool> {
        let conn = self.conn.lock().unwrap();
        Ok(conn.execute("DELETE FROM servers WHERE name=?1", params![name])? > 0)
    }

    pub fn set_last_test(&self, name: &str, result: &serde_json::Value) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE servers SET last_test=?2 WHERE name=?1",
            params![name, result.to_string()],
        )?;
        Ok(())
    }

    // ---- oauth clients ----
    pub fn insert_client(&self, c: &OAuthClient) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO oauth_clients(client_id,client_name,redirect_uris,created_at) VALUES(?1,?2,?3,?4)",
            params![c.client_id, c.client_name, serde_json::to_string(&c.redirect_uris)?, now_secs()],
        )?;
        Ok(())
    }
    pub fn get_client(&self, client_id: &str) -> anyhow::Result<Option<OAuthClient>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT client_id,client_name,redirect_uris FROM oauth_clients WHERE client_id=?1",
                params![client_id],
                |r| {
                    Ok(OAuthClient {
                        client_id: r.get(0)?,
                        client_name: r.get(1)?,
                        redirect_uris: serde_json::from_str(&r.get::<_, String>(2)?)
                            .unwrap_or_default(),
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    // ---- pending auth ----
    pub fn insert_pending(&self, p: &PendingAuth) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO pending_auth(id,client_id,redirect_uri,state,code_challenge,requested_scopes,csrf,upstream_verifier,expires_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                p.id, p.client_id, p.redirect_uri, p.state, p.code_challenge,
                serde_json::to_string(&p.requested_scopes)?, p.csrf, p.upstream_verifier,
                p.expires_at
            ],
        )?;
        Ok(())
    }
    pub fn get_pending(&self, id: &str) -> anyhow::Result<Option<PendingAuth>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT id,client_id,redirect_uri,state,code_challenge,requested_scopes,csrf,upstream_verifier,expires_at FROM pending_auth WHERE id=?1",
                params![id],
                |r| {
                    Ok(PendingAuth {
                        id: r.get(0)?,
                        client_id: r.get(1)?,
                        redirect_uri: r.get(2)?,
                        state: r.get(3)?,
                        code_challenge: r.get(4)?,
                        requested_scopes: serde_json::from_str(&r.get::<_, String>(5)?)
                            .unwrap_or_default(),
                        csrf: r.get(6)?,
                        upstream_verifier: r.get(7)?,
                        expires_at: r.get(8)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }
    pub fn set_pending_verifier(&self, id: &str, verifier: &str) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE pending_auth SET upstream_verifier=?2 WHERE id=?1",
            params![id, verifier],
        )?;
        Ok(())
    }
    pub fn delete_pending(&self, id: &str) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM pending_auth WHERE id=?1", params![id])?;
        Ok(())
    }

    // ---- auth codes / refresh ----
    pub fn insert_code(&self, code_hash: &str, c: &AuthCode) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO auth_codes(code_hash,client_id,redirect_uri,code_challenge,subject,scopes,expires_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                code_hash, c.client_id, c.redirect_uri, c.code_challenge, c.subject,
                serde_json::to_string(&c.scopes)?, c.expires_at
            ],
        )?;
        Ok(())
    }
    /// Atomically consume a code (single use).
    pub fn take_code(&self, code_hash: &str) -> anyhow::Result<Option<AuthCode>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT client_id,redirect_uri,code_challenge,subject,scopes,expires_at FROM auth_codes WHERE code_hash=?1",
                params![code_hash],
                |r| {
                    Ok(AuthCode {
                        client_id: r.get(0)?,
                        redirect_uri: r.get(1)?,
                        code_challenge: r.get(2)?,
                        subject: r.get(3)?,
                        scopes: serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or_default(),
                        expires_at: r.get(5)?,
                    })
                },
            )
            .optional()?;
        if row.is_some() {
            conn.execute(
                "DELETE FROM auth_codes WHERE code_hash=?1",
                params![code_hash],
            )?;
        }
        Ok(row)
    }
    pub fn insert_refresh(&self, token_hash: &str, t: &RefreshToken) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO refresh_tokens(token_hash,client_id,subject,scopes,expires_at,revoked)
             VALUES(?1,?2,?3,?4,?5,0)",
            params![
                token_hash,
                t.client_id,
                t.subject,
                serde_json::to_string(&t.scopes)?,
                t.expires_at
            ],
        )?;
        Ok(())
    }
    pub fn get_refresh(&self, token_hash: &str) -> anyhow::Result<Option<RefreshToken>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT client_id,subject,scopes,expires_at,revoked FROM refresh_tokens WHERE token_hash=?1",
                params![token_hash],
                |r| {
                    Ok(RefreshToken {
                        client_id: r.get(0)?,
                        subject: r.get(1)?,
                        scopes: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
                        expires_at: r.get(3)?,
                        revoked: r.get::<_, i64>(4)? != 0,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }
    pub fn revoke_refresh(&self, token_hash: &str) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE refresh_tokens SET revoked=1 WHERE token_hash=?1",
            params![token_hash],
        )?;
        Ok(())
    }
    pub fn prune_expired(&self) -> anyhow::Result<()> {
        let now = now_secs();
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM pending_auth WHERE expires_at<?1", params![now])?;
        conn.execute("DELETE FROM auth_codes WHERE expires_at<?1", params![now])?;
        conn.execute(
            "DELETE FROM refresh_tokens WHERE expires_at<?1",
            params![now],
        )?;
        Ok(())
    }
}
