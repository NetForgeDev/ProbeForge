//! Namespaced SQLite persistence implementing [`nf_core::PluginStorage`].

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use nf_core::{CoreError, CoreResult, PluginStorage, ScanResult};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS scan_sessions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    plugin_id     TEXT    NOT NULL,
    created_at    INTEGER NOT NULL,
    elapsed_ms    INTEGER NOT NULL,
    total_passed  INTEGER NOT NULL,
    settings_json TEXT    NOT NULL,
    results_json  TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_plugin_time
    ON scan_sessions (plugin_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS hot_targets (
    plugin_id TEXT    NOT NULL,
    target    TEXT    NOT NULL,
    hits      INTEGER NOT NULL DEFAULT 1,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY (plugin_id, target)
);
CREATE INDEX IF NOT EXISTS idx_hot_targets_rank
    ON hot_targets (plugin_id, hits DESC, last_seen DESC);

CREATE TABLE IF NOT EXISTS plugin_kv (
    plugin_id  TEXT    NOT NULL,
    key        TEXT    NOT NULL,
    value_json TEXT    NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (plugin_id, key)
);
"#;

/// Lightweight summary row returned for history lists without loading full result blobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSessionSummary {
    pub id: i64,
    pub plugin_id: String,
    pub created_at: i64,
    pub elapsed_ms: u64,
    pub total_passed: usize,
}

/// Thread-safe SQLite store shared across all ProbeForge plugins with strict `plugin_id` isolation.
#[derive(Clone)]
pub struct SqliteStorage {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteStorage {
    /// Opens (or creates) a SQLite database at `path` and ensures schema tables exist.
    pub fn open(path: &Path) -> CoreResult<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path).map_err(db_err)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(db_err)?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(db_err)?;
        conn.execute_batch(SCHEMA_SQL).map_err(db_err)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Creates an isolated in-memory database (ideal for unit tests).
    pub fn in_memory() -> CoreResult<Self> {
        let conn = Connection::open_in_memory().map_err(db_err)?;
        conn.execute_batch(SCHEMA_SQL).map_err(db_err)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Returns recent scan sessions for a single plugin ordered newest first.
    pub async fn list_sessions(
        &self,
        plugin_id: &str,
        limit: usize,
    ) -> CoreResult<Vec<StoredSessionSummary>> {
        let conn = self.conn.clone();
        let pid = plugin_id.to_string();
        let cap = limit.max(1) as i64;
        tokio::task::spawn_blocking(move || {
            let guard = lock_conn(&conn)?;
            let mut stmt = guard
                .prepare(
                    "SELECT id, plugin_id, created_at, elapsed_ms, total_passed
                     FROM scan_sessions
                     WHERE plugin_id = ?1
                     ORDER BY id DESC
                     LIMIT ?2",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![pid, cap], |row| {
                    Ok(StoredSessionSummary {
                        id: row.get(0)?,
                        plugin_id: row.get(1)?,
                        created_at: row.get(2)?,
                        elapsed_ms: row.get::<_, i64>(3)?.max(0) as u64,
                        total_passed: row.get::<_, i64>(4)?.max(0) as usize,
                    })
                })
                .map_err(db_err)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(db_err)?);
            }
            Ok(out)
        })
        .await
        .map_err(join_err)?
    }

    /// Loads stored results for one session owned by `plugin_id`.
    pub async fn get_session_results(
        &self,
        plugin_id: &str,
        session_id: i64,
    ) -> CoreResult<Option<Vec<ScanResult>>> {
        let conn = self.conn.clone();
        let pid = plugin_id.to_string();
        tokio::task::spawn_blocking(move || {
            let guard = lock_conn(&conn)?;
            let raw: Option<String> = guard
                .query_row(
                    "SELECT results_json FROM scan_sessions WHERE plugin_id = ?1 AND id = ?2",
                    params![pid, session_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(db_err)?;
            match raw {
                Some(json) => {
                    let parsed: Vec<ScanResult> = serde_json::from_str(&json)
                        .map_err(|e| CoreError::Storage(e.to_string()))?;
                    Ok(Some(parsed))
                }
                None => Ok(None),
            }
        })
        .await
        .map_err(join_err)?
    }

    /// Deletes one session owned by `plugin_id`, returning whether a row was removed.
    pub async fn delete_session(&self, plugin_id: &str, session_id: i64) -> CoreResult<bool> {
        let conn = self.conn.clone();
        let pid = plugin_id.to_string();
        tokio::task::spawn_blocking(move || {
            let guard = lock_conn(&conn)?;
            let affected = guard
                .execute(
                    "DELETE FROM scan_sessions WHERE plugin_id = ?1 AND id = ?2",
                    params![pid, session_id],
                )
                .map_err(db_err)?;
            Ok(affected > 0)
        })
        .await
        .map_err(join_err)?
    }

    /// Deletes all saved scan sessions owned by `plugin_id`, returning the removed count.
    pub async fn clear_sessions(&self, plugin_id: &str) -> CoreResult<usize> {
        let conn = self.conn.clone();
        let pid = plugin_id.to_string();
        tokio::task::spawn_blocking(move || {
            let guard = lock_conn(&conn)?;
            let affected = guard
                .execute(
                    "DELETE FROM scan_sessions WHERE plugin_id = ?1",
                    params![pid],
                )
                .map_err(db_err)?;
            Ok(affected)
        })
        .await
        .map_err(join_err)?
    }
}

#[async_trait]
impl PluginStorage for SqliteStorage {
    async fn save_session(
        &self,
        plugin_id: &str,
        settings_json: &str,
        results: &[ScanResult],
        elapsed_ms: u64,
    ) -> CoreResult<i64> {
        let conn = self.conn.clone();
        let pid = plugin_id.to_string();
        let settings = settings_json.to_string();
        let results_json =
            serde_json::to_string(results).map_err(|e| CoreError::Storage(e.to_string()))?;
        let total_passed = results.len() as i64;
        let now = unix_now_secs();
        tokio::task::spawn_blocking(move || {
            let guard = lock_conn(&conn)?;
            guard
                .execute(
                    "INSERT INTO scan_sessions (plugin_id, created_at, elapsed_ms, total_passed, settings_json, results_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![pid, now, elapsed_ms as i64, total_passed, settings, results_json],
                )
                .map_err(db_err)?;
            Ok(guard.last_insert_rowid())
        })
        .await
        .map_err(join_err)?
    }

    async fn load_hot_targets(&self, plugin_id: &str, limit: usize) -> CoreResult<Vec<String>> {
        let conn = self.conn.clone();
        let pid = plugin_id.to_string();
        let cap = limit.max(1) as i64;
        tokio::task::spawn_blocking(move || {
            let guard = lock_conn(&conn)?;
            let mut stmt = guard
                .prepare(
                    "SELECT target FROM hot_targets
                     WHERE plugin_id = ?1
                     ORDER BY hits DESC, last_seen DESC
                     LIMIT ?2",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![pid, cap], |row| row.get::<_, String>(0))
                .map_err(db_err)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(db_err)?);
            }
            Ok(out)
        })
        .await
        .map_err(join_err)?
    }

    async fn record_hot_targets(&self, plugin_id: &str, targets: &[String]) -> CoreResult<()> {
        if targets.is_empty() {
            return Ok(());
        }
        let conn = self.conn.clone();
        let pid = plugin_id.to_string();
        let list = targets.to_vec();
        let now = unix_now_secs();
        tokio::task::spawn_blocking(move || {
            let mut guard = lock_conn(&conn)?;
            let tx = guard.transaction().map_err(db_err)?;
            {
                let mut stmt = tx
                    .prepare(
                        "INSERT INTO hot_targets (plugin_id, target, hits, last_seen)
                         VALUES (?1, ?2, 1, ?3)
                         ON CONFLICT(plugin_id, target) DO UPDATE SET
                             hits = hits + 1,
                             last_seen = excluded.last_seen",
                    )
                    .map_err(db_err)?;
                for target in list {
                    let trimmed = target.trim();
                    if !trimmed.is_empty() {
                        stmt.execute(params![pid, trimmed, now]).map_err(db_err)?;
                    }
                }
            }
            tx.commit().map_err(db_err)?;
            Ok(())
        })
        .await
        .map_err(join_err)?
    }

    async fn save_kv(&self, plugin_id: &str, key: &str, value_json: &str) -> CoreResult<()> {
        let conn = self.conn.clone();
        let pid = plugin_id.to_string();
        let k = key.to_string();
        let v = value_json.to_string();
        let now = unix_now_secs();
        tokio::task::spawn_blocking(move || {
            let guard = lock_conn(&conn)?;
            guard
                .execute(
                    "INSERT INTO plugin_kv (plugin_id, key, value_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(plugin_id, key) DO UPDATE SET
                         value_json = excluded.value_json,
                         updated_at = excluded.updated_at",
                    params![pid, k, v, now],
                )
                .map_err(db_err)?;
            Ok(())
        })
        .await
        .map_err(join_err)?
    }

    async fn load_kv(&self, plugin_id: &str, key: &str) -> CoreResult<Option<String>> {
        let conn = self.conn.clone();
        let pid = plugin_id.to_string();
        let k = key.to_string();
        tokio::task::spawn_blocking(move || {
            let guard = lock_conn(&conn)?;
            guard
                .query_row(
                    "SELECT value_json FROM plugin_kv WHERE plugin_id = ?1 AND key = ?2",
                    params![pid, k],
                    |row| row.get(0),
                )
                .optional()
                .map_err(db_err)
        })
        .await
        .map_err(join_err)?
    }

    async fn load_ranges(&self, dataset_id: &str) -> CoreResult<Option<Vec<String>>> {
        let Some(raw) = self.load_kv("__ranges__", "datasets_v1").await? else {
            return Ok(None);
        };
        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) else {
            return Ok(None);
        };
        let slug = dataset_id.trim().to_ascii_lowercase();
        let Some(items) = parsed
            .get(&slug)
            .and_then(|entry| entry.get("cidrs"))
            .and_then(serde_json::Value::as_array)
        else {
            return Ok(None);
        };
        let cidrs: Vec<String> = items
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        Ok((!cidrs.is_empty()).then_some(cidrs))
    }
}

fn lock_conn(conn: &Arc<Mutex<Connection>>) -> CoreResult<std::sync::MutexGuard<'_, Connection>> {
    conn.lock()
        .map_err(|_| CoreError::Storage("SQLite mutex poisoned".to_string()))
}

fn db_err(err: rusqlite::Error) -> CoreError {
    CoreError::Storage(err.to_string())
}

fn join_err(err: tokio::task::JoinError) -> CoreError {
    CoreError::Storage(format!("storage worker panicked: {err}"))
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nf_core::TargetCandidate;
    use std::net::{IpAddr, Ipv4Addr};

    fn sample_hit() -> ScanResult {
        ScanResult::new(TargetCandidate::new(
            IpAddr::V4(Ipv4Addr::new(104, 16, 33, 3)),
            443,
            "104.16.33.0/24",
        ))
    }

    #[tokio::test]
    async fn isolates_sessions_hot_targets_and_kv_by_plugin_id() -> CoreResult<()> {
        let db = SqliteStorage::in_memory()?;
        let id = db
            .save_session("cloudflare-edge", "{}", &[sample_hit()], 1200)
            .await?;
        assert!(db.list_sessions("warp", 10).await?.is_empty());
        let cf_sessions = db.list_sessions("cloudflare-edge", 10).await?;
        assert_eq!(cf_sessions.len(), 1);
        assert_eq!(cf_sessions[0].id, id);

        let loaded = db.get_session_results("cloudflare-edge", id).await?;
        assert_eq!(loaded.as_ref().map(Vec::len), Some(1));
        assert!(db.get_session_results("warp", id).await?.is_none());

        db.record_hot_targets("cloudflare-edge", &["104.16.33.3".to_string()])
            .await?;
        db.record_hot_targets(
            "cloudflare-edge",
            &["104.16.33.3".to_string(), "103.21.244.25".to_string()],
        )
        .await?;
        let hot = db.load_hot_targets("cloudflare-edge", 5).await?;
        assert_eq!(hot[0], "104.16.33.3");
        assert!(db.load_hot_targets("warp", 5).await?.is_empty());

        db.save_kv("warp", "mtu", "1280").await?;
        assert_eq!(db.load_kv("warp", "mtu").await?.as_deref(), Some("1280"));
        assert!(db.load_kv("cloudflare-edge", "mtu").await?.is_none());

        assert!(db.delete_session("cloudflare-edge", id).await?);
        assert!(db.list_sessions("cloudflare-edge", 10).await?.is_empty());
        Ok(())
    }
}
