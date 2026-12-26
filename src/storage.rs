use std::{
    fs,
    num::NonZeroUsize,
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::Context as _;
use rusqlite::{
    Connection, OpenFlags, limits::Limit, params, params_from_iter, types::Value as SqlValue,
};
use serde::{Deserialize, Serialize};

use crate::{config::Config, matching, session};

const SCHEMA_VERSION: i32 = 9;

fn variable_limit(conn: &Connection) -> anyhow::Result<usize> {
    Ok(usize::try_from(
        conn.limit(Limit::SQLITE_LIMIT_VARIABLE_NUMBER)?,
    )?)
}

#[derive(Debug, Clone)]
pub struct Storage {
    connections: ConnectionPool,
    retention: StorageRetentionPolicy,
}

/// Idle SQLite connections shared by every clone of a `Storage`.
///
/// Opening a connection per operation is expensive: closing the last connection to a WAL
/// database checkpoints and truncates the WAL, which costs fsyncs on every write.
#[derive(Debug, Clone)]
struct ConnectionPool {
    inner: Arc<ConnectionPoolInner>,
}

#[derive(Debug)]
struct ConnectionPoolInner {
    path: PathBuf,
    idle: Mutex<Vec<Connection>>,
    max_idle: usize,
    last_saves: Mutex<()>,
}

impl ConnectionPool {
    fn new(path: PathBuf) -> Self {
        // SQLite work runs on CPU-bound blocking threads, so keeping more idle connections than
        // CPUs only holds file descriptors and page cache without adding parallelism.
        let max_idle = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        Self {
            inner: Arc::new(ConnectionPoolInner {
                path,
                idle: Mutex::new(Vec::new()),
                max_idle,
                last_saves: Mutex::new(()),
            }),
        }
    }

    fn path(&self) -> &Path {
        &self.inner.path
    }

    fn get(&self) -> anyhow::Result<PooledConnection<'_>> {
        let idle = self
            .inner
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop();
        let conn = match idle {
            Some(conn) => conn,
            None => open_connection(&self.inner.path)?,
        };
        Ok(PooledConnection {
            pool: self,
            conn: Some(conn),
        })
    }
}

struct PooledConnection<'a> {
    pool: &'a ConnectionPool,
    conn: Option<Connection>,
}

impl Deref for PooledConnection<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        self.conn
            .as_ref()
            .expect("pooled connection is present until drop")
    }
}

impl DerefMut for PooledConnection<'_> {
    fn deref_mut(&mut self) -> &mut Connection {
        self.conn
            .as_mut()
            .expect("pooled connection is present until drop")
    }
}

impl Drop for PooledConnection<'_> {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        let mut idle = self
            .pool
            .inner
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if idle.len() < self.pool.inner.max_idle {
            idle.push(conn);
        }
    }
}

#[derive(Debug, Clone)]
pub struct SessionManager {
    base_path: PathBuf,
    retention: StorageRetentionPolicy,
}

#[derive(Debug, Clone, Copy, Default)]
struct StorageRetentionPolicy {
    max_recordings: Option<u64>,
    max_age_ms: Option<i64>,
}

impl StorageRetentionPolicy {
    fn from_config(storage: &crate::config::StorageConfig) -> anyhow::Result<Self> {
        Ok(Self {
            max_recordings: storage.max_recordings,
            max_age_ms: storage.max_age_ms()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionManagerError {
    InvalidName(String),
    AlreadyExists(String),
    NotFound(String),
    Io(String),
    Internal(String),
}

impl std::fmt::Display for SessionManagerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidName(reason) => write!(f, "{reason}"),
            Self::AlreadyExists(name) => write!(f, "session `{name}` already exists"),
            Self::NotFound(name) => write!(f, "session `{name}` was not found"),
            Self::Io(message) | Self::Internal(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for SessionManagerError {}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Recording {
    pub match_key: String,
    pub request_method: String,
    pub request_uri: String,
    pub request_headers: Vec<(String, Vec<u8>)>,
    pub request_body: Vec<u8>,
    pub response_status: u16,
    pub response_headers: Vec<(String, Vec<u8>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_trailers: Vec<(String, Vec<u8>)>,
    pub response_body: Vec<u8>,
    pub created_at_unix_ms: i64,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct ResponseChunk {
    pub chunk_index: u32,
    pub offset_ms: u64,
    /// Exclusive byte offset into Recording::response_body.
    pub end: usize,
}

pub(crate) fn valid_chunk_boundaries(chunks: &[ResponseChunk], len: usize) -> bool {
    chunks.is_empty()
        || (chunks.last().is_some_and(|chunk| chunk.end == len)
            && chunks.windows(2).all(|pair| pair[0].end <= pair[1].end))
}

#[derive(Debug)]
pub(crate) struct FinalRecording {
    pub recording: Recording,
    pub query_norm: String,
    pub chunks: Vec<ResponseChunk>,
}

impl FinalRecording {
    pub fn new(
        recording: Recording,
        chunks: Vec<ResponseChunk>,
        query_norm: Option<String>,
    ) -> Self {
        let query_norm = query_norm.map_or_else(
            || normalized_query_from_request_uri(&recording.request_uri),
            |norm| matching::normalize_stored_query_norm_to_fingerprint(&norm),
        );
        Self {
            recording,
            query_norm,
            chunks,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WebSocketFrameDirection {
    ClientToServer,
    ServerToClient,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WebSocketMessageType {
    Text,
    Binary,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct WebSocketFrame {
    pub frame_index: u32,
    pub offset_ms: u64,
    pub direction: WebSocketFrameDirection,
    pub message_type: WebSocketMessageType,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingSummary {
    pub id: i64,
    pub match_key: String,
    pub request_method: String,
    pub request_uri: String,
    pub response_status: u16,
    pub created_at_unix_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubsetScanLookupResult {
    pub recording: Option<Recording>,
    pub scanned_rows: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRecording {
    pub id: i64,
    pub recording: Recording,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubsetScanLookupResultWithId {
    pub recording: Option<StoredRecording>,
    pub scanned_rows: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordingSearch {
    pub method: Option<String>,
    pub url_contains: Option<String>,
    pub body_contains: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StoredHeaderValue {
    Bytes(Vec<u8>),
    Text(String),
}

impl Recording {
    pub fn now_unix_ms() -> anyhow::Result<i64> {
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system time before unix epoch")?;
        Ok(i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
    }
}

fn deserialize_headers(
    headers_json: &str,
    field_name: &str,
) -> anyhow::Result<Vec<(String, Vec<u8>)>> {
    let parsed: Vec<(String, StoredHeaderValue)> = serde_json::from_str(headers_json)
        .with_context(|| format!("deserialize {field_name} headers"))?;

    Ok(parsed
        .into_iter()
        .map(|(name, value)| {
            let bytes = match value {
                StoredHeaderValue::Bytes(bytes) => bytes,
                StoredHeaderValue::Text(text) => text.into_bytes(),
            };
            (name, bytes)
        })
        .collect())
}

impl Storage {
    pub fn from_config(config: &Config) -> anyhow::Result<Option<Self>> {
        let Some(storage) = config.storage.as_ref() else {
            return Ok(None);
        };
        let session_name = storage
            .active_session
            .as_deref()
            .unwrap_or(session::DEFAULT_SESSION_NAME);
        let db_path = session::resolve_session_db_path(&storage.path, session_name)
            .map_err(|err| anyhow::anyhow!("resolve storage session `{session_name}`: {err}"))?;
        let retention = StorageRetentionPolicy::from_config(storage)?;
        Ok(Some(Self::open_with_retention(db_path, retention)?))
    }

    pub fn open(db_path: PathBuf) -> anyhow::Result<Self> {
        Self::open_with_retention(db_path, StorageRetentionPolicy::default())
    }

    pub fn open_with_max_recordings(
        db_path: PathBuf,
        max_recordings: Option<u64>,
    ) -> anyhow::Result<Self> {
        Self::open_with_retention(
            db_path,
            StorageRetentionPolicy {
                max_recordings,
                max_age_ms: None,
            },
        )
    }

    fn open_with_retention(
        db_path: PathBuf,
        retention: StorageRetentionPolicy,
    ) -> anyhow::Result<Self> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create storage dir {}", parent.display()))?;
        }

        let storage = Self {
            connections: ConnectionPool::new(db_path),
            retention,
        };
        storage.init()?;
        Ok(storage)
    }

    pub fn db_path(&self) -> &Path {
        self.connections.path()
    }

    pub async fn insert_recording(&self, recording: Recording) -> anyhow::Result<i64> {
        self.insert_recording_with_chunks(recording, Vec::new())
            .await
    }

    pub async fn insert_recording_with_chunks(
        &self,
        recording: Recording,
        chunks: Vec<ResponseChunk>,
    ) -> anyhow::Result<i64> {
        self.insert_final(FinalRecording::new(recording, chunks, None), None)
            .await
    }

    /// Waits for other writers without a limit unless `stop_at` is set.
    pub(crate) async fn insert_final(
        &self,
        recording: FinalRecording,
        stop_at: Option<Instant>,
    ) -> anyhow::Result<i64> {
        let connections = self.connections.clone();
        let retention = self.retention;
        tokio::task::spawn_blocking(move || {
            insert_recording_blocking(&connections, recording, retention, stop_at)
        })
        .await
        .context("join insert_recording task")?
    }

    pub async fn insert_websocket_frames(
        &self,
        recording_id: i64,
        frames: Vec<WebSocketFrame>,
    ) -> anyhow::Result<()> {
        if frames.is_empty() {
            return Ok(());
        }

        let connections = self.connections.clone();
        tokio::task::spawn_blocking(move || {
            insert_websocket_frames_blocking(&connections, recording_id, frames)
        })
        .await
        .context("join insert_websocket_frames task")?
    }

    pub async fn get_recording_by_match_key(
        &self,
        match_key: &str,
    ) -> anyhow::Result<Option<Recording>> {
        let result = self.get_recording_with_id_by_match_key(match_key).await?;
        Ok(result.map(|stored| stored.recording))
    }

    pub async fn get_recording_with_id_by_match_key(
        &self,
        match_key: &str,
    ) -> anyhow::Result<Option<StoredRecording>> {
        let connections = self.connections.clone();
        let match_key = match_key.to_owned();
        tokio::task::spawn_blocking(move || {
            get_recording_with_id_by_match_key_blocking(&connections, &match_key)
        })
        .await
        .context("join get_recording_with_id_by_match_key task")?
    }

    pub async fn get_recordings_by_match_key(
        &self,
        match_key: &str,
    ) -> anyhow::Result<Vec<Recording>> {
        let connections = self.connections.clone();
        let match_key = match_key.to_owned();
        tokio::task::spawn_blocking(move || {
            get_recordings_by_match_key_blocking(&connections, &match_key)
        })
        .await
        .context("join get_recordings_by_match_key task")?
    }

    /// Keep a single SQLite read snapshot while streaming recordings in export order.
    pub(crate) fn for_each_recording_blocking(
        &self,
        mut visit: impl FnMut(
            i64,
            Recording,
            String,
            Vec<ResponseChunk>,
            Vec<WebSocketFrame>,
        ) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let conn = self.connections.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, match_key, request_method, request_uri, request_headers_json,
                    request_body, response_status, response_headers_json, response_trailers_json,
                    response_body, created_at_unix_ms, request_query_norm
             FROM recordings ORDER BY id",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id = row.get(0)?;
            visit(
                id,
                deserialize_recording_at(row, 1)?,
                row.get(11)?,
                get_response_chunks_blocking(&conn, id)?,
                get_websocket_frames_blocking(&conn, id)?,
            )?;
        }
        Ok(())
    }

    pub(crate) async fn get_recording_with_query_norm(
        &self,
        recording_id: i64,
    ) -> anyhow::Result<Option<(Recording, String)>> {
        let connections = self.connections.clone();
        tokio::task::spawn_blocking(move || {
            get_recording_by_id_from_conn(&*connections.get()?, recording_id)
        })
        .await
        .context("join get_recording_by_id task")?
    }

    pub async fn get_recording_by_id(
        &self,
        recording_id: i64,
    ) -> anyhow::Result<Option<Recording>> {
        Ok(self
            .get_recording_with_query_norm(recording_id)
            .await?
            .map(|(recording, _)| recording))
    }

    pub async fn get_response_chunks(
        &self,
        recording_id: i64,
    ) -> anyhow::Result<Vec<ResponseChunk>> {
        let connections = self.connections.clone();
        tokio::task::spawn_blocking(move || {
            get_response_chunks_blocking(&*connections.get()?, recording_id)
        })
        .await
        .context("join get_response_chunks task")?
    }

    pub async fn get_websocket_frames(
        &self,
        recording_id: i64,
    ) -> anyhow::Result<Vec<WebSocketFrame>> {
        let connections = self.connections.clone();
        tokio::task::spawn_blocking(move || {
            get_websocket_frames_blocking(&*connections.get()?, recording_id)
        })
        .await
        .context("join get_websocket_frames task")?
    }

    pub async fn get_latest_recording_by_match_key_and_query_subset(
        &self,
        match_key: &str,
        subset_query_normalizations: Vec<String>,
    ) -> anyhow::Result<Option<Recording>> {
        let result = self
            .get_latest_recording_with_id_by_match_key_and_query_subset(
                match_key,
                subset_query_normalizations,
            )
            .await?;
        Ok(result.map(|stored| stored.recording))
    }

    pub async fn get_latest_recording_with_id_by_match_key_and_query_subset(
        &self,
        match_key: &str,
        subset_query_normalizations: Vec<String>,
    ) -> anyhow::Result<Option<StoredRecording>> {
        let connections = self.connections.clone();
        let match_key = match_key.to_owned();
        tokio::task::spawn_blocking(move || {
            get_latest_recording_with_id_by_match_key_and_query_subset_blocking(
                &connections,
                &match_key,
                &subset_query_normalizations,
            )
        })
        .await
        .context("join get_latest_recording_with_id_by_match_key_and_query_subset task")?
    }

    pub async fn get_latest_recording_by_match_key_and_query_subset_scan(
        &self,
        match_key: &str,
        request_query: Option<&str>,
    ) -> anyhow::Result<Option<Recording>> {
        let result = self
            .get_latest_recording_by_match_key_and_query_subset_scan_with_stats(
                match_key,
                request_query,
            )
            .await?;
        Ok(result.recording)
    }

    pub async fn get_latest_recording_by_match_key_and_query_subset_scan_with_stats(
        &self,
        match_key: &str,
        request_query: Option<&str>,
    ) -> anyhow::Result<SubsetScanLookupResult> {
        let result = self
            .get_latest_recording_with_id_by_match_key_and_query_subset_scan_with_stats(
                match_key,
                request_query,
            )
            .await?;
        Ok(SubsetScanLookupResult {
            recording: result.recording.map(|stored| stored.recording),
            scanned_rows: result.scanned_rows,
        })
    }

    pub async fn get_latest_recording_with_id_by_match_key_and_query_subset_scan_with_stats(
        &self,
        match_key: &str,
        request_query: Option<&str>,
    ) -> anyhow::Result<SubsetScanLookupResultWithId> {
        let connections = self.connections.clone();
        let match_key = match_key.to_owned();
        let request_query = request_query.map(str::to_owned);
        tokio::task::spawn_blocking(move || {
            get_latest_recording_with_id_by_match_key_and_query_subset_scan_with_stats_blocking(
                &connections,
                &match_key,
                request_query.as_deref(),
            )
        })
        .await
        .context(
            "join get_latest_recording_with_id_by_match_key_and_query_subset_scan_with_stats task",
        )?
    }

    pub async fn list_recordings(
        &self,
        offset: usize,
        limit: impl Into<Option<usize>>,
    ) -> anyhow::Result<Vec<RecordingSummary>> {
        let limit = limit.into();
        if limit == Some(0) {
            return Ok(Vec::new());
        }

        let (offset, limit) = validate_pagination(offset, limit)?;
        let connections = self.connections.clone();
        tokio::task::spawn_blocking(move || list_recordings_blocking(&connections, offset, limit))
            .await
            .context("join list_recordings task")?
    }

    pub async fn search_recordings(
        &self,
        search: RecordingSearch,
        offset: usize,
        limit: impl Into<Option<usize>>,
    ) -> anyhow::Result<Vec<RecordingSummary>> {
        let limit = limit.into();
        if limit == Some(0) {
            return Ok(Vec::new());
        }

        let (offset, limit) = validate_pagination(offset, limit)?;
        let connections = self.connections.clone();
        tokio::task::spawn_blocking(move || {
            search_recordings_blocking(&connections, &search, offset, limit)
        })
        .await
        .context("join search_recordings task")?
    }

    pub async fn delete_recording(&self, id: i64) -> anyhow::Result<bool> {
        let connections = self.connections.clone();
        tokio::task::spawn_blocking(move || delete_recording_blocking(&connections, id))
            .await
            .context("join delete_recording task")?
    }

    pub async fn count_recordings(&self) -> anyhow::Result<u64> {
        let connections = self.connections.clone();
        tokio::task::spawn_blocking(move || count_recordings_blocking(&connections))
            .await
            .context("join count_recordings task")?
    }

    pub async fn prune_retention(&self) -> anyhow::Result<u64> {
        let connections = self.connections.clone();
        let retention = self.retention;
        tokio::task::spawn_blocking(move || prune_retention_blocking(&connections, retention))
            .await
            .context("join prune_retention task")?
    }

    fn init(&self) -> anyhow::Result<()> {
        let mut conn = self.connections.get()?;
        migrate(&mut conn)?;
        Ok(())
    }
}

impl SessionManager {
    pub fn from_config(config: &Config) -> anyhow::Result<Option<Self>> {
        let Some(storage) = config.storage.as_ref() else {
            return Ok(None);
        };

        fs::create_dir_all(&storage.path)
            .with_context(|| format!("create sessions dir {}", storage.path.display()))?;

        let retention = StorageRetentionPolicy::from_config(storage)?;
        Ok(Some(Self::new_with_retention(
            storage.path.clone(),
            retention,
        )))
    }

    pub fn new(base_path: PathBuf) -> Self {
        Self::new_with_retention(base_path, StorageRetentionPolicy::default())
    }

    fn new_with_retention(base_path: PathBuf, retention: StorageRetentionPolicy) -> Self {
        Self {
            base_path,
            retention,
        }
    }

    pub fn base_path(&self) -> &Path {
        &self.base_path
    }

    pub async fn list_sessions(&self) -> Result<Vec<String>, SessionManagerError> {
        let base_path = self.base_path.clone();
        tokio::task::spawn_blocking(move || list_sessions_blocking(&base_path))
            .await
            .map_err(|err| {
                SessionManagerError::Internal(format!("join list sessions task failed: {err}"))
            })?
    }

    pub async fn create_session(&self, name: &str) -> Result<(), SessionManagerError> {
        let base_path = self.base_path.clone();
        let name = name.to_owned();
        tokio::task::spawn_blocking(move || create_session_blocking(&base_path, &name))
            .await
            .map_err(|err| {
                SessionManagerError::Internal(format!("join create session task failed: {err}"))
            })?
    }

    pub async fn delete_session(&self, name: &str) -> Result<(), SessionManagerError> {
        let base_path = self.base_path.clone();
        let name = name.to_owned();
        tokio::task::spawn_blocking(move || delete_session_blocking(&base_path, &name))
            .await
            .map_err(|err| {
                SessionManagerError::Internal(format!("join delete session task failed: {err}"))
            })?
    }

    pub async fn open_session_storage(&self, name: &str) -> Result<Storage, SessionManagerError> {
        let base_path = self.base_path.clone();
        let name = name.to_owned();
        let retention = self.retention;
        tokio::task::spawn_blocking(move || {
            open_session_storage_blocking(&base_path, &name, retention)
        })
        .await
        .map_err(|err| {
            SessionManagerError::Internal(format!("join open session storage task failed: {err}"))
        })?
    }
}

fn open_connection(path: &Path) -> anyhow::Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let mut conn = Connection::open_with_flags(path, flags)
        .with_context(|| format!("open sqlite {}", path.display()))?;

    // Replace rusqlite's default five-second timeout before any locking PRAGMA.
    conn.busy_handler(Some(|_| {
        std::thread::sleep(std::time::Duration::from_millis(1));
        true
    }))
    .context("install SQLite busy handler")?;
    conn.pragma_update(None, "journal_mode", "WAL")
        .context("set PRAGMA journal_mode=WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")
        .context("set PRAGMA synchronous=NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")
        .context("set PRAGMA foreign_keys=ON")?;

    Ok(conn)
}

fn migrate(conn: &mut Connection) -> anyhow::Result<()> {
    let user_version: i32 = conn
        .pragma_query_one(None, "user_version")
        .context("read PRAGMA user_version")?;

    match user_version {
        0 => {
            conn.execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS recordings (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  match_key TEXT NOT NULL,
                  request_method TEXT NOT NULL,
                  request_uri TEXT NOT NULL,
                  request_query_norm TEXT NOT NULL DEFAULT '',
                  request_query_param_count INTEGER NOT NULL DEFAULT 0,
                  request_headers_json TEXT NOT NULL,
                  request_body BLOB NOT NULL,
                  response_status INTEGER NOT NULL,
                  response_headers_json TEXT NOT NULL,
                  response_trailers_json TEXT NOT NULL DEFAULT '[]',
                  response_body BLOB NOT NULL,
                  created_at_unix_ms INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS recordings_match_key_idx ON recordings(match_key);
                CREATE INDEX IF NOT EXISTS recordings_match_key_query_norm_idx
                  ON recordings(match_key, request_query_norm, id DESC);
                CREATE INDEX IF NOT EXISTS recordings_match_key_query_param_count_idx
                  ON recordings(match_key, request_query_param_count, id DESC);

                CREATE TABLE IF NOT EXISTS recording_response_chunks (
                  recording_id INTEGER NOT NULL,
                  chunk_index INTEGER NOT NULL,
                  offset_ms INTEGER NOT NULL,
                  end_offset INTEGER NOT NULL,
                  PRIMARY KEY (recording_id, chunk_index),
                  FOREIGN KEY (recording_id) REFERENCES recordings(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS recording_websocket_frames (
                  recording_id INTEGER NOT NULL,
                  frame_index INTEGER NOT NULL,
                  direction TEXT NOT NULL CHECK(direction IN ('client-to-server', 'server-to-client')),
                  message_type TEXT NOT NULL CHECK(message_type IN ('text', 'binary')),
                  offset_ms INTEGER NOT NULL,
                  payload BLOB NOT NULL,
                  PRIMARY KEY (recording_id, frame_index),
                  FOREIGN KEY (recording_id) REFERENCES recordings(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS recording_websocket_frames_replay_idx
                  ON recording_websocket_frames(recording_id, frame_index);

                CREATE TABLE IF NOT EXISTS recording_query_param_index (
                  recording_id INTEGER NOT NULL,
                  match_key TEXT NOT NULL,
                  request_query_param_count INTEGER NOT NULL,
                  query_param_fingerprint TEXT NOT NULL,
                  FOREIGN KEY (recording_id) REFERENCES recordings(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS recording_query_param_index_lookup_idx
                  ON recording_query_param_index(
                    match_key,
                    query_param_fingerprint,
                    request_query_param_count,
                    recording_id DESC
                  );
                CREATE INDEX IF NOT EXISTS recording_query_param_index_recording_id_idx
                  ON recording_query_param_index(recording_id);
                "#,
            )
            .context("create sqlite schema v9")?;

            conn.pragma_update(None, "user_version", SCHEMA_VERSION)
                .context("set PRAGMA user_version=9")?;
            Ok(())
        }
        1..=8 => {
            if user_version == 1 {
                migrate_v1_to_v2(conn)?;
            }
            if user_version <= 2 {
                migrate_v2_to_v3(conn)?;
            }
            if user_version <= 3 {
                migrate_v3_to_v4(conn)?;
            }
            if user_version <= 4 {
                migrate_v4_to_v5(conn)?;
            }
            if user_version <= 5 {
                migrate_v5_to_v6(conn)?;
            }
            if user_version <= 6 {
                migrate_v6_to_v7(conn)?;
            }
            if user_version <= 7 {
                migrate_v7_to_v8(conn)?;
            }
            migrate_v8_to_v9(conn)
        }
        SCHEMA_VERSION => Ok(()),
        _ => anyhow::bail!(
            "unsupported recordings.db schema version {user_version} (expected {SCHEMA_VERSION})"
        ),
    }
}

fn migrate_v1_to_v2(conn: &mut Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        r#"
        ALTER TABLE recordings
          ADD COLUMN request_query_norm TEXT NOT NULL DEFAULT '';

        CREATE INDEX IF NOT EXISTS recordings_match_key_query_norm_idx
          ON recordings(match_key, request_query_norm, id DESC);
        "#,
    )
    .context("migrate sqlite schema v1 -> v2")?;

    backfill_request_query_norm(conn)?;

    conn.pragma_update(None, "user_version", 2)
        .context("set PRAGMA user_version=2")?;
    Ok(())
}

fn migrate_v2_to_v3(conn: &mut Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS recording_response_chunks (
          recording_id INTEGER NOT NULL,
          chunk_index INTEGER NOT NULL,
          offset_ms INTEGER NOT NULL,
          chunk_body BLOB NOT NULL,
          PRIMARY KEY (recording_id, chunk_index),
          FOREIGN KEY (recording_id) REFERENCES recordings(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS recording_response_chunks_replay_idx
          ON recording_response_chunks(recording_id, chunk_index);
        "#,
    )
    .context("migrate sqlite schema v2 -> v3")?;

    conn.pragma_update(None, "user_version", 3)
        .context("set PRAGMA user_version=3")?;
    Ok(())
}

fn migrate_v3_to_v4(conn: &mut Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS recording_websocket_frames (
          recording_id INTEGER NOT NULL,
          frame_index INTEGER NOT NULL,
          direction TEXT NOT NULL CHECK(direction IN ('client-to-server', 'server-to-client')),
          message_type TEXT NOT NULL CHECK(message_type IN ('text', 'binary')),
          offset_ms INTEGER NOT NULL,
          payload BLOB NOT NULL,
          PRIMARY KEY (recording_id, frame_index),
          FOREIGN KEY (recording_id) REFERENCES recordings(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS recording_websocket_frames_replay_idx
          ON recording_websocket_frames(recording_id, frame_index);
        "#,
    )
    .context("migrate sqlite schema v3 -> v4")?;

    conn.pragma_update(None, "user_version", 4)
        .context("set PRAGMA user_version=4")?;
    Ok(())
}

fn migrate_v4_to_v5(conn: &mut Connection) -> anyhow::Result<()> {
    backfill_request_query_norm_fingerprints(conn)?;

    conn.pragma_update(None, "user_version", 5)
        .context("set PRAGMA user_version=5")?;
    Ok(())
}

fn migrate_v5_to_v6(conn: &mut Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        r#"
        ALTER TABLE recordings
          ADD COLUMN request_query_param_count INTEGER NOT NULL DEFAULT 0;

        CREATE INDEX IF NOT EXISTS recordings_match_key_query_param_count_idx
          ON recordings(match_key, request_query_param_count, id DESC);
        "#,
    )
    .context("migrate sqlite schema v5 -> v6")?;

    backfill_request_query_param_counts(conn)?;

    conn.pragma_update(None, "user_version", 6)
        .context("set PRAGMA user_version=6")?;
    Ok(())
}

fn migrate_v6_to_v7(conn: &mut Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS recording_query_param_index (
          recording_id INTEGER NOT NULL,
          match_key TEXT NOT NULL,
          request_query_param_count INTEGER NOT NULL,
          query_param_fingerprint TEXT NOT NULL,
          FOREIGN KEY (recording_id) REFERENCES recordings(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS recording_query_param_index_lookup_idx
          ON recording_query_param_index(
            match_key,
            query_param_fingerprint,
            request_query_param_count,
            recording_id DESC
          );
        CREATE INDEX IF NOT EXISTS recording_query_param_index_recording_id_idx
          ON recording_query_param_index(recording_id);
        "#,
    )
    .context("migrate sqlite schema v6 -> v7")?;

    backfill_recording_query_param_index(conn)?;

    conn.pragma_update(None, "user_version", 7)
        .context("set PRAGMA user_version=7")?;
    Ok(())
}

fn migrate_v7_to_v8(conn: &mut Connection) -> anyhow::Result<()> {
    let tx = conn.transaction()?;
    tx.execute_batch(
        "ALTER TABLE recordings ADD COLUMN response_trailers_json TEXT NOT NULL DEFAULT '[]';",
    )
    .context("migrate sqlite schema v7 -> v8")?;
    tx.pragma_update(None, "user_version", 8)
        .context("set PRAGMA user_version=8")?;
    tx.commit().context("commit sqlite schema v8")
}

fn migrate_v8_to_v9(conn: &mut Connection) -> anyhow::Result<()> {
    conn.pragma_update(None, "secure_delete", true)?;
    let tx = conn.transaction()?;
    tx.execute_batch(
        "ALTER TABLE recording_response_chunks RENAME TO legacy_chunks;
         CREATE TABLE recording_response_chunks (
            recording_id INTEGER NOT NULL REFERENCES recordings(id) ON DELETE CASCADE,
            chunk_index INTEGER NOT NULL,
            offset_ms INTEGER NOT NULL,
            end_offset INTEGER NOT NULL,
            PRIMARY KEY (recording_id, chunk_index)
         );",
    )?;
    {
        // Old chunks can contain pre-transform data. Keep timing only for an exact match.
        let mut recordings = tx.prepare(
            "SELECT id, response_body FROM recordings WHERE id IN (SELECT recording_id FROM legacy_chunks)"
        )?;
        let mut legacy = tx.prepare(
            "SELECT chunk_index, offset_ms, chunk_body FROM legacy_chunks WHERE recording_id = ?1 ORDER BY chunk_index"
        )?;
        let mut rows = recordings.query([])?;
        while let Some(row) = rows.next()? {
            let id = row.get(0)?;
            let body = row.get_ref(1)?.as_blob()?;
            let mut chunks = Vec::new();
            let mut end = 0;
            let mut old = legacy.query([id])?;
            while let Some(chunk) = old.next()? {
                let bytes = chunk.get_ref(2)?.as_blob()?;
                if !body[end..].starts_with(bytes) {
                    chunks.clear();
                    break;
                }
                end += bytes.len();
                chunks.push(ResponseChunk {
                    chunk_index: chunk.get(0)?,
                    offset_ms: u64::try_from(chunk.get::<_, i64>(1)?)?,
                    end,
                });
            }
            if end == body.len() {
                insert_response_chunks_blocking(&tx, id, chunks)?;
            }
        }
    }
    tx.execute_batch("DROP TABLE legacy_chunks;")?;
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.commit().context("commit sqlite schema v9")
}

fn invalid_session_name(err: session::SessionNameError) -> SessionManagerError {
    SessionManagerError::InvalidName(err.to_string())
}

fn list_sessions_blocking(base_path: &Path) -> Result<Vec<String>, SessionManagerError> {
    if !base_path.exists() {
        return Ok(Vec::new());
    }

    let mut sessions = Vec::new();
    let entries = fs::read_dir(base_path).map_err(|err| {
        SessionManagerError::Io(format!("read sessions dir {}: {err}", base_path.display()))
    })?;

    for entry_result in entries {
        let entry = entry_result.map_err(|err| {
            SessionManagerError::Io(format!(
                "iterate sessions dir {}: {err}",
                base_path.display()
            ))
        })?;

        let file_type = entry.file_type().map_err(|err| {
            SessionManagerError::Io(format!(
                "read file type for session entry {}: {err}",
                entry.path().display()
            ))
        })?;

        if !file_type.is_dir() {
            continue;
        }

        let name = entry.file_name().to_string_lossy().into_owned();
        if session::validate_session_name(&name).is_err() {
            continue;
        }

        let db_path =
            session::resolve_session_db_path(base_path, &name).map_err(invalid_session_name)?;
        if !db_path.exists() {
            continue;
        }
        sessions.push(name);
    }

    sessions.sort();
    Ok(sessions)
}

fn create_session_blocking(base_path: &Path, name: &str) -> Result<(), SessionManagerError> {
    let session_dir =
        session::resolve_session_dir(base_path, name).map_err(invalid_session_name)?;
    let db_path =
        session::resolve_session_db_path(base_path, name).map_err(invalid_session_name)?;

    fs::create_dir_all(base_path).map_err(|err| {
        SessionManagerError::Io(format!(
            "create sessions dir {}: {err}",
            base_path.display()
        ))
    })?;

    match fs::create_dir(&session_dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(SessionManagerError::AlreadyExists(name.to_owned()));
        }
        Err(err) => {
            return Err(SessionManagerError::Io(format!(
                "create session dir {}: {err}",
                session_dir.display()
            )));
        }
    }

    Storage::open(db_path).map_err(|err| {
        SessionManagerError::Internal(format!("initialize session `{name}`: {err}"))
    })?;
    Ok(())
}

fn delete_session_blocking(base_path: &Path, name: &str) -> Result<(), SessionManagerError> {
    let session_dir =
        session::resolve_session_dir(base_path, name).map_err(invalid_session_name)?;
    if !session_dir.exists() {
        return Err(SessionManagerError::NotFound(name.to_owned()));
    }

    fs::remove_dir_all(&session_dir).map_err(|err| {
        SessionManagerError::Io(format!(
            "delete session dir {}: {err}",
            session_dir.display()
        ))
    })?;
    Ok(())
}

fn open_session_storage_blocking(
    base_path: &Path,
    name: &str,
    retention: StorageRetentionPolicy,
) -> Result<Storage, SessionManagerError> {
    let session_dir =
        session::resolve_session_dir(base_path, name).map_err(invalid_session_name)?;
    let db_path =
        session::resolve_session_db_path(base_path, name).map_err(invalid_session_name)?;

    if !session_dir.is_dir() || !db_path.exists() {
        return Err(SessionManagerError::NotFound(name.to_owned()));
    }

    Storage::open_with_retention(db_path, retention)
        .map_err(|err| SessionManagerError::Internal(format!("open session `{name}`: {err}")))
}

fn backfill_request_query_norm(conn: &Connection) -> anyhow::Result<()> {
    let mut stmt = conn
        .prepare(
            r#"
            SELECT id, request_uri
            FROM recordings
            "#,
        )
        .context("prepare select recordings for request_query_norm backfill")?;

    let mut rows = stmt
        .query([])
        .context("query recordings for request_query_norm backfill")?;

    let mut updates = Vec::new();
    while let Some(row) = rows
        .next()
        .context("iterate recordings for request_query_norm backfill")?
    {
        let id = row
            .get::<_, i64>(0)
            .context("deserialize id for backfill")?;
        let request_uri = row
            .get::<_, String>(1)
            .context("deserialize request_uri for backfill")?;
        updates.push((id, normalized_query_from_request_uri(&request_uri)));
    }
    drop(rows);
    drop(stmt);

    for (id, query_norm) in updates {
        conn.execute(
            "UPDATE recordings SET request_query_norm = ?1 WHERE id = ?2",
            params![query_norm, id],
        )
        .with_context(|| format!("backfill request_query_norm for recording id {id}"))?;
    }
    Ok(())
}

fn backfill_request_query_norm_fingerprints(conn: &Connection) -> anyhow::Result<()> {
    let mut stmt = conn
        .prepare(
            r#"
            SELECT id, request_query_norm
            FROM recordings
            "#,
        )
        .context("prepare select recordings for request_query_norm fingerprint migration")?;
    let mut rows = stmt
        .query([])
        .context("query recordings for request_query_norm fingerprint migration")?;

    let mut updates = Vec::new();
    while let Some(row) = rows
        .next()
        .context("iterate recordings for request_query_norm fingerprint migration")?
    {
        let id = row
            .get::<_, i64>(0)
            .context("deserialize id for request_query_norm fingerprint migration")?;
        let request_query_norm = row
            .get::<_, String>(1)
            .context("deserialize request_query_norm for fingerprint migration")?;
        let fingerprinted_query_norm =
            matching::normalize_stored_query_norm_to_fingerprint(&request_query_norm);
        if fingerprinted_query_norm != request_query_norm {
            updates.push((id, fingerprinted_query_norm));
        }
    }
    drop(rows);
    drop(stmt);

    for (id, query_norm) in updates {
        conn.execute(
            "UPDATE recordings SET request_query_norm = ?1 WHERE id = ?2",
            params![query_norm, id],
        )
        .with_context(|| {
            format!("migrate request_query_norm fingerprint representation for recording id {id}")
        })?;
    }

    Ok(())
}

fn backfill_request_query_param_counts(conn: &Connection) -> anyhow::Result<()> {
    let mut stmt = conn
        .prepare(
            r#"
            SELECT id, request_query_norm, request_query_param_count
            FROM recordings
            "#,
        )
        .context("prepare select recordings for request_query_param_count backfill")?;
    let mut rows = stmt
        .query([])
        .context("query recordings for request_query_param_count backfill")?;

    let mut updates = Vec::new();
    while let Some(row) = rows
        .next()
        .context("iterate recordings for request_query_param_count backfill")?
    {
        let id = row
            .get::<_, i64>(0)
            .context("deserialize id for request_query_param_count backfill")?;
        let request_query_norm = row
            .get::<_, String>(1)
            .context("deserialize request_query_norm for request_query_param_count backfill")?;
        let request_query_param_count = row
            .get::<_, i64>(2)
            .context("deserialize request_query_param_count for backfill")?;
        let expected_query_param_count =
            i64::try_from(matching::stored_query_norm_param_count(&request_query_norm))
                .context("request_query_param_count exceeds sqlite integer range")?;
        if request_query_param_count != expected_query_param_count {
            updates.push((id, expected_query_param_count));
        }
    }
    drop(rows);
    drop(stmt);

    for (id, request_query_param_count) in updates {
        conn.execute(
            "UPDATE recordings SET request_query_param_count = ?1 WHERE id = ?2",
            params![request_query_param_count, id],
        )
        .with_context(|| format!("backfill request_query_param_count for recording id {id}"))?;
    }

    Ok(())
}

fn backfill_recording_query_param_index(conn: &Connection) -> anyhow::Result<()> {
    conn.execute("DELETE FROM recording_query_param_index", [])
        .context("clear recording_query_param_index before backfill")?;

    let mut select_stmt = conn
        .prepare(
            r#"
            SELECT id, match_key, request_query_norm, request_query_param_count
            FROM recordings
            "#,
        )
        .context("prepare select recordings for query-param index backfill")?;
    let mut rows = select_stmt
        .query([])
        .context("query recordings for query-param index backfill")?;

    let mut insert_stmt = conn
        .prepare(
            r#"
            INSERT INTO recording_query_param_index (
              recording_id,
              match_key,
              request_query_param_count,
              query_param_fingerprint
            ) VALUES (?1, ?2, ?3, ?4)
            "#,
        )
        .context("prepare insert query-param index backfill row")?;

    while let Some(row) = rows
        .next()
        .context("iterate recordings for query-param index backfill")?
    {
        let recording_id = row
            .get::<_, i64>(0)
            .context("deserialize recording id for query-param index backfill")?;
        let match_key = row
            .get::<_, String>(1)
            .context("deserialize match_key for query-param index backfill")?;
        let request_query_norm = row
            .get::<_, String>(2)
            .context("deserialize request_query_norm for query-param index backfill")?;
        let request_query_param_count = row
            .get::<_, i64>(3)
            .context("deserialize request_query_param_count for query-param index backfill")?;

        for fingerprint in matching::stored_query_norm_fingerprints(&request_query_norm) {
            insert_stmt
                .execute(params![
                    recording_id,
                    match_key,
                    request_query_param_count,
                    fingerprint
                ])
                .with_context(|| {
                    format!("insert query-param index row for recording id {recording_id}")
                })?;
        }
    }

    Ok(())
}

fn insert_recording_query_param_index_rows(
    conn: &Connection,
    recording_id: i64,
    match_key: &str,
    request_query_norm: &str,
    request_query_param_count: i64,
) -> anyhow::Result<()> {
    let mut insert_stmt = conn
        .prepare(
            r#"
            INSERT INTO recording_query_param_index (
              recording_id,
              match_key,
              request_query_param_count,
              query_param_fingerprint
            ) VALUES (?1, ?2, ?3, ?4)
            "#,
        )
        .context("prepare insert query-param index row")?;

    for fingerprint in matching::stored_query_norm_fingerprints(request_query_norm) {
        insert_stmt
            .execute(params![
                recording_id,
                match_key,
                request_query_param_count,
                fingerprint
            ])
            .with_context(|| {
                format!("insert query-param index row for recording id {recording_id}")
            })?;
    }

    Ok(())
}

fn insert_recording_blocking(
    connections: &ConnectionPool,
    finalized: FinalRecording,
    retention: StorageRetentionPolicy,
    stop_at: Option<Instant>,
) -> anyhow::Result<i64> {
    let FinalRecording {
        recording,
        query_norm: request_query_norm,
        mut chunks,
    } = finalized;
    chunks.sort_unstable_by_key(|chunk| chunk.chunk_index);
    anyhow::ensure!(
        valid_chunk_boundaries(&chunks, recording.response_body.len()),
        "invalid response chunk boundaries"
    );
    let mut conn = connections.get()?;
    // These saves take turns, so that only a lock of another process can use up the time.
    let _turn = match stop_at {
        Some(stop_at) => {
            let turn = connections.inner.last_saves.lock();
            conn.busy_timeout(stop_at.saturating_duration_since(Instant::now()))
                .context("limit the wait for other writers")?;
            Some(turn.unwrap_or_else(PoisonError::into_inner))
        }
        None => None,
    };
    let match_key = &recording.match_key;
    let request_query_param_count =
        i64::try_from(matching::stored_query_norm_param_count(&request_query_norm))
            .context("request_query_param_count exceeds sqlite integer range")?;
    let request_headers_json =
        serde_json::to_string(&recording.request_headers).context("serialize request headers")?;
    let response_headers_json =
        serde_json::to_string(&recording.response_headers).context("serialize response headers")?;
    let response_trailers_json = serde_json::to_string(&recording.response_trailers)
        .context("serialize response trailers")?;

    let tx = conn
        .transaction()
        .context("open recording insert transaction")?;

    tx.execute(
        r#"
        INSERT INTO recordings (
          match_key,
          request_method,
          request_uri,
          request_query_norm,
          request_query_param_count,
          request_headers_json,
          request_body,
          response_status,
          response_headers_json,
          response_trailers_json,
          response_body,
          created_at_unix_ms
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
        "#,
        params![
            recording.match_key,
            recording.request_method,
            recording.request_uri,
            request_query_norm,
            request_query_param_count,
            request_headers_json,
            recording.request_body,
            i64::from(recording.response_status),
            response_headers_json,
            response_trailers_json,
            recording.response_body,
            recording.created_at_unix_ms,
        ],
    )
    .context("insert recording")?;

    let recording_id = tx.last_insert_rowid();
    insert_recording_query_param_index_rows(
        &tx,
        recording_id,
        match_key,
        &request_query_norm,
        request_query_param_count,
    )?;
    insert_response_chunks_blocking(&tx, recording_id, chunks)?;
    let _ = enforce_retention_policy(&tx, retention)?;
    tx.commit().context("commit recording insert transaction")?;

    Ok(recording_id)
}

fn enforce_retention_policy(
    tx: &rusqlite::Transaction<'_>,
    retention: StorageRetentionPolicy,
) -> anyhow::Result<u64> {
    let mut deleted = 0_u64;
    if let Some(max_recordings) = retention.max_recordings {
        deleted = deleted.saturating_add(enforce_max_recordings(tx, max_recordings)?);
    }
    if let Some(max_age_ms) = retention.max_age_ms {
        deleted = deleted.saturating_add(enforce_max_age(tx, max_age_ms)?);
    }
    Ok(deleted)
}

fn enforce_max_recordings(
    tx: &rusqlite::Transaction<'_>,
    max_recordings: u64,
) -> anyhow::Result<u64> {
    let keep = i64::try_from(max_recordings)
        .context("`storage.max_recordings` exceeds sqlite integer range")?;
    let deleted = tx
        .execute(
            r#"
        DELETE FROM recordings
        WHERE id IN (
          SELECT id
          FROM recordings
          ORDER BY id DESC
          LIMIT -1 OFFSET ?1
        )
        "#,
            params![keep],
        )
        .context("enforce `storage.max_recordings` retention policy")?;
    u64::try_from(deleted).context("convert max_recordings retention delete count")
}

fn enforce_max_age(tx: &rusqlite::Transaction<'_>, max_age_ms: i64) -> anyhow::Result<u64> {
    let now_unix_ms = Recording::now_unix_ms()?;
    let cutoff_unix_ms = now_unix_ms.saturating_sub(max_age_ms);
    let deleted = tx
        .execute(
            r#"
        DELETE FROM recordings
        WHERE created_at_unix_ms < ?1
        "#,
            params![cutoff_unix_ms],
        )
        .context("enforce `storage.max_age_*` retention policy")?;
    u64::try_from(deleted).context("convert max_age retention delete count")
}

fn prune_retention_blocking(
    connections: &ConnectionPool,
    retention: StorageRetentionPolicy,
) -> anyhow::Result<u64> {
    let mut conn = connections.get()?;
    let tx = conn
        .transaction()
        .context("open retention prune transaction")?;
    let deleted = enforce_retention_policy(&tx, retention)?;
    tx.commit().context("commit retention prune transaction")?;
    Ok(deleted)
}

fn insert_response_chunks_blocking(
    tx: &rusqlite::Transaction<'_>,
    recording_id: i64,
    chunks: Vec<ResponseChunk>,
) -> anyhow::Result<()> {
    if chunks.is_empty() {
        return Ok(());
    }
    let mut stmt = tx
        .prepare(
            r#"
                INSERT INTO recording_response_chunks (
                  recording_id,
                  chunk_index,
                  offset_ms,
                  end_offset
                ) VALUES (?1, ?2, ?3, ?4)
                "#,
        )
        .context("prepare insert response chunk")?;

    for chunk in chunks {
        let offset_ms = i64::try_from(chunk.offset_ms)
            .context("response chunk offset_ms exceeds sqlite integer range")?;
        stmt.execute(params![
            recording_id,
            i64::from(chunk.chunk_index),
            offset_ms,
            i64::try_from(chunk.end)?
        ])
        .context("insert recording response chunk")?;
    }

    Ok(())
}

fn websocket_frame_direction_to_db_value(direction: WebSocketFrameDirection) -> &'static str {
    match direction {
        WebSocketFrameDirection::ClientToServer => "client-to-server",
        WebSocketFrameDirection::ServerToClient => "server-to-client",
    }
}

fn websocket_frame_direction_from_db_value(value: &str) -> anyhow::Result<WebSocketFrameDirection> {
    match value {
        "client-to-server" => Ok(WebSocketFrameDirection::ClientToServer),
        "server-to-client" => Ok(WebSocketFrameDirection::ServerToClient),
        _ => anyhow::bail!("deserialize websocket frame direction `{value}`"),
    }
}

fn websocket_message_type_to_db_value(message_type: WebSocketMessageType) -> &'static str {
    match message_type {
        WebSocketMessageType::Text => "text",
        WebSocketMessageType::Binary => "binary",
    }
}

fn websocket_message_type_from_db_value(value: &str) -> anyhow::Result<WebSocketMessageType> {
    match value {
        "text" => Ok(WebSocketMessageType::Text),
        "binary" => Ok(WebSocketMessageType::Binary),
        _ => anyhow::bail!("deserialize websocket message_type `{value}`"),
    }
}

fn insert_websocket_frames_blocking(
    connections: &ConnectionPool,
    recording_id: i64,
    frames: Vec<WebSocketFrame>,
) -> anyhow::Result<()> {
    let mut conn = connections.get()?;
    let tx = conn
        .transaction()
        .context("open websocket frame transaction")?;
    {
        let mut stmt = tx
            .prepare(
                r#"
                INSERT INTO recording_websocket_frames (
                  recording_id,
                  frame_index,
                  direction,
                  message_type,
                  offset_ms,
                  payload
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                "#,
            )
            .context("prepare insert websocket frame")?;

        for frame in frames {
            let offset_ms = i64::try_from(frame.offset_ms)
                .context("websocket frame offset_ms exceeds sqlite integer range")?;
            stmt.execute(params![
                recording_id,
                i64::from(frame.frame_index),
                websocket_frame_direction_to_db_value(frame.direction),
                websocket_message_type_to_db_value(frame.message_type),
                offset_ms,
                frame.payload
            ])
            .context("insert recording websocket frame")?;
        }
    }
    tx.commit().context("commit websocket frame transaction")?;
    Ok(())
}

fn get_response_chunks_blocking(
    conn: &Connection,
    recording_id: i64,
) -> anyhow::Result<Vec<ResponseChunk>> {
    let mut stmt = conn
        .prepare(
            r#"
            SELECT
              chunk_index,
              offset_ms,
              end_offset
            FROM recording_response_chunks
            WHERE recording_id = ?1
            ORDER BY chunk_index ASC
            "#,
        )
        .context("prepare select response chunks by recording id")?;

    let mut rows = stmt
        .query(params![recording_id])
        .context("query response chunks by recording id")?;

    let mut chunks = Vec::new();
    while let Some(row) = rows
        .next()
        .context("iterate response chunks by recording id")?
    {
        let chunk_index = row
            .get::<_, i64>(0)
            .context("deserialize response chunk index")?;
        let offset_ms = row
            .get::<_, i64>(1)
            .context("deserialize response chunk offset_ms")?;
        chunks.push(ResponseChunk {
            chunk_index: u32::try_from(chunk_index)
                .context("response chunk index cannot be negative or exceed u32")?,
            offset_ms: u64::try_from(offset_ms)
                .context("response chunk offset_ms cannot be negative")?,
            end: usize::try_from(row.get::<_, i64>(2)?)
                .context("deserialize response chunk end")?,
        });
    }

    Ok(chunks)
}

fn get_websocket_frames_blocking(
    conn: &Connection,
    recording_id: i64,
) -> anyhow::Result<Vec<WebSocketFrame>> {
    let mut stmt = conn
        .prepare(
            r#"
            SELECT
              frame_index,
              direction,
              message_type,
              offset_ms,
              payload
            FROM recording_websocket_frames
            WHERE recording_id = ?1
            ORDER BY frame_index ASC
            "#,
        )
        .context("prepare select websocket frames by recording id")?;

    let mut rows = stmt
        .query(params![recording_id])
        .context("query websocket frames by recording id")?;

    let mut frames = Vec::new();
    while let Some(row) = rows
        .next()
        .context("iterate websocket frames by recording id")?
    {
        let frame_index = row
            .get::<_, i64>(0)
            .context("deserialize websocket frame index")?;
        let direction = row
            .get::<_, String>(1)
            .context("deserialize websocket frame direction")?;
        let message_type = row
            .get::<_, String>(2)
            .context("deserialize websocket message_type")?;
        let offset_ms = row
            .get::<_, i64>(3)
            .context("deserialize websocket frame offset_ms")?;
        let payload = row
            .get::<_, Vec<u8>>(4)
            .context("deserialize websocket frame payload")?;

        frames.push(WebSocketFrame {
            frame_index: u32::try_from(frame_index)
                .context("websocket frame index cannot be negative or exceed u32")?,
            direction: websocket_frame_direction_from_db_value(&direction)?,
            message_type: websocket_message_type_from_db_value(&message_type)?,
            offset_ms: u64::try_from(offset_ms)
                .context("websocket frame offset_ms cannot be negative")?,
            payload,
        });
    }

    Ok(frames)
}

fn recording_query_from_uri(uri: &str) -> Option<&str> {
    uri.split_once('?').map(|(_, query)| query)
}

fn normalized_query_from_request_uri(uri: &str) -> String {
    matching::normalized_query_fingerprint(recording_query_from_uri(uri))
}

fn validate_pagination(offset: usize, limit: Option<usize>) -> anyhow::Result<(i64, i64)> {
    let offset = i64::try_from(offset).context("pagination offset exceeds sqlite range")?;
    // SQLite treats a negative LIMIT as unrestricted and still applies OFFSET.
    let limit = limit
        .map(i64::try_from)
        .transpose()
        .context("pagination limit exceeds sqlite range")?
        .unwrap_or(-1);
    Ok((offset, limit))
}

fn deserialize_recording_at(row: &rusqlite::Row<'_>, offset: usize) -> anyhow::Result<Recording> {
    let match_key = row
        .get::<_, String>(offset)
        .context("deserialize match_key")?;
    let request_method = row
        .get::<_, String>(offset + 1)
        .context("deserialize request_method")?;
    let request_uri = row
        .get::<_, String>(offset + 2)
        .context("deserialize request_uri")?;
    let request_headers_json = row
        .get::<_, String>(offset + 3)
        .context("deserialize request_headers_json")?;
    let request_body = row
        .get::<_, Vec<u8>>(offset + 4)
        .context("deserialize request_body")?;
    let response_status = row
        .get::<_, i64>(offset + 5)
        .context("deserialize response_status")?;
    let response_headers_json = row
        .get::<_, String>(offset + 6)
        .context("deserialize response_headers_json")?;
    let response_trailers_json = row
        .get::<_, String>(offset + 7)
        .context("deserialize response_trailers_json")?;
    let response_body = row
        .get::<_, Vec<u8>>(offset + 8)
        .context("deserialize response_body")?;
    let created_at_unix_ms = row
        .get::<_, i64>(offset + 9)
        .context("deserialize created_at_unix_ms")?;

    let request_headers = deserialize_headers(&request_headers_json, "request")?;
    let response_headers = deserialize_headers(&response_headers_json, "response")?;
    let response_status = u16::try_from(response_status).context("deserialize response_status")?;

    Ok(Recording {
        match_key,
        request_method,
        request_uri,
        request_headers,
        request_body,
        response_status,
        response_headers,
        response_trailers: serde_json::from_str(&response_trailers_json)
            .context("deserialize response trailers")?,
        response_body,
        created_at_unix_ms,
    })
}

fn deserialize_stored_recording_at(
    row: &rusqlite::Row<'_>,
    id_offset: usize,
) -> anyhow::Result<StoredRecording> {
    let id = row
        .get::<_, i64>(id_offset)
        .context("deserialize recording id")?;
    let recording = deserialize_recording_at(row, id_offset + 1)?;
    Ok(StoredRecording { id, recording })
}

fn deserialize_recording_summary_at(
    row: &rusqlite::Row<'_>,
    offset: usize,
) -> anyhow::Result<RecordingSummary> {
    let id = row
        .get::<_, i64>(offset)
        .context("deserialize recording id")?;
    let match_key = row
        .get::<_, String>(offset + 1)
        .context("deserialize match_key")?;
    let request_method = row
        .get::<_, String>(offset + 2)
        .context("deserialize request_method")?;
    let request_uri = row
        .get::<_, String>(offset + 3)
        .context("deserialize request_uri")?;
    let response_status = row
        .get::<_, i64>(offset + 4)
        .context("deserialize response_status")?;
    let created_at_unix_ms = row
        .get::<_, i64>(offset + 5)
        .context("deserialize created_at_unix_ms")?;

    Ok(RecordingSummary {
        id,
        match_key,
        request_method,
        request_uri,
        response_status: u16::try_from(response_status).context("deserialize response_status")?,
        created_at_unix_ms,
    })
}

fn get_recording_with_id_by_match_key_blocking(
    connections: &ConnectionPool,
    match_key: &str,
) -> anyhow::Result<Option<StoredRecording>> {
    let conn = connections.get()?;

    let mut stmt = conn
        .prepare(
            r#"
            SELECT
              id,
              match_key,
              request_method,
              request_uri,
              request_headers_json,
              request_body,
              response_status,
              response_headers_json,
              response_trailers_json,
              response_body,
              created_at_unix_ms
            FROM recordings
            WHERE match_key = ?1
            ORDER BY id DESC
            LIMIT 1
            "#,
        )
        .context("prepare select latest recording by match_key")?;

    let mut rows = stmt
        .query(params![match_key])
        .context("query latest recording by match_key")?;

    let Some(row) = rows
        .next()
        .context("iterate latest recording by match_key")?
    else {
        return Ok(None);
    };

    Ok(Some(deserialize_stored_recording_at(row, 0)?))
}

fn get_recording_by_id_from_conn(
    conn: &Connection,
    recording_id: i64,
) -> anyhow::Result<Option<(Recording, String)>> {
    let mut stmt = conn
        .prepare(
            r#"
            SELECT
              match_key,
              request_method,
              request_uri,
              request_headers_json,
              request_body,
              response_status,
              response_headers_json,
              response_trailers_json,
              response_body,
              created_at_unix_ms,
              request_query_norm
            FROM recordings
            WHERE id = ?1
            LIMIT 1
            "#,
        )
        .context("prepare select recording by id")?;

    let mut rows = stmt
        .query(params![recording_id])
        .context("query recording by id")?;

    let Some(row) = rows.next().context("iterate recording by id")? else {
        return Ok(None);
    };

    Ok(Some((deserialize_recording_at(row, 0)?, row.get(10)?)))
}

fn find_subset_match_from_rows(
    rows: &mut rusqlite::Rows<'_>,
    parsed_request_query: &matching::ParsedSubsetQuery<'_>,
    row_context: &'static str,
) -> anyhow::Result<(Option<i64>, usize)> {
    let mut matched_recording_id = None;
    let mut scanned_rows = 0usize;

    while let Some(row) = rows.next().context(row_context)? {
        scanned_rows += 1;
        let recording_id = row
            .get::<_, i64>(0)
            .with_context(|| format!("deserialize recording id while {row_context}"))?;
        let request_query_norm = row
            .get::<_, String>(1)
            .with_context(|| format!("deserialize request_query_norm while {row_context}"))?;
        let recorded_query_norm = if request_query_norm.is_empty() {
            None
        } else {
            Some(request_query_norm.as_str())
        };

        if matching::subset_normalized_query_matches_parsed_request(
            recorded_query_norm,
            parsed_request_query,
        ) {
            matched_recording_id = Some(recording_id);
            break;
        }
    }

    Ok((matched_recording_id, scanned_rows))
}

fn try_find_subset_match_with_query_param_index(
    conn: &Connection,
    match_key: &str,
    request_query_param_count: i64,
    request_query_fingerprint_counts: &[(String, usize)],
    parsed_request_query: &matching::ParsedSubsetQuery<'_>,
) -> anyhow::Result<Option<(Option<i64>, usize)>> {
    if request_query_fingerprint_counts.is_empty() {
        let mut stmt = conn
            .prepare(
                r#"
                SELECT
                  id,
                  request_query_norm
                FROM recordings
                WHERE match_key = ?1
                  AND request_query_param_count = 0
                ORDER BY id DESC
                "#,
            )
            .context("prepare zero-param subset candidate lookup")?;
        let mut rows = stmt
            .query(params![match_key])
            .context("query zero-param subset candidates")?;
        return find_subset_match_from_rows(
            &mut rows,
            parsed_request_query,
            "iterating zero-param subset candidates",
        )
        .map(Some);
    }

    let required_bind_params = request_query_fingerprint_counts
        .len()
        .checked_mul(2)
        .and_then(|count| count.checked_add(2))
        .context("subset index lookup bind parameter count overflow")?;
    if required_bind_params > variable_limit(conn)? {
        return Ok(None);
    }

    let values_placeholders = request_query_fingerprint_counts
        .iter()
        .enumerate()
        .map(|(idx, _)| format!("(?{}, ?{})", idx * 2 + 1, idx * 2 + 2))
        .collect::<Vec<_>>()
        .join(", ");
    let match_key_bind_index = request_query_fingerprint_counts.len() * 2 + 1;
    let request_param_count_bind_index = match_key_bind_index + 1;

    let query = format!(
        r#"
        WITH request(query_param_fingerprint, max_count) AS (
          VALUES {values_placeholders}
        ),
        matched AS (
          SELECT
            q.recording_id,
            q.request_query_param_count,
            q.query_param_fingerprint,
            req.max_count AS max_count,
            COUNT(*) AS recording_count
          FROM recording_query_param_index q
          INNER JOIN request req
            ON req.query_param_fingerprint = q.query_param_fingerprint
          WHERE q.match_key = ?{match_key_bind_index}
            AND q.request_query_param_count <= ?{request_param_count_bind_index}
          GROUP BY
            q.recording_id,
            q.request_query_param_count,
            q.query_param_fingerprint,
            req.max_count
        ),
        valid_nonempty AS (
          SELECT recording_id
          FROM matched
          GROUP BY recording_id, request_query_param_count
          HAVING
            SUM(recording_count) = request_query_param_count
            AND SUM(CASE WHEN recording_count > max_count THEN 1 ELSE 0 END) = 0
        ),
        zero_param AS (
          SELECT id AS recording_id
          FROM recordings
          WHERE match_key = ?{match_key_bind_index}
            AND request_query_param_count = 0
        ),
        candidates AS (
          SELECT recording_id FROM valid_nonempty
          UNION
          SELECT recording_id FROM zero_param
        )
        SELECT
          r.id,
          r.request_query_norm
        FROM recordings r
        INNER JOIN candidates c
          ON c.recording_id = r.id
        ORDER BY r.id DESC
        "#
    );

    let mut values = Vec::with_capacity(required_bind_params);
    for (fingerprint, count) in request_query_fingerprint_counts {
        values.push(SqlValue::Text(fingerprint.clone()));
        values.push(SqlValue::Integer(i64::try_from(*count).context(
            "subset index lookup fingerprint count exceeds sqlite range",
        )?));
    }
    values.push(SqlValue::Text(match_key.to_owned()));
    values.push(SqlValue::Integer(request_query_param_count));

    let mut stmt = conn
        .prepare(query.as_str())
        .context("prepare indexed subset scan candidate lookup")?;
    let mut rows = stmt
        .query(params_from_iter(values.iter()))
        .context("query indexed subset scan candidates")?;

    let result = find_subset_match_from_rows(
        &mut rows,
        parsed_request_query,
        "iterating indexed subset scan candidates",
    )?;
    Ok(Some(result))
}

fn find_subset_match_with_legacy_scan(
    conn: &Connection,
    match_key: &str,
    request_query_param_count: i64,
    parsed_request_query: &matching::ParsedSubsetQuery<'_>,
) -> anyhow::Result<(Option<i64>, usize)> {
    let mut stmt = conn
        .prepare(
            r#"
            SELECT
              id,
              request_query_norm
            FROM recordings
            WHERE match_key = ?1
              AND request_query_param_count <= ?2
            ORDER BY id DESC
            "#,
        )
        .context("prepare legacy subset lookup scan")?;
    let mut rows = stmt
        .query(params![match_key, request_query_param_count])
        .context("query legacy subset lookup scan")?;

    find_subset_match_from_rows(
        &mut rows,
        parsed_request_query,
        "iterating legacy subset lookup scan",
    )
}

fn get_latest_recording_with_id_by_match_key_and_query_subset_scan_with_stats_blocking(
    connections: &ConnectionPool,
    match_key: &str,
    request_query: Option<&str>,
) -> anyhow::Result<SubsetScanLookupResultWithId> {
    let conn = connections.get()?;
    let request_query_param_count = i64::try_from(matching::query_param_count(request_query))
        .context("request_query_param_count exceeds sqlite integer range")?;
    let parsed_request_query = matching::ParsedSubsetQuery::from_query(request_query);
    let request_query_fingerprint_counts = matching::query_param_fingerprint_counts(request_query);

    let (matched_recording_id, scanned_rows) = if let Some(result) =
        try_find_subset_match_with_query_param_index(
            &conn,
            match_key,
            request_query_param_count,
            request_query_fingerprint_counts.as_slice(),
            &parsed_request_query,
        )? {
        result
    } else {
        find_subset_match_with_legacy_scan(
            &conn,
            match_key,
            request_query_param_count,
            &parsed_request_query,
        )?
    };

    let Some(matched_recording_id) = matched_recording_id else {
        return Ok(SubsetScanLookupResultWithId {
            recording: None,
            scanned_rows,
        });
    };

    Ok(SubsetScanLookupResultWithId {
        recording: get_recording_by_id_from_conn(&conn, matched_recording_id)?.map(
            |(recording, _)| StoredRecording {
                id: matched_recording_id,
                recording,
            },
        ),
        scanned_rows,
    })
}

fn get_latest_recording_with_id_by_match_key_and_query_subset_blocking(
    connections: &ConnectionPool,
    match_key: &str,
    subset_query_normalizations: &[String],
) -> anyhow::Result<Option<StoredRecording>> {
    if subset_query_normalizations.is_empty() {
        return Ok(None);
    }

    let conn = connections.get()?;
    let mut latest: Option<StoredRecording> = None;

    // Reserve ?1 for match_key on every statement.
    let chunk_size = variable_limit(&conn)?.saturating_sub(1);
    anyhow::ensure!(
        chunk_size > 0,
        "SQLite requires at least two bindings for subset lookup"
    );
    for subset_chunk in subset_query_normalizations.chunks(chunk_size) {
        let maybe_row = get_latest_recording_for_subset_chunk(&conn, match_key, subset_chunk)?;
        if let Some(recording) = maybe_row {
            match latest.as_ref() {
                Some(latest_recording) if latest_recording.id >= recording.id => {}
                _ => latest = Some(recording),
            }
        }
    }

    Ok(latest)
}

fn get_latest_recording_for_subset_chunk(
    conn: &Connection,
    match_key: &str,
    subset_chunk: &[String],
) -> anyhow::Result<Option<StoredRecording>> {
    let placeholders = (2..(subset_chunk.len() + 2))
        .map(|idx| format!("?{idx}"))
        .collect::<Vec<_>>()
        .join(", ");

    let query = format!(
        r#"
        SELECT
          id,
          match_key,
          request_method,
          request_uri,
          request_headers_json,
          request_body,
          response_status,
          response_headers_json,
          response_trailers_json,
          response_body,
          created_at_unix_ms
        FROM recordings
        WHERE match_key = ?1
          AND request_query_norm IN ({placeholders})
        ORDER BY id DESC
        LIMIT 1
        "#
    );

    let mut stmt = conn
        .prepare(&query)
        .context("prepare select latest recording by match_key and query subset")?;

    let params_iter = std::iter::once(match_key).chain(subset_chunk.iter().map(String::as_str));
    let mut rows = stmt
        .query(params_from_iter(params_iter))
        .context("query latest recording by match_key and query subset")?;

    let Some(row) = rows
        .next()
        .context("iterate latest recording by match_key and query subset")?
    else {
        return Ok(None);
    };

    Ok(Some(deserialize_stored_recording_at(row, 0)?))
}

fn get_recordings_by_match_key_blocking(
    connections: &ConnectionPool,
    match_key: &str,
) -> anyhow::Result<Vec<Recording>> {
    let conn = connections.get()?;

    let mut stmt = conn
        .prepare(
            r#"
            SELECT
              match_key,
              request_method,
              request_uri,
              request_headers_json,
              request_body,
              response_status,
              response_headers_json,
              response_trailers_json,
              response_body,
              created_at_unix_ms
            FROM recordings
            WHERE match_key = ?1
            ORDER BY id DESC
            "#,
        )
        .context("prepare select recordings by match_key")?;

    let mut rows = stmt
        .query(params![match_key])
        .context("query recordings by match_key")?;

    let mut recordings = Vec::new();
    while let Some(row) = rows.next().context("iterate recordings by match_key")? {
        recordings.push(deserialize_recording_at(row, 0)?);
    }

    Ok(recordings)
}

fn list_recordings_blocking(
    connections: &ConnectionPool,
    offset: i64,
    limit: i64,
) -> anyhow::Result<Vec<RecordingSummary>> {
    let conn = connections.get()?;
    let mut stmt = conn
        .prepare(
            r#"
            SELECT
              id,
              match_key,
              request_method,
              request_uri,
              response_status,
              created_at_unix_ms
            FROM recordings
            ORDER BY id DESC
            LIMIT ?1 OFFSET ?2
            "#,
        )
        .context("prepare list recordings")?;

    let mut rows = stmt
        .query(params![limit, offset])
        .context("query list recordings")?;

    let mut summaries = Vec::new();
    while let Some(row) = rows.next().context("iterate list recordings")? {
        summaries.push(deserialize_recording_summary_at(row, 0)?);
    }
    Ok(summaries)
}

fn search_recordings_blocking(
    connections: &ConnectionPool,
    search: &RecordingSearch,
    offset: i64,
    limit: i64,
) -> anyhow::Result<Vec<RecordingSummary>> {
    let conn = connections.get()?;
    let method = search
        .method
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);
    let url_contains = search
        .url_contains
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);
    let body_contains = search
        .body_contains
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);

    let mut stmt = conn
        .prepare(
            r#"
            SELECT
              id,
              match_key,
              request_method,
              request_uri,
              response_status,
              created_at_unix_ms
            FROM recordings
            WHERE (?1 IS NULL OR request_method = ?1)
              AND (?2 IS NULL OR instr(request_uri, ?2) > 0)
              AND (
                ?3 IS NULL
                OR instr(CAST(request_body AS TEXT), ?3) > 0
                OR instr(CAST(response_body AS TEXT), ?3) > 0
              )
            ORDER BY id DESC
            LIMIT ?4 OFFSET ?5
            "#,
        )
        .context("prepare search recordings")?;

    let mut rows = stmt
        .query(params![method, url_contains, body_contains, limit, offset])
        .context("query search recordings")?;

    let mut summaries = Vec::new();
    while let Some(row) = rows.next().context("iterate search recordings")? {
        summaries.push(deserialize_recording_summary_at(row, 0)?);
    }
    Ok(summaries)
}

fn delete_recording_blocking(connections: &ConnectionPool, id: i64) -> anyhow::Result<bool> {
    let conn = connections.get()?;
    let deleted = conn
        .execute("DELETE FROM recordings WHERE id = ?1", params![id])
        .context("delete recording by id")?;
    Ok(deleted == 1)
}

fn count_recordings_blocking(connections: &ConnectionPool) -> anyhow::Result<u64> {
    let conn = connections.get()?;
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM recordings", [], |row| row.get(0))
        .context("count recordings")?;
    u64::try_from(count).context("recording count cannot be negative")
}

#[cfg(test)]
mod tests {
    use rusqlite::params;

    use super::{
        Recording, RecordingSearch, ResponseChunk, SessionManager, SessionManagerError, Storage,
        WebSocketFrame, WebSocketFrameDirection, WebSocketMessageType,
    };
    use crate::{config::Config, matching, session};

    fn test_recording(request_uri: &str, created_at_unix_ms: i64) -> Recording {
        Recording {
            match_key: "retention-key".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: request_uri.to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: request_uri.as_bytes().to_vec(),
            created_at_unix_ms,
        }
    }

    #[test]
    fn from_config_resolves_default_session_db_path() {
        let temp_dir = tempfile::tempdir().unwrap();
        let config = Config::from_toml_str(&format!(
            r#"
[proxy]
listen = "127.0.0.1:0"

[storage]
path = "{}"
"#,
            temp_dir.path().display()
        ))
        .unwrap();

        let storage = Storage::from_config(&config).unwrap().unwrap();
        let expected_path = temp_dir
            .path()
            .join(session::DEFAULT_SESSION_NAME)
            .join(session::RECORDINGS_DB_FILENAME);
        assert_eq!(storage.db_path(), expected_path.as_path());
    }

    #[test]
    fn from_config_rejects_unsafe_active_session_name() {
        let mut config = Config::from_toml_str(
            r#"
[proxy]
listen = "127.0.0.1:0"

[storage]
path = "/tmp/replayproxy-tests"
active_session = "default"
"#,
        )
        .unwrap();
        config.storage.as_mut().unwrap().active_session = Some("../prod".to_owned());

        let err = Storage::from_config(&config).unwrap_err();
        assert!(
            err.to_string()
                .contains("session name cannot contain path separators"),
            "err: {err}"
        );
    }

    #[tokio::test]
    async fn from_config_applies_max_recordings_retention() {
        let temp_dir = tempfile::tempdir().unwrap();
        let config = Config::from_toml_str(&format!(
            r#"
[proxy]
listen = "127.0.0.1:0"

[storage]
path = "{}"
active_session = "default"
max_recordings = 1
"#,
            temp_dir.path().display()
        ))
        .unwrap();

        let storage = Storage::from_config(&config).unwrap().unwrap();
        let first = test_recording("/one", Recording::now_unix_ms().unwrap());
        let mut second = first.clone();
        second.request_uri = "/two".to_owned();
        second.response_body = b"/two".to_vec();
        second.created_at_unix_ms += 1;

        storage.insert_recording(first).await.unwrap();
        storage.insert_recording(second).await.unwrap();

        let summaries = storage.list_recordings(0, 10).await.unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].request_uri, "/two");
    }

    #[tokio::test]
    async fn from_config_applies_max_age_hours_retention() {
        let temp_dir = tempfile::tempdir().unwrap();
        let config = Config::from_toml_str(&format!(
            r#"
[proxy]
listen = "127.0.0.1:0"

[storage]
path = "{}"
active_session = "default"
max_age_hours = 1
"#,
            temp_dir.path().display()
        ))
        .unwrap();

        let storage = Storage::from_config(&config).unwrap().unwrap();
        let now_unix_ms = Recording::now_unix_ms().unwrap();
        let stale = test_recording("/stale", now_unix_ms - (2 * 60 * 60 * 1_000));
        let mut fresh = test_recording("/fresh", now_unix_ms - (5 * 60 * 1_000));
        fresh.match_key = "retention-key-fresh".to_owned();

        storage.insert_recording(stale).await.unwrap();
        storage.insert_recording(fresh).await.unwrap();

        let summaries = storage.list_recordings(0, 10).await.unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].request_uri, "/fresh");
    }

    #[tokio::test]
    async fn max_age_retention_preserves_newest_matching_recording() {
        let temp_dir = tempfile::tempdir().unwrap();
        let config = Config::from_toml_str(&format!(
            r#"
[proxy]
listen = "127.0.0.1:0"

[storage]
path = "{}"
active_session = "default"
max_age_hours = 1
"#,
            temp_dir.path().display()
        ))
        .unwrap();

        let storage = Storage::from_config(&config).unwrap().unwrap();
        let now_unix_ms = Recording::now_unix_ms().unwrap();
        let mut stale = test_recording("/stale", now_unix_ms - (2 * 60 * 60 * 1_000));
        stale.match_key = "same-key".to_owned();
        let mut fresh = stale.clone();
        fresh.request_uri = "/fresh".to_owned();
        fresh.response_body = b"/fresh".to_vec();
        fresh.created_at_unix_ms = now_unix_ms - (5 * 60 * 1_000);

        storage.insert_recording(stale).await.unwrap();
        storage.insert_recording(fresh).await.unwrap();

        let replay_match = storage
            .get_recording_by_match_key("same-key")
            .await
            .unwrap()
            .expect("fresh recording should remain after retention pruning");
        assert_eq!(replay_match.request_uri, "/fresh");
    }

    #[tokio::test]
    async fn prune_retention_reports_deleted_rows() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db_path = temp_dir.path().join("recordings.db");
        let seed_storage = Storage::open(db_path.clone()).unwrap();
        let now_unix_ms = Recording::now_unix_ms().unwrap();

        let first = test_recording("/one", now_unix_ms);
        let mut second = test_recording("/two", now_unix_ms + 1);
        second.match_key = "retention-key-2".to_owned();
        let mut third = test_recording("/three", now_unix_ms + 2);
        third.match_key = "retention-key-3".to_owned();

        seed_storage.insert_recording(first).await.unwrap();
        seed_storage.insert_recording(second).await.unwrap();
        seed_storage.insert_recording(third).await.unwrap();

        let retention_storage = Storage::open_with_max_recordings(db_path, Some(1)).unwrap();
        let deleted = retention_storage.prune_retention().await.unwrap();
        assert_eq!(deleted, 2);

        let summaries = retention_storage.list_recordings(0, 10).await.unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].request_uri, "/three");

        let deleted_again = retention_storage.prune_retention().await.unwrap();
        assert_eq!(deleted_again, 0);
    }

    #[tokio::test]
    async fn insert_and_fetch_round_trips_binary_headers_and_bodies() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let recording = Recording {
            match_key: "match-key".to_owned(),
            request_method: "POST".to_owned(),
            request_uri: "/v1/chat/completions".to_owned(),
            request_headers: vec![
                ("content-type".to_owned(), b"application/json".to_vec()),
                ("x-request-binary".to_owned(), vec![0x80, 0xff, 0x7f]),
            ],
            request_body: vec![0x00, 0x01, 0x02, 0xff],
            response_status: 201,
            response_headers: vec![
                ("x-response-binary".to_owned(), vec![0x80, 0xff, 0x40]),
                ("cache-control".to_owned(), b"no-store".to_vec()),
            ],
            response_trailers: vec![
                ("x-binary".to_owned(), vec![0x80, 0xff]),
                ("x-binary".to_owned(), vec![0x81]),
            ],
            response_body: vec![0xff, 0x02, 0x01, 0x00],
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };

        storage.insert_recording(recording.clone()).await.unwrap();
        let fetched = storage
            .get_recording_by_match_key(&recording.match_key)
            .await
            .unwrap();

        assert_eq!(fetched, Some(recording));
    }

    #[tokio::test]
    async fn insert_and_fetch_response_chunks_orders_by_chunk_index() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let recording = Recording {
            match_key: "stream-key".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: "/v1/chat/completions?stream=true".to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: b"firstsecondthird".to_vec(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };
        let recording_id = storage
            .insert_recording_with_chunks(
                recording,
                vec![
                    ResponseChunk {
                        chunk_index: 2,
                        offset_ms: 40,
                        end: 16,
                    },
                    ResponseChunk {
                        chunk_index: 0,
                        offset_ms: 5,
                        end: 5,
                    },
                    ResponseChunk {
                        chunk_index: 1,
                        offset_ms: 15,
                        end: 11,
                    },
                ],
            )
            .await
            .unwrap();

        let chunks = storage.get_response_chunks(recording_id).await.unwrap();
        assert_eq!(
            chunks,
            vec![
                ResponseChunk {
                    chunk_index: 0,
                    offset_ms: 5,
                    end: 5,
                },
                ResponseChunk {
                    chunk_index: 1,
                    offset_ms: 15,
                    end: 11,
                },
                ResponseChunk {
                    chunk_index: 2,
                    offset_ms: 40,
                    end: 16,
                },
            ]
        );
    }

    #[tokio::test]
    async fn invalid_chunk_insert_rolls_back_recording_and_trailers() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path().join("recordings.db")).unwrap();
        let mut recording = test_recording("/stream?a=1", 1);
        recording
            .response_trailers
            .push(("grpc-status".into(), b"0".to_vec()));
        let chunk = ResponseChunk {
            chunk_index: 0,
            offset_ms: 0,
            end: recording.response_body.len(),
        };
        let err = storage
            .insert_recording_with_chunks(recording, vec![chunk.clone(), chunk])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("insert recording response chunk"));
        assert!(storage.list_recordings(0, 1).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn insert_and_fetch_websocket_frames_orders_by_frame_index() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let recording = Recording {
            match_key: "ws-key".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: "/ws/echo".to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 101,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: Vec::new(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };
        let recording_id = storage.insert_recording(recording).await.unwrap();

        storage
            .insert_websocket_frames(
                recording_id,
                vec![
                    WebSocketFrame {
                        frame_index: 2,
                        offset_ms: 55,
                        direction: WebSocketFrameDirection::ServerToClient,
                        message_type: WebSocketMessageType::Binary,
                        payload: vec![0xde, 0xad, 0xbe, 0xef],
                    },
                    WebSocketFrame {
                        frame_index: 0,
                        offset_ms: 5,
                        direction: WebSocketFrameDirection::ServerToClient,
                        message_type: WebSocketMessageType::Text,
                        payload: b"hello".to_vec(),
                    },
                    WebSocketFrame {
                        frame_index: 1,
                        offset_ms: 20,
                        direction: WebSocketFrameDirection::ClientToServer,
                        message_type: WebSocketMessageType::Text,
                        payload: b"ack".to_vec(),
                    },
                ],
            )
            .await
            .unwrap();

        let frames = storage.get_websocket_frames(recording_id).await.unwrap();
        assert_eq!(
            frames,
            vec![
                WebSocketFrame {
                    frame_index: 0,
                    offset_ms: 5,
                    direction: WebSocketFrameDirection::ServerToClient,
                    message_type: WebSocketMessageType::Text,
                    payload: b"hello".to_vec(),
                },
                WebSocketFrame {
                    frame_index: 1,
                    offset_ms: 20,
                    direction: WebSocketFrameDirection::ClientToServer,
                    message_type: WebSocketMessageType::Text,
                    payload: b"ack".to_vec(),
                },
                WebSocketFrame {
                    frame_index: 2,
                    offset_ms: 55,
                    direction: WebSocketFrameDirection::ServerToClient,
                    message_type: WebSocketMessageType::Binary,
                    payload: vec![0xde, 0xad, 0xbe, 0xef],
                },
            ]
        );
    }

    #[tokio::test]
    async fn insert_websocket_frames_requires_existing_recording() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let err = storage
            .insert_websocket_frames(
                42,
                vec![WebSocketFrame {
                    frame_index: 0,
                    offset_ms: 0,
                    direction: WebSocketFrameDirection::ServerToClient,
                    message_type: WebSocketMessageType::Text,
                    payload: b"missing-parent".to_vec(),
                }],
            )
            .await
            .unwrap_err();

        assert!(
            err.to_string().contains("insert recording websocket frame"),
            "err: {err}"
        );
    }

    #[tokio::test]
    async fn fetch_supports_legacy_string_header_values() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();
        let conn = rusqlite::Connection::open(storage.db_path()).unwrap();

        conn.execute(
            r#"
            INSERT INTO recordings (
              match_key,
              request_method,
              request_uri,
              request_headers_json,
              request_body,
              response_status,
              response_headers_json,
              response_body,
              created_at_unix_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            "#,
            params![
                "legacy-key",
                "GET",
                "/legacy",
                r#"[["x-request","legacy"]]"#,
                vec![1u8, 2, 3],
                200i64,
                r#"[["x-response","legacy"]]"#,
                vec![4u8, 5, 6],
                Recording::now_unix_ms().unwrap(),
            ],
        )
        .unwrap();

        let fetched = storage
            .get_recording_by_match_key("legacy-key")
            .await
            .unwrap()
            .unwrap();

        assert_eq!(
            fetched.request_headers,
            vec![("x-request".to_owned(), b"legacy".to_vec())]
        );
        assert_eq!(
            fetched.response_headers,
            vec![("x-response".to_owned(), b"legacy".to_vec())]
        );
    }

    #[tokio::test]
    async fn fetch_recordings_by_match_key_returns_newest_first() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let older = Recording {
            match_key: "same-key".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: "/older?a=1".to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: b"older".to_vec(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };
        let mut newer = older.clone();
        newer.request_uri = "/newer?a=1".to_owned();
        newer.response_body = b"newer".to_vec();
        newer.created_at_unix_ms = older.created_at_unix_ms + 1;

        storage.insert_recording(older).await.unwrap();
        storage.insert_recording(newer).await.unwrap();

        let recordings = storage
            .get_recordings_by_match_key("same-key")
            .await
            .unwrap();

        assert_eq!(recordings.len(), 2);
        assert_eq!(recordings[0].request_uri, "/newer?a=1");
        assert_eq!(recordings[1].request_uri, "/older?a=1");
    }

    #[tokio::test]
    async fn list_recordings_supports_pagination() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let first = Recording {
            match_key: "match-1".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: "/one".to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: b"one".to_vec(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };
        let mut second = first.clone();
        second.match_key = "match-2".to_owned();
        second.request_uri = "/two".to_owned();
        second.response_body = b"two".to_vec();
        second.created_at_unix_ms += 1;
        let mut third = second.clone();
        third.match_key = "match-3".to_owned();
        third.request_uri = "/three".to_owned();
        third.response_body = b"three".to_vec();
        third.created_at_unix_ms += 1;

        storage.insert_recording(first).await.unwrap();
        storage.insert_recording(second).await.unwrap();
        storage.insert_recording(third).await.unwrap();

        let first_page = storage.list_recordings(0, 2).await.unwrap();
        assert_eq!(first_page.len(), 2);
        assert_eq!(first_page[0].request_uri, "/three");
        assert_eq!(first_page[1].request_uri, "/two");

        let second_page = storage.list_recordings(2, 2).await.unwrap();
        assert_eq!(second_page.len(), 1);
        assert_eq!(second_page[0].request_uri, "/one");
    }

    #[tokio::test]
    async fn search_recordings_filters_by_method_and_url_substring() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let mut base = Recording {
            match_key: "search-key".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: "/v1/chat/completions".to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: b"body".to_vec(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };

        storage.insert_recording(base.clone()).await.unwrap();

        base.request_method = "POST".to_owned();
        base.request_uri = "/v1/chat/completions".to_owned();
        base.created_at_unix_ms += 1;
        storage.insert_recording(base.clone()).await.unwrap();

        base.request_method = "POST".to_owned();
        base.request_uri = "/v1/embeddings".to_owned();
        base.created_at_unix_ms += 1;
        storage.insert_recording(base).await.unwrap();

        let results = storage
            .search_recordings(
                RecordingSearch {
                    method: Some("POST".to_owned()),
                    url_contains: Some("/chat".to_owned()),
                    body_contains: None,
                },
                0,
                10,
            )
            .await
            .unwrap();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].request_method, "POST");
        assert_eq!(results[0].request_uri, "/v1/chat/completions");
    }

    #[tokio::test]
    async fn search_recordings_filters_by_body_content_in_request_or_response() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let mut base = Recording {
            match_key: "body-search".to_owned(),
            request_method: "POST".to_owned(),
            request_uri: "/v1/chat/completions".to_owned(),
            request_headers: Vec::new(),
            request_body: br#"{"prompt":"alpha"}"#.to_vec(),
            response_status: 200,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: br#"{"message":"chat-completion"}"#.to_vec(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };
        let chat_id = storage.insert_recording(base.clone()).await.unwrap();

        base.request_method = "POST".to_owned();
        base.request_uri = "/v1/embeddings".to_owned();
        base.request_body = br#"{"input":"vector me"}"#.to_vec();
        base.response_body = br#"{"embedding":"[0.1,0.2]"}"#.to_vec();
        base.created_at_unix_ms += 1;
        let embeddings_id = storage.insert_recording(base.clone()).await.unwrap();

        base.request_method = "GET".to_owned();
        base.request_uri = "/v1/models".to_owned();
        base.request_body = Vec::new();
        base.response_body = br#"{"data":["model-a","model-b"]}"#.to_vec();
        base.created_at_unix_ms += 1;
        storage.insert_recording(base).await.unwrap();

        let request_body_results = storage
            .search_recordings(
                RecordingSearch {
                    method: None,
                    url_contains: None,
                    body_contains: Some("vector me".to_owned()),
                },
                0,
                10,
            )
            .await
            .unwrap();
        assert_eq!(request_body_results.len(), 1);
        assert_eq!(request_body_results[0].id, embeddings_id);

        let response_body_results = storage
            .search_recordings(
                RecordingSearch {
                    method: Some("POST".to_owned()),
                    url_contains: Some("/chat".to_owned()),
                    body_contains: Some("chat-completion".to_owned()),
                },
                0,
                10,
            )
            .await
            .unwrap();
        assert_eq!(response_body_results.len(), 1);
        assert_eq!(response_body_results[0].id, chat_id);
    }

    #[tokio::test]
    async fn delete_recording_removes_only_target_id() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let base = Recording {
            match_key: "delete-key".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: "/first".to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: b"first".to_vec(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };
        let mut second = base.clone();
        second.request_uri = "/second".to_owned();
        second.response_body = b"second".to_vec();
        second.created_at_unix_ms += 1;

        let first_id = storage.insert_recording(base).await.unwrap();
        let second_id = storage.insert_recording(second).await.unwrap();

        assert!(storage.delete_recording(first_id).await.unwrap());
        assert!(!storage.delete_recording(first_id).await.unwrap());

        let remaining = storage.list_recordings(0, 10).await.unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, second_id);
        assert_eq!(remaining[0].request_uri, "/second");
    }

    #[tokio::test]
    async fn delete_recording_cascades_response_chunks() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let recording = Recording {
            match_key: "cascade-key".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: "/stream".to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: b"helloworld".to_vec(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };
        let recording_id = storage
            .insert_recording_with_chunks(
                recording,
                vec![
                    ResponseChunk {
                        chunk_index: 0,
                        offset_ms: 0,
                        end: 5,
                    },
                    ResponseChunk {
                        chunk_index: 1,
                        offset_ms: 10,
                        end: 10,
                    },
                ],
            )
            .await
            .unwrap();

        assert!(storage.delete_recording(recording_id).await.unwrap());
        let chunks = storage.get_response_chunks(recording_id).await.unwrap();
        assert!(chunks.is_empty());
    }

    #[tokio::test]
    async fn delete_recording_cascades_websocket_frames() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let recording = Recording {
            match_key: "ws-cascade-key".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: "/ws/stream".to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 101,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: Vec::new(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };
        let recording_id = storage.insert_recording(recording).await.unwrap();
        storage
            .insert_websocket_frames(
                recording_id,
                vec![
                    WebSocketFrame {
                        frame_index: 0,
                        offset_ms: 0,
                        direction: WebSocketFrameDirection::ServerToClient,
                        message_type: WebSocketMessageType::Text,
                        payload: b"hello".to_vec(),
                    },
                    WebSocketFrame {
                        frame_index: 1,
                        offset_ms: 10,
                        direction: WebSocketFrameDirection::ClientToServer,
                        message_type: WebSocketMessageType::Text,
                        payload: b"world".to_vec(),
                    },
                ],
            )
            .await
            .unwrap();

        assert!(storage.delete_recording(recording_id).await.unwrap());
        let frames = storage.get_websocket_frames(recording_id).await.unwrap();
        assert!(frames.is_empty());
    }

    #[tokio::test]
    async fn count_recordings_returns_total_rows() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        assert_eq!(storage.count_recordings().await.unwrap(), 0);

        let recording = Recording {
            match_key: "count-key".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: "/first".to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: b"body".to_vec(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };

        storage.insert_recording(recording.clone()).await.unwrap();
        storage.insert_recording(recording).await.unwrap();

        assert_eq!(storage.count_recordings().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn open_with_max_recordings_prunes_oldest_recordings() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage =
            Storage::open_with_max_recordings(temp_dir.path().join("recordings.db"), Some(2))
                .unwrap();

        let first = test_recording("/one", Recording::now_unix_ms().unwrap());
        let mut second = test_recording("/two", first.created_at_unix_ms + 1);
        second.match_key = "retention-key-2".to_owned();
        let mut third = test_recording("/three", first.created_at_unix_ms + 2);
        third.match_key = "retention-key-3".to_owned();

        let first_id = storage.insert_recording(first).await.unwrap();
        storage.insert_recording(second).await.unwrap();
        storage.insert_recording(third).await.unwrap();

        assert_eq!(storage.count_recordings().await.unwrap(), 2);
        assert!(
            storage
                .get_recording_by_id(first_id)
                .await
                .unwrap()
                .is_none()
        );

        let summaries = storage.list_recordings(0, 10).await.unwrap();
        assert_eq!(
            summaries
                .iter()
                .map(|summary| summary.request_uri.as_str())
                .collect::<Vec<_>>(),
            vec!["/three", "/two"]
        );
    }

    /// Without time left, a save must still not fail because of another save of this process.
    #[tokio::test]
    async fn saves_after_the_stop_time_take_turns() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path().join("recordings.db")).unwrap();
        let saves: Vec<_> = (0..100)
            .map(|i| {
                let storage = storage.clone();
                let recording =
                    super::FinalRecording::new(test_recording("/late", i), Vec::new(), None);
                let stop_at = std::time::Instant::now();
                tokio::spawn(async move { storage.insert_final(recording, Some(stop_at)).await })
            })
            .collect();
        for save in saves {
            save.await.unwrap().unwrap();
        }
    }

    #[test]
    fn sweep_writer_waits_for_sqlite_lock_release() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("busy.db");
        let locker = super::open_connection(&path).unwrap();
        let writer = super::open_connection(&path).unwrap();
        locker.execute_batch("BEGIN IMMEDIATE").unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(5200));
            locker.execute_batch("COMMIT").unwrap();
        });
        writer.execute_batch("BEGIN IMMEDIATE; COMMIT").unwrap();
        release.join().unwrap();
    }

    #[tokio::test]
    async fn sweep_subset_lookup_obeys_connection_variable_limit() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let mut base = Recording {
            match_key: "same-key".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: "/api?a=1".to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: b"older".to_vec(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };

        storage.insert_recording(base.clone()).await.unwrap();

        base.request_uri = "/api?a=1&b=2".to_owned();
        base.response_body = b"newer-matching".to_vec();
        base.created_at_unix_ms += 1;
        storage.insert_recording(base.clone()).await.unwrap();

        base.request_uri = "/api?x=9".to_owned();
        base.response_body = b"newest-nonmatching".to_vec();
        base.created_at_unix_ms += 1;
        storage.insert_recording(base).await.unwrap();

        storage
            .connections
            .get()
            .unwrap()
            .set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_VARIABLE_NUMBER, 4)
            .unwrap();
        let subset_query_norms = ["", "a=1", "b=2", "a=1&b=2"]
            .into_iter()
            .map(matching::normalize_stored_query_norm_to_fingerprint)
            .collect();
        let fetched = storage
            .get_latest_recording_by_match_key_and_query_subset("same-key", subset_query_norms)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(fetched.request_uri, "/api?a=1&b=2");
        assert_eq!(&fetched.response_body[..], b"newer-matching");
    }

    #[tokio::test]
    async fn subset_scan_lookup_returns_newest_matching_recording() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let mut base = Recording {
            match_key: "same-key".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: "/api?a=1".to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: b"older".to_vec(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };

        storage.insert_recording(base.clone()).await.unwrap();

        base.request_uri = "/api?a=1&b=2".to_owned();
        base.response_body = b"newer-matching".to_vec();
        base.created_at_unix_ms += 1;
        storage.insert_recording(base.clone()).await.unwrap();

        base.request_uri = "/api?x=9".to_owned();
        base.response_body = b"newest-nonmatching".to_vec();
        base.created_at_unix_ms += 1;
        storage.insert_recording(base).await.unwrap();

        let fetched = storage
            .get_latest_recording_by_match_key_and_query_subset_scan_with_stats(
                "same-key",
                Some("a=1&b=2&c=3"),
            )
            .await
            .unwrap();

        assert_eq!(fetched.scanned_rows, 1);
        let recording = fetched.recording.unwrap();
        assert_eq!(recording.request_uri, "/api?a=1&b=2");
        assert_eq!(&recording.response_body[..], b"newer-matching");
    }

    #[tokio::test]
    async fn subset_scan_lookup_filters_out_rows_with_too_many_query_params() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let mut base = Recording {
            match_key: "same-key".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: "/api?a=1&b=2".to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: b"matching-two-params".to_vec(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };

        storage.insert_recording(base.clone()).await.unwrap();

        base.request_uri = "/api?a=1&b=2&c=3".to_owned();
        base.response_body = b"newest-too-many-params".to_vec();
        base.created_at_unix_ms += 1;
        storage.insert_recording(base).await.unwrap();

        let fetched = storage
            .get_latest_recording_by_match_key_and_query_subset_scan_with_stats(
                "same-key",
                Some("a=1&b=2"),
            )
            .await
            .unwrap();

        assert_eq!(fetched.scanned_rows, 1);
        let recording = fetched.recording.unwrap();
        assert_eq!(recording.request_uri, "/api?a=1&b=2");
        assert_eq!(&recording.response_body[..], b"matching-two-params");
    }

    #[tokio::test]
    async fn subset_scan_lookup_returns_none_when_no_recording_matches() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let recording = Recording {
            match_key: "same-key".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: "/api?x=9".to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: b"only-recording".to_vec(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };
        storage.insert_recording(recording).await.unwrap();

        let fetched = storage
            .get_latest_recording_by_match_key_and_query_subset_scan_with_stats(
                "same-key",
                Some("a=1&b=2"),
            )
            .await
            .unwrap();

        assert!(fetched.recording.is_none());
        assert_eq!(fetched.scanned_rows, 0);
    }

    #[tokio::test]
    async fn subset_scan_lookup_compat_method_returns_recording_without_stats() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let recording = Recording {
            match_key: "same-key".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: "/api?a=1".to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: b"matched".to_vec(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };
        storage.insert_recording(recording).await.unwrap();

        let fetched = storage
            .get_latest_recording_by_match_key_and_query_subset_scan("same-key", Some("a=1&b=2"))
            .await
            .unwrap()
            .unwrap();

        assert_eq!(fetched.request_uri, "/api?a=1");
    }

    #[tokio::test]
    async fn subset_scan_lookup_preserves_behavior_for_unsorted_query_norm_rows() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp_dir.path().join("recordings.db")).unwrap();

        let recording = Recording {
            match_key: "same-key".to_owned(),
            request_method: "GET".to_owned(),
            request_uri: "/api?a=1&b=2".to_owned(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: b"matched".to_vec(),
            created_at_unix_ms: Recording::now_unix_ms().unwrap(),
        };
        storage.insert_recording(recording).await.unwrap();

        let conn = rusqlite::Connection::open(storage.db_path()).unwrap();
        conn.execute(
            "UPDATE recordings SET request_query_norm = 'b=2&a=1' WHERE match_key = 'same-key'",
            [],
        )
        .unwrap();
        drop(conn);

        let fetched = storage
            .get_latest_recording_by_match_key_and_query_subset_scan_with_stats(
                "same-key",
                Some("a=1&b=2&c=3"),
            )
            .await
            .unwrap();

        assert_eq!(fetched.scanned_rows, 1);
        let recording = fetched.recording.unwrap();
        assert_eq!(recording.request_uri, "/api?a=1&b=2");
    }

    #[tokio::test]
    async fn open_migrates_v1_schema_and_backfills_query_normalization() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db_path = temp_dir.path().join("recordings.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();

        conn.execute_batch(
            r#"
            CREATE TABLE recordings (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              match_key TEXT NOT NULL,
              request_method TEXT NOT NULL,
              request_uri TEXT NOT NULL,
              request_headers_json TEXT NOT NULL,
              request_body BLOB NOT NULL,
              response_status INTEGER NOT NULL,
              response_headers_json TEXT NOT NULL,
              response_body BLOB NOT NULL,
              created_at_unix_ms INTEGER NOT NULL
            );

            CREATE INDEX recordings_match_key_idx ON recordings(match_key);
            PRAGMA user_version = 1;
            "#,
        )
        .unwrap();

        conn.execute(
            r#"
            INSERT INTO recordings (
              match_key,
              request_method,
              request_uri,
              request_headers_json,
              request_body,
              response_status,
              response_headers_json,
              response_body,
              created_at_unix_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            "#,
            params![
                "legacy-key",
                "GET",
                "/api?b=2&a=1",
                r#"[["x-request","legacy"]]"#,
                Vec::<u8>::new(),
                200i64,
                r#"[["x-response","legacy"]]"#,
                b"body".to_vec(),
                Recording::now_unix_ms().unwrap(),
            ],
        )
        .unwrap();
        drop(conn);

        let storage = Storage::open(db_path).unwrap();
        let conn = rusqlite::Connection::open(storage.db_path()).unwrap();
        let user_version: i64 = conn.pragma_query_one(None, "user_version").unwrap();
        assert_eq!(user_version, 9);

        let query_norm: String = conn
            .query_row(
                "SELECT request_query_norm FROM recordings WHERE match_key = 'legacy-key'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            query_norm,
            matching::normalized_query_fingerprint(Some("a=1&b=2"))
        );

        let query_param_count: i64 = conn
            .query_row(
                "SELECT request_query_param_count FROM recordings WHERE match_key = 'legacy-key'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(query_param_count, 2);

        let chunk_table_exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'recording_response_chunks'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(chunk_table_exists, 1);

        let websocket_frame_table_exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'recording_websocket_frames'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(websocket_frame_table_exists, 1);

        let query_param_index_table_exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'recording_query_param_index'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(query_param_index_table_exists, 1);

        let subset_query_norms = ["", "a=1", "b=2", "a=1&b=2"]
            .into_iter()
            .map(matching::normalize_stored_query_norm_to_fingerprint)
            .collect();
        let fetched = storage
            .get_latest_recording_by_match_key_and_query_subset("legacy-key", subset_query_norms)
            .await
            .unwrap();
        assert!(fetched.is_some());
    }

    #[tokio::test]
    async fn open_migrates_v2_schema_to_v9_streaming_and_websocket_tables() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db_path = temp_dir.path().join("recordings.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();

        conn.execute_batch(
            r#"
            CREATE TABLE recordings (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              match_key TEXT NOT NULL,
              request_method TEXT NOT NULL,
              request_uri TEXT NOT NULL,
              request_query_norm TEXT NOT NULL DEFAULT '',
              request_headers_json TEXT NOT NULL,
              request_body BLOB NOT NULL,
              response_status INTEGER NOT NULL,
              response_headers_json TEXT NOT NULL,
              response_body BLOB NOT NULL,
              created_at_unix_ms INTEGER NOT NULL
            );

            CREATE INDEX recordings_match_key_idx ON recordings(match_key);
            CREATE INDEX recordings_match_key_query_norm_idx
              ON recordings(match_key, request_query_norm, id DESC);
            PRAGMA user_version = 2;
            "#,
        )
        .unwrap();
        drop(conn);

        let storage = Storage::open(db_path).unwrap();
        let conn = rusqlite::Connection::open(storage.db_path()).unwrap();
        let user_version: i64 = conn.pragma_query_one(None, "user_version").unwrap();
        assert_eq!(user_version, 9);

        let chunk_table_exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'recording_response_chunks'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(chunk_table_exists, 1);

        let websocket_frame_table_exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'recording_websocket_frames'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(websocket_frame_table_exists, 1);

        let query_param_index_table_exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'recording_query_param_index'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(query_param_index_table_exists, 1);
    }

    #[tokio::test]
    async fn open_migrates_v3_schema_to_v9_websocket_frame_table() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db_path = temp_dir.path().join("recordings.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();

        conn.execute_batch(
            r#"
            CREATE TABLE recordings (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              match_key TEXT NOT NULL,
              request_method TEXT NOT NULL,
              request_uri TEXT NOT NULL,
              request_query_norm TEXT NOT NULL DEFAULT '',
              request_headers_json TEXT NOT NULL,
              request_body BLOB NOT NULL,
              response_status INTEGER NOT NULL,
              response_headers_json TEXT NOT NULL,
              response_body BLOB NOT NULL,
              created_at_unix_ms INTEGER NOT NULL
            );

            CREATE INDEX recordings_match_key_idx ON recordings(match_key);
            CREATE INDEX recordings_match_key_query_norm_idx
              ON recordings(match_key, request_query_norm, id DESC);

            CREATE TABLE recording_response_chunks (
              recording_id INTEGER NOT NULL,
              chunk_index INTEGER NOT NULL,
              offset_ms INTEGER NOT NULL,
              chunk_body BLOB NOT NULL,
              PRIMARY KEY (recording_id, chunk_index),
              FOREIGN KEY (recording_id) REFERENCES recordings(id) ON DELETE CASCADE
            );

            CREATE INDEX recording_response_chunks_replay_idx
              ON recording_response_chunks(recording_id, chunk_index);
            PRAGMA user_version = 3;
            "#,
        )
        .unwrap();
        drop(conn);

        let storage = Storage::open(db_path).unwrap();
        let conn = rusqlite::Connection::open(storage.db_path()).unwrap();
        let user_version: i64 = conn.pragma_query_one(None, "user_version").unwrap();
        assert_eq!(user_version, 9);

        let websocket_frame_table_exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'recording_websocket_frames'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(websocket_frame_table_exists, 1);
    }

    #[tokio::test]
    async fn open_migrates_v4_schema_to_v9_query_norm_fingerprints() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db_path = temp_dir.path().join("recordings.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();

        conn.execute_batch(
            r#"
            CREATE TABLE recordings (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              match_key TEXT NOT NULL,
              request_method TEXT NOT NULL,
              request_uri TEXT NOT NULL,
              request_query_norm TEXT NOT NULL DEFAULT '',
              request_headers_json TEXT NOT NULL,
              request_body BLOB NOT NULL,
              response_status INTEGER NOT NULL,
              response_headers_json TEXT NOT NULL,
              response_body BLOB NOT NULL,
              created_at_unix_ms INTEGER NOT NULL
            );

            CREATE INDEX recordings_match_key_idx ON recordings(match_key);
            CREATE INDEX recordings_match_key_query_norm_idx
              ON recordings(match_key, request_query_norm, id DESC);

            CREATE TABLE recording_response_chunks (
              recording_id INTEGER NOT NULL,
              chunk_index INTEGER NOT NULL,
              offset_ms INTEGER NOT NULL,
              chunk_body BLOB NOT NULL,
              PRIMARY KEY (recording_id, chunk_index),
              FOREIGN KEY (recording_id) REFERENCES recordings(id) ON DELETE CASCADE
            );

            CREATE INDEX recording_response_chunks_replay_idx
              ON recording_response_chunks(recording_id, chunk_index);

            CREATE TABLE recording_websocket_frames (
              recording_id INTEGER NOT NULL,
              frame_index INTEGER NOT NULL,
              direction TEXT NOT NULL CHECK(direction IN ('client-to-server', 'server-to-client')),
              message_type TEXT NOT NULL CHECK(message_type IN ('text', 'binary')),
              offset_ms INTEGER NOT NULL,
              payload BLOB NOT NULL,
              PRIMARY KEY (recording_id, frame_index),
              FOREIGN KEY (recording_id) REFERENCES recordings(id) ON DELETE CASCADE
            );

            CREATE INDEX recording_websocket_frames_replay_idx
              ON recording_websocket_frames(recording_id, frame_index);

            PRAGMA user_version = 4;
            "#,
        )
        .unwrap();

        conn.execute(
            r#"
            INSERT INTO recordings (
              match_key,
              request_method,
              request_uri,
              request_query_norm,
              request_headers_json,
              request_body,
              response_status,
              response_headers_json,
              response_body,
              created_at_unix_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            "#,
            params![
                "legacy-v4-key",
                "GET",
                "/api?b=2&a=1",
                "b=2&a=1",
                r#"[["x-request","legacy"]]"#,
                Vec::<u8>::new(),
                200i64,
                r#"[["x-response","legacy"]]"#,
                b"body".to_vec(),
                Recording::now_unix_ms().unwrap(),
            ],
        )
        .unwrap();
        drop(conn);

        let storage = Storage::open(db_path).unwrap();
        let conn = rusqlite::Connection::open(storage.db_path()).unwrap();
        let user_version: i64 = conn.pragma_query_one(None, "user_version").unwrap();
        assert_eq!(user_version, 9);

        let query_norm: String = conn
            .query_row(
                "SELECT request_query_norm FROM recordings WHERE match_key = 'legacy-v4-key'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            query_norm,
            matching::normalized_query_fingerprint(Some("a=1&b=2"))
        );

        let query_param_count: i64 = conn
            .query_row(
                "SELECT request_query_param_count FROM recordings WHERE match_key = 'legacy-v4-key'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(query_param_count, 2);
    }

    #[tokio::test]
    async fn open_migrates_v5_schema_to_v9_query_param_counts() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db_path = temp_dir.path().join("recordings.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();

        conn.execute_batch(
            r#"
            CREATE TABLE recordings (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              match_key TEXT NOT NULL,
              request_method TEXT NOT NULL,
              request_uri TEXT NOT NULL,
              request_query_norm TEXT NOT NULL DEFAULT '',
              request_headers_json TEXT NOT NULL,
              request_body BLOB NOT NULL,
              response_status INTEGER NOT NULL,
              response_headers_json TEXT NOT NULL,
              response_body BLOB NOT NULL,
              created_at_unix_ms INTEGER NOT NULL
            );

            CREATE INDEX recordings_match_key_idx ON recordings(match_key);
            CREATE INDEX recordings_match_key_query_norm_idx
              ON recordings(match_key, request_query_norm, id DESC);

            CREATE TABLE recording_response_chunks (
              recording_id INTEGER NOT NULL,
              chunk_index INTEGER NOT NULL,
              offset_ms INTEGER NOT NULL,
              chunk_body BLOB NOT NULL,
              PRIMARY KEY (recording_id, chunk_index),
              FOREIGN KEY (recording_id) REFERENCES recordings(id) ON DELETE CASCADE
            );

            CREATE INDEX recording_response_chunks_replay_idx
              ON recording_response_chunks(recording_id, chunk_index);

            CREATE TABLE recording_websocket_frames (
              recording_id INTEGER NOT NULL,
              frame_index INTEGER NOT NULL,
              direction TEXT NOT NULL CHECK(direction IN ('client-to-server', 'server-to-client')),
              message_type TEXT NOT NULL CHECK(message_type IN ('text', 'binary')),
              offset_ms INTEGER NOT NULL,
              payload BLOB NOT NULL,
              PRIMARY KEY (recording_id, frame_index),
              FOREIGN KEY (recording_id) REFERENCES recordings(id) ON DELETE CASCADE
            );

            CREATE INDEX recording_websocket_frames_replay_idx
              ON recording_websocket_frames(recording_id, frame_index);

            PRAGMA user_version = 5;
            "#,
        )
        .unwrap();

        let fingerprint_norm = matching::normalized_query_fingerprint(Some("a=1&b=2&c=3"));
        conn.execute(
            r#"
            INSERT INTO recordings (
              match_key,
              request_method,
              request_uri,
              request_query_norm,
              request_headers_json,
              request_body,
              response_status,
              response_headers_json,
              response_body,
              created_at_unix_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            "#,
            params![
                "legacy-v5-fingerprint",
                "GET",
                "/api?a=1&b=2&c=3",
                fingerprint_norm,
                r#"[["x-request","legacy"]]"#,
                Vec::<u8>::new(),
                200i64,
                r#"[["x-response","legacy"]]"#,
                b"body".to_vec(),
                Recording::now_unix_ms().unwrap(),
            ],
        )
        .unwrap();

        conn.execute(
            r#"
            INSERT INTO recordings (
              match_key,
              request_method,
              request_uri,
              request_query_norm,
              request_headers_json,
              request_body,
              response_status,
              response_headers_json,
              response_body,
              created_at_unix_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            "#,
            params![
                "legacy-v5-legacy",
                "GET",
                "/api?b=2&a=1",
                "b=2&a=1",
                r#"[["x-request","legacy"]]"#,
                Vec::<u8>::new(),
                200i64,
                r#"[["x-response","legacy"]]"#,
                b"body".to_vec(),
                Recording::now_unix_ms().unwrap(),
            ],
        )
        .unwrap();
        drop(conn);

        let storage = Storage::open(db_path).unwrap();
        let conn = rusqlite::Connection::open(storage.db_path()).unwrap();
        let user_version: i64 = conn.pragma_query_one(None, "user_version").unwrap();
        assert_eq!(user_version, 9);

        let fingerprint_count: i64 = conn
            .query_row(
                "SELECT request_query_param_count FROM recordings WHERE match_key = 'legacy-v5-fingerprint'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(fingerprint_count, 3);

        let legacy_count: i64 = conn
            .query_row(
                "SELECT request_query_param_count FROM recordings WHERE match_key = 'legacy-v5-legacy'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(legacy_count, 2);

        let fingerprint_index_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM recording_query_param_index WHERE match_key = 'legacy-v5-fingerprint'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(fingerprint_index_count, 3);

        let legacy_index_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM recording_query_param_index WHERE match_key = 'legacy-v5-legacy'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(legacy_index_count, 2);
    }

    #[tokio::test]
    async fn open_migrates_v6_schema_to_v9_query_param_index() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db_path = temp_dir.path().join("recordings.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();

        conn.execute_batch(
            r#"
            CREATE TABLE recordings (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              match_key TEXT NOT NULL,
              request_method TEXT NOT NULL,
              request_uri TEXT NOT NULL,
              request_query_norm TEXT NOT NULL DEFAULT '',
              request_query_param_count INTEGER NOT NULL DEFAULT 0,
              request_headers_json TEXT NOT NULL,
              request_body BLOB NOT NULL,
              response_status INTEGER NOT NULL,
              response_headers_json TEXT NOT NULL,
              response_body BLOB NOT NULL,
              created_at_unix_ms INTEGER NOT NULL
            );

            CREATE INDEX recordings_match_key_idx ON recordings(match_key);
            CREATE INDEX recordings_match_key_query_norm_idx
              ON recordings(match_key, request_query_norm, id DESC);
            CREATE INDEX recordings_match_key_query_param_count_idx
              ON recordings(match_key, request_query_param_count, id DESC);

            CREATE TABLE recording_response_chunks (
              recording_id INTEGER NOT NULL,
              chunk_index INTEGER NOT NULL,
              offset_ms INTEGER NOT NULL,
              chunk_body BLOB NOT NULL,
              PRIMARY KEY (recording_id, chunk_index),
              FOREIGN KEY (recording_id) REFERENCES recordings(id) ON DELETE CASCADE
            );

            CREATE INDEX recording_response_chunks_replay_idx
              ON recording_response_chunks(recording_id, chunk_index);

            CREATE TABLE recording_websocket_frames (
              recording_id INTEGER NOT NULL,
              frame_index INTEGER NOT NULL,
              direction TEXT NOT NULL CHECK(direction IN ('client-to-server', 'server-to-client')),
              message_type TEXT NOT NULL CHECK(message_type IN ('text', 'binary')),
              offset_ms INTEGER NOT NULL,
              payload BLOB NOT NULL,
              PRIMARY KEY (recording_id, frame_index),
              FOREIGN KEY (recording_id) REFERENCES recordings(id) ON DELETE CASCADE
            );

            CREATE INDEX recording_websocket_frames_replay_idx
              ON recording_websocket_frames(recording_id, frame_index);

            PRAGMA user_version = 6;
            "#,
        )
        .unwrap();

        let query_norm = matching::normalized_query_fingerprint(Some("a=1&b=2"));
        conn.execute(
            r#"
            INSERT INTO recordings (
              match_key,
              request_method,
              request_uri,
              request_query_norm,
              request_query_param_count,
              request_headers_json,
              request_body,
              response_status,
              response_headers_json,
              response_body,
              created_at_unix_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            "#,
            params![
                "legacy-v6-key",
                "GET",
                "/api?a=1&b=2",
                query_norm,
                2i64,
                r#"[["x-request","legacy"]]"#,
                Vec::<u8>::new(),
                200i64,
                r#"[["x-response","legacy"]]"#,
                b"body".to_vec(),
                Recording::now_unix_ms().unwrap(),
            ],
        )
        .unwrap();
        drop(conn);

        let storage = Storage::open(db_path).unwrap();
        let conn = rusqlite::Connection::open(storage.db_path()).unwrap();
        let user_version: i64 = conn.pragma_query_one(None, "user_version").unwrap();
        assert_eq!(user_version, 9);

        let index_rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM recording_query_param_index WHERE match_key = 'legacy-v6-key'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(index_rows, 2);
    }

    #[tokio::test]
    async fn migrate_v8_preserves_only_chunks_matching_the_canonical_body() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("recordings.db");
        let storage = Storage::open(db_path.clone()).unwrap();
        for uri in ["abcd", "safe", "longer"] {
            storage
                .insert_recording(test_recording(uri, 1))
                .await
                .unwrap();
        }
        drop(storage);
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "DROP TABLE recording_response_chunks;
             CREATE TABLE recording_response_chunks (
                recording_id INTEGER, chunk_index INTEGER, offset_ms INTEGER, chunk_body BLOB,
                PRIMARY KEY (recording_id, chunk_index)
             );
             INSERT INTO recording_response_chunks VALUES
                (1, 1, 42, X'6364'), (1, 0, 0, X'6162'),
                (2, 0, 0, X'6c65616b'), (3, 0, 0, X'6c6f');
             PRAGMA user_version = 8;",
        )
        .unwrap();
        drop(conn);
        let storage = Storage::open(db_path.clone()).unwrap();
        assert_eq!(
            storage.get_response_chunks(1).await.unwrap(),
            vec![
                ResponseChunk {
                    chunk_index: 0,
                    offset_ms: 0,
                    end: 2
                },
                ResponseChunk {
                    chunk_index: 1,
                    offset_ms: 42,
                    end: 4
                },
            ]
        );
        assert_eq!(
            storage
                .get_recording_by_id(2)
                .await
                .unwrap()
                .unwrap()
                .response_body,
            b"safe"
        );
        assert!(storage.get_response_chunks(2).await.unwrap().is_empty());
        assert!(storage.get_response_chunks(3).await.unwrap().is_empty());
        let conn = rusqlite::Connection::open(db_path).unwrap();
        let columns: String = conn
            .query_row(
                "SELECT group_concat(name) FROM pragma_table_info('recording_response_chunks')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(columns, "recording_id,chunk_index,offset_ms,end_offset");
    }

    #[tokio::test]
    async fn open_migrates_v7_to_v9_without_losing_recordings() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db_path = temp_dir.path().join("recordings.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
                CREATE TABLE IF NOT EXISTS recordings (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  match_key TEXT NOT NULL,
                  request_method TEXT NOT NULL,
                  request_uri TEXT NOT NULL,
                  request_query_norm TEXT NOT NULL DEFAULT '',
                  request_query_param_count INTEGER NOT NULL DEFAULT 0,
                  request_headers_json TEXT NOT NULL,
                  request_body BLOB NOT NULL,
                  response_status INTEGER NOT NULL,
                  response_headers_json TEXT NOT NULL,
                  response_body BLOB NOT NULL,
                  created_at_unix_ms INTEGER NOT NULL
                );

                INSERT INTO recordings (
                    id, match_key, request_method, request_uri, request_headers_json,
                    request_body, response_status, response_headers_json, response_body, created_at_unix_ms
                ) VALUES (42, 'legacy', 'POST', '/predict', '[]', X'01', 200, '[["x-bin",[255]]]', X'00FF', 123);
                CREATE TABLE recording_response_chunks (
                    recording_id INTEGER, chunk_index INTEGER, offset_ms INTEGER, chunk_body BLOB
                );
                PRAGMA user_version = 7;
            "#,
        ).unwrap();
        drop(conn);

        let storage = Storage::open(db_path.clone()).unwrap();
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let version: i64 = conn.pragma_query_one(None, "user_version").unwrap();
        assert_eq!(
            version, 9,
            "existing v7 databases must upgrade to schema v9"
        );
        let recording = storage.get_recording_by_id(42).await.unwrap().unwrap();
        assert!(recording.response_trailers.is_empty());
        assert_eq!(recording.match_key, "legacy");
        assert_eq!(recording.request_body, [1]);
        assert_eq!(
            recording.response_headers,
            [("x-bin".to_owned(), vec![255])]
        );
        assert_eq!(recording.response_body, [0, 255]);
        assert_eq!(recording.created_at_unix_ms, 123);
        drop(storage);
        let reopened = Storage::open(db_path).unwrap();
        assert_eq!(
            reopened.get_recording_by_id(42).await.unwrap(),
            Some(recording)
        );
    }

    #[tokio::test]
    async fn session_manager_lists_create_and_delete_sessions() {
        let temp_dir = tempfile::tempdir().unwrap();
        let manager = SessionManager::new(temp_dir.path().to_path_buf());

        assert_eq!(manager.list_sessions().await.unwrap(), Vec::<String>::new());

        manager.create_session("default").await.unwrap();
        manager.create_session("staging").await.unwrap();

        let mut sessions = manager.list_sessions().await.unwrap();
        sessions.sort();
        assert_eq!(sessions, vec!["default".to_owned(), "staging".to_owned()]);
        assert!(
            temp_dir
                .path()
                .join("staging")
                .join("recordings.db")
                .exists()
        );

        manager.delete_session("default").await.unwrap();
        let sessions = manager.list_sessions().await.unwrap();
        assert_eq!(sessions, vec!["staging".to_owned()]);
    }

    #[tokio::test]
    async fn session_manager_rejects_invalid_duplicate_and_missing_sessions() {
        let temp_dir = tempfile::tempdir().unwrap();
        let manager = SessionManager::new(temp_dir.path().to_path_buf());

        let err = manager.create_session("..").await.unwrap_err();
        assert_eq!(
            err,
            SessionManagerError::InvalidName("session name cannot be `.` or `..`".to_owned())
        );

        manager.create_session("default").await.unwrap();
        let err = manager.create_session("default").await.unwrap_err();
        assert_eq!(
            err,
            SessionManagerError::AlreadyExists("default".to_owned())
        );

        let err = manager.delete_session("missing").await.unwrap_err();
        assert_eq!(err, SessionManagerError::NotFound("missing".to_owned()));
    }

    #[tokio::test]
    async fn session_manager_open_session_storage_requires_existing_session() {
        let temp_dir = tempfile::tempdir().unwrap();
        let manager = SessionManager::new(temp_dir.path().to_path_buf());

        let err = manager.open_session_storage("missing").await.unwrap_err();
        assert_eq!(err, SessionManagerError::NotFound("missing".to_owned()));

        manager.create_session("default").await.unwrap();
        let storage = manager.open_session_storage("default").await.unwrap();
        assert!(storage.db_path().exists());
    }

    #[tokio::test]
    async fn session_manager_from_config_propagates_max_recordings() {
        let temp_dir = tempfile::tempdir().unwrap();
        let config = Config::from_toml_str(&format!(
            r#"
[proxy]
listen = "127.0.0.1:0"

[storage]
path = "{}"
max_recordings = 1
"#,
            temp_dir.path().display()
        ))
        .unwrap();

        let manager = SessionManager::from_config(&config).unwrap().unwrap();
        manager.create_session("default").await.unwrap();
        let storage = manager.open_session_storage("default").await.unwrap();

        let first = test_recording("/one", Recording::now_unix_ms().unwrap());
        let mut second = test_recording("/two", first.created_at_unix_ms + 1);
        second.match_key = "manager-retention-key".to_owned();

        storage.insert_recording(first).await.unwrap();
        storage.insert_recording(second).await.unwrap();

        let summaries = storage.list_recordings(0, 10).await.unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].request_uri, "/two");
    }

    #[tokio::test]
    async fn session_manager_from_config_propagates_max_age_hours() {
        let temp_dir = tempfile::tempdir().unwrap();
        let config = Config::from_toml_str(&format!(
            r#"
[proxy]
listen = "127.0.0.1:0"

[storage]
path = "{}"
max_age_hours = 1
"#,
            temp_dir.path().display()
        ))
        .unwrap();

        let manager = SessionManager::from_config(&config).unwrap().unwrap();
        manager.create_session("default").await.unwrap();
        let storage = manager.open_session_storage("default").await.unwrap();

        let now_unix_ms = Recording::now_unix_ms().unwrap();
        let stale = test_recording("/stale", now_unix_ms - (2 * 60 * 60 * 1_000));
        let mut fresh = test_recording("/fresh", now_unix_ms - (10 * 60 * 1_000));
        fresh.match_key = "manager-retention-fresh".to_owned();

        storage.insert_recording(stale).await.unwrap();
        storage.insert_recording(fresh).await.unwrap();

        let summaries = storage.list_recordings(0, 10).await.unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].request_uri, "/fresh");
    }
}
