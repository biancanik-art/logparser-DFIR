//! Backend-owned Unified Timeline Query and Session Layer
//!
//! Provides complete cross-file evidence timeline construction, deterministic
//! total ordering, keyset/page streaming, remote pagination, and bounded exports
//! without silent SQL caps or frontend memory exhaustion.

use crate::commands::{BatchFileHit, BatchIndicatorResult, FileTarget};
use crate::db::{self, ColumnMeta};
use crate::intel::analyst::{self, CorrelatedTimelineEvent};
use crate::intel::time;
use anyhow::Result;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager};

static SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);
static ACTIVE_CANCELLATIONS: Mutex<Option<HashSet<String>>> = Mutex::new(None);

fn is_session_cancelled(session_id: &str) -> bool {
    if let Ok(guard) = ACTIVE_CANCELLATIONS.lock() {
        if let Some(set) = guard.as_ref() {
            return set.contains(session_id);
        }
    }
    false
}

fn set_session_cancelled(session_id: &str) {
    if let Ok(mut guard) = ACTIVE_CANCELLATIONS.lock() {
        let set = guard.get_or_insert_with(HashSet::new);
        set.insert(session_id.to_string());
    }
}

fn clear_session_cancellation(session_id: &str) {
    if let Ok(mut guard) = ACTIVE_CANCELLATIONS.lock() {
        if let Some(set) = guard.as_mut() {
            set.remove(session_id);
        }
    }
}

fn default_include_undated() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineFilter {
    pub field: String,
    pub operator: String, // "contains", "equals", "starts_with", "ends_with"
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineQuerySpec {
    pub targets: Vec<FileTarget>,
    #[serde(default)]
    pub indicators: Vec<String>,
    #[serde(default)]
    pub from_epoch: Option<i64>,
    #[serde(default)]
    pub to_epoch: Option<i64>,
    #[serde(default)]
    pub quick_search: Option<String>,
    #[serde(default)]
    pub column_filters: Vec<TimelineFilter>,
    #[serde(default = "default_include_undated")]
    pub include_undated: bool,
    #[serde(default)]
    pub sort_column: Option<String>,
    #[serde(default)]
    pub sort_desc: bool,
    #[serde(default)]
    pub time_rule: time::HuntTimeRule,
    #[serde(default)]
    pub source_time_rules: HashMap<String, time::HuntTimeRule>,
    #[serde(default = "default_include_undated")]
    pub match_any_timestamp_field: bool,
    #[serde(default)]
    pub include_access_time: bool,
    #[serde(default)]
    pub hide_benign_noise: bool,
    #[serde(default)]
    pub fse_high_risk_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceCoverageError {
    pub source_path: String,
    pub sheet: Option<String>,
    pub error_message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineBuildProgress {
    pub session_id: String,
    pub sources_completed: usize,
    pub total_sources: usize,
    pub rows_examined: usize,
    pub matches_found: usize,
    pub current_source: String,
    pub phase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineBuildResult {
    pub session_id: String,
    pub total_matches: usize,
    pub total_sources: usize,
    pub successful_sources: usize,
    pub per_source_counts: HashMap<String, usize>,
    pub source_errors: Vec<SourceCoverageError>,
    pub coverage_status: String, // "complete" or "partial"
    pub build_duration_ms: u64,
    pub snapshot_id: String,
    pub indicator_results: Vec<BatchIndicatorResult>,
    pub undated_matches: usize,
    pub source_time_coverage: Vec<SourceTimeCoverage>,
    pub heuristically_filtered_rows: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceTimeCoverage {
    pub source_path: String,
    pub sheet: String,
    pub timezone: Option<String>,
    pub date_convention: Option<String>,
    pub examiner_year: Option<i32>,
    pub timestamp_fields: Vec<String>,
    pub dated_matches: usize,
    pub unresolved_matches: usize,
    #[serde(default)]
    pub unresolved_excluded: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelinePageResponse {
    pub session_id: String,
    pub page: usize,
    pub page_size: usize,
    pub total_count: usize,
    pub events: Vec<CorrelatedTimelineEvent>,
    pub has_more: bool,
    pub coverage_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineExportResult {
    pub dest_path: String,
    pub total_exported: usize,
    pub sheets_created: usize,
    pub manifest_sheet: String,
}

/// Resolves the storage directory for active timeline session databases.
pub fn get_sessions_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let app_data = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("Failed to resolve app local data dir: {e}"))?;
    let sessions_dir = app_data.join("timeline_sessions");
    if !sessions_dir.exists() {
        fs::create_dir_all(&sessions_dir)
            .map_err(|e| format!("Failed to create sessions dir {}: {e}", sessions_dir.display()))?;
    }
    Ok(sessions_dir)
}

pub fn get_session_db_path(app: &AppHandle, session_id: &str) -> Result<PathBuf, String> {
    let sanitized_id: String = session_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if sanitized_id.is_empty() || sanitized_id != session_id {
        return Err("Invalid session ID format".to_string());
    }
    let dir = get_sessions_dir(app)?;
    Ok(dir.join(format!("{sanitized_id}.db")))
}

fn remove_session_files(session_db_path: &Path) {
    let _ = fs::remove_file(session_db_path);
    let _ = fs::remove_file(session_db_path.with_extension("db-wal"));
    let _ = fs::remove_file(session_db_path.with_extension("db-shm"));
}

fn init_session_db(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA temp_store = MEMORY;

         CREATE TABLE IF NOT EXISTS session_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS timeline_events (
             stable_event_id TEXT PRIMARY KEY,
             source_path TEXT NOT NULL,
             file_name TEXT NOT NULL,
             sheet_name TEXT,
             source_row_num INTEGER NOT NULL,
             epoch_ms INTEGER,
             subsec_nanos INTEGER NOT NULL DEFAULT 0,
             time_status INTEGER NOT NULL, -- 0 for dated, 1 for undated/unresolved
             utc_text TEXT,
             user TEXT,
             host TEXT,
             action TEXT,
             details TEXT,
             mitre_tags TEXT,
             raw_fields_json TEXT
         );
         CREATE TABLE IF NOT EXISTS unresolved_timestamps (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             source_path TEXT NOT NULL,
             file_name TEXT NOT NULL,
             sheet_name TEXT,
             source_row_num INTEGER NOT NULL,
             original_stamp TEXT,
             resolution_status TEXT NOT NULL,
             applied_timezone TEXT,
             ambiguous_utc_1 TEXT,
             ambiguous_utc_2 TEXT,
             included_in_timeline INTEGER NOT NULL DEFAULT 0,
             raw_summary TEXT
         );

         CREATE INDEX IF NOT EXISTS idx_timeline_chrono ON timeline_events (
             time_status ASC, epoch_ms ASC, subsec_nanos ASC, file_name ASC, source_row_num ASC
         );
         CREATE INDEX IF NOT EXISTS idx_timeline_chrono_desc ON timeline_events (
             time_status ASC, epoch_ms DESC, subsec_nanos DESC, file_name ASC, source_row_num ASC
         );
         CREATE INDEX IF NOT EXISTS idx_timeline_source ON timeline_events (source_path, source_row_num);
         CREATE INDEX IF NOT EXISTS idx_timeline_user ON timeline_events (user);
         CREATE INDEX IF NOT EXISTS idx_timeline_host ON timeline_events (host);
         CREATE INDEX IF NOT EXISTS idx_timeline_action ON timeline_events (action);"
    )?;
    let _ = conn.execute("ALTER TABLE timeline_events ADD COLUMN subsec_nanos INTEGER NOT NULL DEFAULT 0", []);
    Ok(())
}

/// Collects all candidate rows for a single source file without prefix limits.
fn find_candidate_rows_complete(
    conn: &Connection,
    columns: &[ColumnMeta],
    keywords: &[String],
) -> Result<Vec<(i64, Vec<usize>)>> {
    if keywords.is_empty() {
        let mut stmt = conn.prepare("SELECT row_num FROM rows ORDER BY row_num ASC")?;
        let mut rows = stmt.query_map([], |r| Ok((r.get(0)?, Vec::new())))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if table_exists(conn, "_parse_failures")? {
            let mut stmt = conn.prepare("SELECT id FROM _parse_failures ORDER BY id")?;
            for row in stmt.query_map([], |r| r.get::<_, i64>(0))? {
                rows.push((-row?, Vec::new()));
            }
        }
        return Ok(rows);
    }
    let mut rows = Vec::new();
    crate::intel::universal_ioc::visit_hunt_matches(conn, columns, keywords, |row, hits| {
        rows.push((row, hits.to_vec()));
    })?;
    Ok(rows)
}

fn failure_event(conn: &Connection, id: i64, target: &FileTarget, file_name: &str) -> Result<CorrelatedTimelineEvent> {
    let (record_num, payload, error): (i64, String, String) = conn.query_row(
        "SELECT record_num, COALESCE(raw_payload,''), error_message FROM _parse_failures WHERE id=?1",
        [-id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    let raw_fields = HashMap::from([
        ("raw_evidence".into(), payload.clone()),
        ("parse_error".into(), error),
        ("source_record_num".into(), record_num.to_string()),
        ("stamp_status".into(), "unresolved_parse_failure".into()),
    ]);
    Ok(CorrelatedTimelineEvent {
        file_name: file_name.into(), path: target.path.clone(), row_num: id,
        epoch_ms: None, utc_text: None, user: None, host: None,
        action: Some("Retained parse failure".into()), details: Some(payload),
        mitre_tags: Vec::new(), raw_fields, platform: None,
        log_source: Some("parse_failure".into()),
    })
}

fn session_coverage(conn: &Connection) -> String {
    conn.query_row("SELECT value FROM session_metadata WHERE key='coverage_status'", [], |r| r.get(0))
        .unwrap_or_else(|_| "unknown".into())
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool> {
    let mut stmt = conn.prepare_cached("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1")?;
    let mut rows = stmt.query([name])?;
    Ok(rows.next()?.is_some())
}

fn row_time_available(conn: &Connection) -> Result<bool> {
    if !table_exists(conn, "_row_time")? {
        return Ok(false);
    }
    let mut stmt = conn.prepare_cached("SELECT 1 FROM _row_time LIMIT 1")?;
    let mut rows = stmt.query([])?;
    Ok(rows.next()?.is_some())
}

/// Prepares and populates a backend-owned complete timeline session.
pub fn prepare_timeline_session_core(
    app: &AppHandle,
    spec: &TimelineQuerySpec,
    session_id: &str,
    session_db_path: &Path,
) -> Result<TimelineBuildResult, String> {
    prepare_timeline_session_with_progress(spec, session_id, session_db_path, |progress| {
        let _ = app.emit("timeline-build-progress", progress);
    })
}

/// Headless entry point for preparing a timeline session without requiring a Tauri AppHandle.
pub fn prepare_timeline_session_headless(
    spec: &TimelineQuerySpec,
    session_id: &str,
    session_db_path: &Path,
) -> Result<TimelineBuildResult, String> {
    prepare_timeline_session_with_progress(spec, session_id, session_db_path, |_| {})
}

fn prepare_timeline_session_with_progress<F: Fn(TimelineBuildProgress)>(
    spec: &TimelineQuerySpec,
    session_id: &str,
    session_db_path: &Path,
    emit_progress: F,
) -> Result<TimelineBuildResult, String> {
    let start_time = Instant::now();
    clear_session_cancellation(session_id);

    // If an existing session db exists with this name, remove it first
    if session_db_path.exists() {
        let _ = fs::remove_file(session_db_path);
    }

    let mut session_conn = Connection::open(session_db_path)
        .map_err(|e| format!("Failed to open session db {}: {e}", session_db_path.display()))?;
    init_session_db(&session_conn).map_err(|e| format!("Failed to init session db: {e}"))?;

    time::HuntTimePolicy::new(&spec.time_rule).map_err(|e| format!("Invalid workspace time rule: {e}"))?;
    for (path, rule) in &spec.source_time_rules {
        time::HuntTimePolicy::new(rule).map_err(|e| format!("Invalid source time rule for {path}: {e}"))?;
    }
    let mut source_time_coverage = Vec::new();
    let mut heuristically_filtered_rows = 0usize;
    let total_sources = spec.targets.len();
    let mut successful_sources = 0;
    let mut total_matches = 0;
    let mut rows_examined = 0;
    let mut per_source_counts: HashMap<String, usize> = HashMap::new();
    let mut source_errors: Vec<SourceCoverageError> = Vec::new();

    let clean_indicators: Vec<String> = spec
        .indicators
        .iter()
        .map(|i| i.trim().to_string())
        .filter(|i| !i.is_empty())
        .collect();

    crate::intel::universal_ioc::HuntMatcher::compile(&clean_indicators)
        .map_err(|e| format!("Invalid hunt indicators: {e}"))?;
    let mut indicator_results: Vec<BatchIndicatorResult> = clean_indicators.iter().map(|indicator| BatchIndicatorResult {
        indicator: indicator.clone(),
        indicator_type: crate::intel::universal_ioc::hunt_indicator_type(indicator).0.as_str().to_string(),
        total_matches: 0, file_hits: Vec::new(),
    }).collect();
    let mut undated_matches = 0usize;
    let mut unresolved_diag_count = 0usize;
    for (src_idx, target) in spec.targets.iter().enumerate() {
        if is_session_cancelled(session_id) {
            let _ = session_conn.close();
            remove_session_files(session_db_path);
            return Err("Timeline query build was cancelled by examiner.".to_string());
        }

        let file_name = Path::new(&target.path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| target.path.clone());

        let (sheet_name, db_path) = match target.ensure_cached_db() {
            Ok(pair) => pair,
            Err(e) => {
                source_errors.push(SourceCoverageError {
                    source_path: target.path.clone(),
                    sheet: target.sheet.clone(),
                    error_message: format!("Failed to ensure cache: {e}"),
                });
                continue;
            }
        };

        if !db_path.exists() {
            source_errors.push(SourceCoverageError {
                source_path: target.path.clone(),
                sheet: target.sheet.clone(),
                error_message: "Cache database file does not exist on disk".to_string(),
            });
            continue;
        }

        let mut source_conn = match db::open(&db_path) {
            Ok(c) => c,
            Err(e) => {
                source_errors.push(SourceCoverageError {
                    source_path: target.path.clone(),
                    sheet: target.sheet.clone(),
                    error_message: format!("Failed to open cache database: {e}"),
                });
                continue;
            }
        };

        let columns = match db::load_columns(&source_conn) {
            Ok(cols) => cols,
            Err(e) => {
                source_errors.push(SourceCoverageError {
                    source_path: target.path.clone(),
                    sheet: target.sheet.clone(),
                    error_message: format!("Failed to load columns: {e}"),
                });
                continue;
            }
        };

        // Bind examiner mappings to their source, and resolve UTC within this
        // session without replacing original values or trusting legacy UTC guesses.
        let (bound_column, stored_rule) = match time::validated_hunt_time_rule(&source_conn, &columns) {
            Ok(binding) => binding,
            Err(e) => {
                source_errors.push(SourceCoverageError {
                    source_path: target.path.clone(), sheet: Some(sheet_name.clone()),
                    error_message: format!("Existing timestamp normalization not reused: {e}"),
                });
                (None, time::HuntTimeRule::default())
            }
        };
        let fallback = stored_rule.overlay(&spec.time_rule);
        let override_rule = spec.source_time_rules.get(&target.path).or_else(|| {
            let norm = target.path.replace('\\', "/");
            spec.source_time_rules.iter().find_map(|(k, v)| (k.replace('\\', "/") == norm).then_some(v))
        });
        let source_rule_applied = override_rule.as_ref().is_some_and(|r| r.timezone.is_some())
            || stored_rule.timezone.is_some();
        let source_rule = override_rule
            .map(|r| r.overlay(&fallback)).unwrap_or(fallback);
        let time_policy = time::HuntTimePolicy::new(&source_rule)
            .map_err(|e| format!("Time rule for {}: {e}", target.path))?;
        let primary = bound_column.or_else(|| time::resolved_timestamp_column(&source_conn, &columns).ok().map(|c| c.sql_name));
        let mut timestamp_fields = Vec::new();
        if let Some(primary) = primary { timestamp_fields.push(primary); }
        if columns.iter().any(|c| c.sql_name == "norm_time") && !timestamp_fields.iter().any(|c| c == "norm_time") {
            timestamp_fields.push("norm_time".into());
        }
        if spec.match_any_timestamp_field {
            for field in analyst::candidate_timestamp_columns_with_options(&source_conn, &columns, spec.include_access_time) {
                if !timestamp_fields.contains(&field) { timestamp_fields.push(field); }
            }
        }
        if !spec.include_access_time {
            timestamp_fields.retain(|field| {
                let orig = columns.iter().find(|c| c.sql_name == *field)
                    .map(|c| c.original_name.as_str()).unwrap_or(field.as_str());
                !analyst::is_access_timestamp_name(orig)
            });
        }
        timestamp_fields.retain(|name| {
            let n = name.to_ascii_lowercase();
            // Derived diagnostics and collection/import times are not activity times.
            !["original_stamp", "stamp_status", "year_hint", "previous_stamp_hint", "journal_monotonic_us",
                "source_monotonic_timestamp", "raw_evidence", "occurred_at", "ingested_at", "imported_at", "completed_at"].contains(&n.as_str())
                && !n.contains("acquisition") && !n.contains("collection_time") && !n.contains("timestamp_status")
                && !n.contains("monotonic") && !n.ends_with("_format")
        });
        let mut time_coverage = SourceTimeCoverage {
            source_path: target.path.clone(), sheet: sheet_name.clone(), timezone: source_rule.timezone.clone(),
            date_convention: source_rule.date_convention.clone(), examiner_year: source_rule.year,
            timestamp_fields: timestamp_fields.clone(), dated_matches: 0, unresolved_matches: 0, unresolved_excluded: 0,
        };

        let candidate_rows = match find_candidate_rows_complete(&source_conn, &columns, &clean_indicators) {
            Ok(rows) => rows,
            Err(e) => {
                source_errors.push(SourceCoverageError {
                    source_path: target.path.clone(),
                    sheet: target.sheet.clone(),
                    error_message: format!("Candidate row query failed: {e}"),
                });
                continue;
            }
        };

        rows_examined += candidate_rows.len();

        let mut source_match_count = 0;
        let mut source_counts = vec![0i64; indicator_results.len()];
        let mut source_samples = vec![Vec::<i64>::new(); indicator_results.len()];
        let mut extraction_incomplete = false;
        if columns.iter().any(|c| c.sql_name == "artifact_kind") {
            let raw_only: i64 = source_conn.query_row(
                "SELECT COUNT(*) FROM rows WHERE artifact_kind='extracted_binary_string'", [], |r| r.get(0)
            ).map_err(|e| format!("Cannot inspect raw-only coverage for {}: {e}", target.path))?;
            if raw_only > 0 {
                source_errors.push(SourceCoverageError { source_path: target.path.clone(), sheet: Some(sheet_name.clone()),
                    error_message: format!("{raw_only} binary string records; this is raw string coverage, not complete structured artifact parsing") });
            } else if columns.iter().any(|c| c.sql_name == "string_encoding") {
                let total_rows: i64 = source_conn.query_row("SELECT COUNT(*) FROM rows", [], |r| r.get(0)).unwrap_or(0);
                if total_rows == 0 {
                    source_errors.push(SourceCoverageError { source_path: target.path.clone(), sheet: Some(sheet_name.clone()),
                        error_message: "0 extracted binary strings; binary artifact not structured-parsed".into() });
                }
            }
        }
        // A retained parse failure is searchable, but cannot certify full parsing.
        if table_exists(&source_conn, "_parse_failures").unwrap_or(false) {
            let failures: i64 = source_conn.query_row("SELECT COUNT(*) FROM _parse_failures", [], |r| r.get(0))
                .map_err(|e| format!("Cannot inspect parse coverage for {}: {e}", target.path))?;
            if failures > 0 {
                source_errors.push(SourceCoverageError {
                    source_path: target.path.clone(), sheet: Some(sheet_name.clone()),
                    error_message: format!("{failures} retained parse/read failures; raw payloads searched when available"),
                });
            }
        }
        let chunk_size = 5000;

        for chunk in candidate_rows.chunks(chunk_size) {
            if is_session_cancelled(session_id) {
                let _ = session_conn.close();
                remove_session_files(session_db_path);
                return Err("Timeline query build was cancelled by examiner.".to_string());
            }

            let positive: Vec<i64> = chunk.iter().filter_map(|(id, _)| (*id > 0).then_some(*id)).collect();
            let hit_map: HashMap<i64, &[usize]> = chunk.iter().map(|(id, hits)| (*id, hits.as_slice())).collect();
            let mut events = analyst::extract_correlated_events_for_rows(
                &source_conn, &columns, &positive, &file_name, &target.path,
            );
            if events.len() != positive.len() { extraction_incomplete = true; }
            for (id, _) in chunk.iter().filter(|(id, _)| *id < 0) {
                events.push(failure_event(&source_conn, *id, target, &file_name)
                    .map_err(|e| format!("Read retained failure {}:{}: {e}", target.path, id))?);
            }

            let tx = session_conn
                .transaction()
                .map_err(|e| format!("Session transaction error: {e}"))?;

            {
                let mut insert_stmt = tx
                    .prepare_cached(
                        "INSERT OR REPLACE INTO timeline_events (
                             stable_event_id, source_path, file_name, sheet_name,
                             source_row_num, epoch_ms, subsec_nanos, time_status, utc_text,
                             user, host, action, details, mitre_tags, raw_fields_json
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                    )
                    .map_err(|e| format!("Prepare insert error: {e}"))?;
                let mut insert_unresolved_stmt = tx
                    .prepare_cached(
                        "INSERT INTO unresolved_timestamps (
                             source_path, file_name, sheet_name, source_row_num,
                             original_stamp, resolution_status, applied_timezone,
                             ambiguous_utc_1, ambiguous_utc_2, included_in_timeline, raw_summary
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    )
                    .map_err(|e| format!("Prepare unresolved insert error: {e}"))?;

                for mut ev in events {
                    if clean_indicators.is_empty() && ev.row_num > 0 {
                        let hide_noise = spec.hide_benign_noise && ev.raw_fields.get("norm_noise").is_some_and(|s| !s.trim().is_empty());
                        let hide_low_risk = spec.fse_high_risk_only && analyst::is_fse_table(&columns)
                            && !analyst::row_matches_fse_high_risk(&source_conn, ev.row_num, &analyst::fse_path_columns(&columns));
                        if hide_noise || hide_low_risk {
                            heuristically_filtered_rows += 1;
                            continue;
                        }
                    }
                    let status = ev.raw_fields.get("stamp_status").map(String::as_str).unwrap_or("");
                    let mut resolved = Vec::<(String, time::HuntResolvedStamp)>::new();
                    let mut diag_status: Option<String> = None;
                    let mut diag_tz: Option<String> = source_rule.timezone.clone();
                    let mut diag_cands: Option<[String; 2]> = ev.raw_fields.get("ambiguous_utc_candidates")
                        .and_then(|s| serde_json::from_str::<[String; 2]>(s).ok());
                    let mut record_outcome = |outcome: time::HuntResolutionOutcome, field_name: String| {
                        match outcome {
                            time::HuntResolutionOutcome::Resolved(stamp) => {
                                resolved.push((field_name, stamp));
                            }
                            time::HuntResolutionOutcome::AmbiguousDst { candidates, timezone, year_supplied } => {
                                diag_cands = Some(candidates);
                                diag_tz = Some(timezone);
                                diag_status = Some(if year_supplied { "examiner_supplied_year;ambiguous_dst".into() } else { "ambiguous_dst".into() });
                            }
                            time::HuntResolutionOutcome::NonexistentDst { timezone, year_supplied } => {
                                diag_tz = Some(timezone);
                                diag_status = Some(if year_supplied { "examiner_supplied_year;nonexistent_dst".into() } else { "nonexistent_dst".into() });
                            }
                            time::HuntResolutionOutcome::UnknownTimezone { .. } => {
                                diag_status.get_or_insert_with(|| "unknown_timezone".into());
                            }
                            time::HuntResolutionOutcome::UnknownYear => {
                                diag_status.get_or_insert_with(|| "unknown_year".into());
                            }
                            time::HuntResolutionOutcome::InvalidTimestamp => {
                                diag_status.get_or_insert_with(|| "invalid_timestamp".into());
                            }
                            time::HuntResolutionOutcome::MissingTimestamp => {
                                diag_status.get_or_insert_with(|| "missing_timestamp".into());
                            }
                        }
                    };
                    if matches!(status, "unresolved_local" | "unresolved_year" | "ambiguous_dst" | "nonexistent_dst") {
                        if let Some(original) = ev.raw_fields.get("original_stamp").cloned() {
                            let outcome = time_policy.resolve_detailed(
                                &original,
                                ev.row_num,
                                false,
                                status == "unresolved_year",
                                source_rule_applied,
                            );
                            record_outcome(outcome, "original_stamp".into());
                        } else if status == "ambiguous_dst" || status == "nonexistent_dst" {
                            diag_status = Some(status.to_string());
                        }
                    } else if !status.starts_with("unresolved") && status != "continuation_undated" {
                        for field in &timestamp_fields {
                            let col = columns.iter().find(|c| c.sql_name == *field);
                            let name = col.map(|c| c.original_name.as_str()).unwrap_or(field);
                            let Some(value) = ev.raw_fields.get(name).or_else(|| ev.raw_fields.get(field)).cloned() else { continue; };
                            let label = name.to_ascii_lowercase();
                            let declared_utc = label.ends_with("_utc") || label.contains("(utc)") || label == "utctime" || label == "utc_time";
                            let outcome = time_policy.resolve_detailed(&value, ev.row_num, declared_utc, false, source_rule_applied);
                            record_outcome(outcome, name.to_string());
                        }
                    } else {
                        diag_status = Some(status.to_string());
                    }
                    let in_window = |epoch: i64| spec.from_epoch.is_none_or(|from| epoch >= from) && spec.to_epoch.is_none_or(|to| epoch <= to);
                    let selected = if spec.from_epoch.is_some() || spec.to_epoch.is_some() {
                        resolved.iter().find(|(_, stamp)| in_window(stamp.epoch_ms))
                    } else { resolved.first() };
                    if selected.is_none() && !resolved.is_empty() { continue; }
                    ev.epoch_ms = selected.map(|(_, stamp)| stamp.epoch_ms);
                    let subsec_nanos = selected.map(|(_, stamp)| stamp.subsec_nanos as i64).unwrap_or(0);
                    ev.utc_text = selected.map(|(_, stamp)| stamp.utc_text.clone());
                    let resolved_status_str;
                    if let Some((field, stamp)) = selected {
                        ev.raw_fields.insert("hunt_timestamp_field".into(), field.clone());
                        ev.raw_fields.insert("hunt_timestamp_status".into(), stamp.status.clone());
                        if let Some(zone) = &stamp.timezone { ev.raw_fields.insert("hunt_timezone".into(), zone.clone()); }
                        ev.raw_fields.insert("hunt_resolved_timestamps".into(), serde_json::to_string(&resolved).map_err(|e| e.to_string())?);
                        resolved_status_str = stamp.status.clone();
                    } else {
                        resolved_status_str = diag_status.clone().unwrap_or_else(|| {
                            if status.is_empty() { "missing_timestamp".into() } else { status.to_string() }
                        });
                        ev.raw_fields.insert("hunt_timestamp_status".into(), resolved_status_str.clone());
                        if let Some(ref cands) = diag_cands {
                            if let Ok(json) = serde_json::to_string(cands) {
                                ev.raw_fields.insert("hunt_ambiguous_utc_candidates".into(), json);
                            }
                        }
                        if let Some(ref tz) = diag_tz {
                            ev.raw_fields.entry("hunt_timezone".into()).or_insert_with(|| tz.clone());
                        }
                    }
                    let epoch = ev.epoch_ms;
                    let is_binary_row = ev.raw_fields.get("artifact_kind").map(String::as_str) == Some("extracted_binary_string");
                    let is_excluded_undated = epoch.is_none() && (!spec.include_undated || (clean_indicators.is_empty()
                        && (spec.from_epoch.is_some() || spec.to_epoch.is_some())));
                    if epoch.is_none() && (!is_binary_row || diag_cands.is_some()) {
                        let is_priority_diag = diag_cands.is_some() || matches!(
                            resolved_status_str.as_str(),
                            "ambiguous_dst" | "nonexistent_dst" | "examiner_supplied_year;ambiguous_dst" | "examiner_supplied_year;nonexistent_dst"
                        );
                        if is_priority_diag || unresolved_diag_count < EXCEL_SHEET_ROW_LIMIT {
                            unresolved_diag_count += 1;
                            let orig_stamp = ev.raw_fields.get("original_stamp").cloned()
                                .or_else(|| ev.raw_fields.get("timestamp").cloned());
                            let raw_summary: String = ev.details.as_deref()
                                .or_else(|| ev.raw_fields.get("raw_line").map(String::as_str))
                                .unwrap_or("")
                                .chars().take(500).collect();
                            let (c1, c2) = match &diag_cands {
                                Some([a, b]) => (Some(a.as_str()), Some(b.as_str())),
                                None => (None, None),
                            };
                            insert_unresolved_stmt.execute(params![
                                ev.path,
                                ev.file_name,
                                sheet_name,
                                ev.row_num,
                                orig_stamp,
                                resolved_status_str,
                                diag_tz,
                                c1,
                                c2,
                                if is_excluded_undated { 0i64 } else { 1i64 },
                                raw_summary,
                            ]).map_err(|e| format!("Insert unresolved diagnostic error: {e}"))?;
                        }
                    }
                    if is_excluded_undated {
                        time_coverage.unresolved_excluded += 1;
                        continue;
                    }
                    if let Some(from_ep) = spec.from_epoch {
                        if let Some(ep) = epoch {
                            if ep < from_ep {
                                continue;
                            }
                        } else if !spec.include_undated {
                            continue;
                        }
                    }
                    if let Some(to_ep) = spec.to_epoch {
                        if let Some(ep) = epoch {
                            if ep > to_ep {
                                continue;
                            }
                        } else if !spec.include_undated {
                            continue;
                        }
                    }

                    if epoch.is_none() && !spec.include_undated { continue; }
                    if epoch.is_none() {
                        undated_matches += 1;
                        time_coverage.unresolved_matches += 1;
                    } else { time_coverage.dated_matches += 1; }
                    let time_status = if epoch.is_some() { 0 } else { 1 };
                    if let Some(hits) = hit_map.get(&ev.row_num) {
                        let matched: Vec<&str> = hits.iter().map(|&i| clean_indicators[i].as_str()).collect();
                        ev.raw_fields.insert("matched_iocs".into(), serde_json::to_string(&matched).unwrap_or_default());
                        for &i in *hits {
                            source_counts[i] += 1;
                            if ev.row_num > 0 && source_samples[i].len() < 3 { source_samples[i].push(ev.row_num); }
                        }
                    }
                    let stable_id = serde_json::to_string(&(&target.path, &sheet_name, ev.row_num))
                        .map_err(|e| format!("Event identity serialization error: {e}"))?;
                    let tags_str = ev.mitre_tags.join(", ");
                    let raw_fields_json = serde_json::to_string(&ev.raw_fields).unwrap_or_default();

                    insert_stmt
                        .execute(params![
                            stable_id,
                            ev.path,
                            ev.file_name,
                            sheet_name,
                            ev.row_num,
                            ev.epoch_ms,
                            subsec_nanos,
                            time_status,
                            ev.utc_text,
                            ev.user,
                            ev.host,
                            ev.action,
                            ev.details,
                            tags_str,
                            raw_fields_json,
                        ])
                        .map_err(|e| format!("Insert timeline event error: {e}"))?;

                    source_match_count += 1;
                }
            }

            tx.commit()
                .map_err(|e| format!("Commit session transaction error: {e}"))?;
        }

        if extraction_incomplete {
            source_errors.push(SourceCoverageError {
                source_path: target.path.clone(), sheet: Some(sheet_name.clone()),
                error_message: "Some selected source records could not be reconstructed as timeline events".into(),
            });
        }
        for (i, result) in indicator_results.iter_mut().enumerate() {
            if source_counts[i] > 0 {
                result.total_matches += source_counts[i];
                result.file_hits.push(BatchFileHit {
                    file_name: file_name.clone(), path: target.path.clone(), sheet: sheet_name.clone(),
                    match_count: source_counts[i], sample_row_nums: std::mem::take(&mut source_samples[i]),
                });
            }
        }
        successful_sources += 1;
        total_matches += source_match_count;
        per_source_counts.entry(target.path.clone()).and_modify(|n| *n += source_match_count).or_insert(source_match_count);
        source_time_coverage.push(time_coverage);

        let progress = TimelineBuildProgress {
            session_id: session_id.to_string(),
            sources_completed: src_idx + 1,
            total_sources,
            rows_examined,
            matches_found: total_matches,
            current_source: file_name,
            phase: if src_idx + 1 == total_sources {
                "complete".to_string()
            } else {
                "correlating".to_string()
            },
        };
        emit_progress(progress);
    }

    let coverage_status = if source_errors.is_empty() && successful_sources == total_sources {
        "complete".to_string()
    } else {
        "partial".to_string()
    };

    session_conn.execute("INSERT OR REPLACE INTO session_metadata VALUES ('coverage_status', ?1)", [&coverage_status])
        .map_err(|e| format!("Persist coverage status: {e}"))?;
    session_conn.execute("INSERT OR REPLACE INTO session_metadata VALUES ('source_errors', ?1)",
        [serde_json::to_string(&source_errors).map_err(|e| e.to_string())?])
        .map_err(|e| format!("Persist source errors: {e}"))?;
    session_conn.execute("INSERT OR REPLACE INTO session_metadata VALUES ('source_counts', ?1)",
        [serde_json::to_string(&per_source_counts).map_err(|e| e.to_string())?])
        .map_err(|e| format!("Persist source counts: {e}"))?;
    session_conn.execute("INSERT OR REPLACE INTO session_metadata VALUES ('source_time_coverage', ?1)",
        [serde_json::to_string(&source_time_coverage).map_err(|e| e.to_string())?])
        .map_err(|e| format!("Persist timestamp coverage: {e}"))?;
    session_conn.execute("INSERT OR REPLACE INTO session_metadata VALUES ('indicator_results', ?1)",
        [serde_json::to_string(&indicator_results).map_err(|e| e.to_string())?])
        .map_err(|e| format!("Persist indicator results: {e}"))?;
    let unresolved_excluded_total: usize = source_time_coverage.iter().map(|s| s.unresolved_excluded).sum();
    let requested = serde_json::json!({
        "fromEpochMs": spec.from_epoch, "toEpochMs": spec.to_epoch,
        "indicators": &clean_indicators,
        "workspaceTimeRule": &spec.time_rule,
        "sourceTimeRules": &spec.source_time_rules,
        "matchAnyTimestampField": spec.match_any_timestamp_field,
        "includeAccessTime": spec.include_access_time,
        "includeUndatedRequested": spec.include_undated,
        "includeUndatedEffective": spec.include_undated && (!clean_indicators.is_empty() || (spec.from_epoch.is_none() && spec.to_epoch.is_none())),
        "hideBenignNoiseRequested": spec.hide_benign_noise,
        "fseHighRiskOnlyRequested": spec.fse_high_risk_only,
        "heuristicallyFilteredRows": heuristically_filtered_rows,
        "unresolvedExcludedTotal": unresolved_excluded_total,
        "sourceCount": total_sources,
        "applicationVersion": env!("CARGO_PKG_VERSION"),
        "buildCommit": env!("LOGPARSER_GIT_COMMIT"),
    });
    session_conn.execute("INSERT OR REPLACE INTO session_metadata VALUES ('hunt_parameters', ?1)",
        [serde_json::to_string(&requested).map_err(|e| e.to_string())?])
        .map_err(|e| format!("Persist hunt parameters: {e}"))?;
    let snapshot_id = format!(
        "snap_{:x}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
    );

    Ok(TimelineBuildResult {
        session_id: session_id.to_string(),
        total_matches,
        total_sources,
        successful_sources,
        per_source_counts,
        source_errors,
        coverage_status,
        build_duration_ms: start_time.elapsed().as_millis() as u64,
        snapshot_id,
        indicator_results,
        undated_matches,
        source_time_coverage,
        heuristically_filtered_rows,
    })
}

/// Builds parameterized WHERE and ORDER BY clauses for querying the session database.
fn build_session_query_clauses(
    quick_search: Option<&str>,
    column_filters: Option<&[TimelineFilter]>,
    sort_column: Option<&str>,
    sort_desc: bool,
) -> (String, Vec<rusqlite::types::Value>, String) {
    let mut where_parts = Vec::new();
    let mut params = Vec::new();

    if let Some(qs) = quick_search {
        let clean = qs.trim();
        if !clean.is_empty() {
            let pattern = format!("%{clean}%");
            where_parts.push(
                "(file_name LIKE ? OR user LIKE ? OR host LIKE ? OR action LIKE ? OR details LIKE ? OR utc_text LIKE ? OR mitre_tags LIKE ?)".to_string(),
            );
            for _ in 0..7 {
                params.push(rusqlite::types::Value::Text(pattern.clone()));
            }
        }
    }

    if let Some(filters) = column_filters {
        for f in filters {
            let val = f.value.trim();
            if val.is_empty() {
                continue;
            }
            let valid_col = match f.field.as_str() {
                "file_name" | "fileName" => Some("file_name"),
                "source_path" | "path" => Some("source_path"),
                "user" => Some("user"),
                "host" => Some("host"),
                "action" => Some("action"),
                "details" => Some("details"),
                "utc_text" | "utcText" => Some("utc_text"),
                "mitre_tags" | "mitreTags" => Some("mitre_tags"),
                _ => None,
            };

            if let Some(col) = valid_col {
                match f.operator.as_str() {
                    "equals" => {
                        where_parts.push(format!("{col} = ?"));
                        params.push(rusqlite::types::Value::Text(val.to_string()));
                    }
                    "starts_with" => {
                        where_parts.push(format!("{col} LIKE ?"));
                        params.push(rusqlite::types::Value::Text(format!("{val}%")));
                    }
                    "ends_with" => {
                        where_parts.push(format!("{col} LIKE ?"));
                        params.push(rusqlite::types::Value::Text(format!("%{val}")));
                    }
                    _ => {
                        // Default "contains"
                        where_parts.push(format!("{col} LIKE ?"));
                        params.push(rusqlite::types::Value::Text(format!("%{val}%")));
                    }
                }
            }
        }
    }

    let where_clause = if where_parts.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", where_parts.join(" AND "))
    };

    let dir = if sort_desc { "DESC" } else { "ASC" };
    let order_clause = match sort_column {
        Some("user") => format!("ORDER BY time_status ASC, user {dir}, epoch_ms ASC, source_row_num ASC"),
        Some("host") => format!("ORDER BY time_status ASC, host {dir}, epoch_ms ASC, source_row_num ASC"),
        Some("action") => format!("ORDER BY time_status ASC, action {dir}, epoch_ms ASC, source_row_num ASC"),
        Some("file_name") | Some("fileName") => {
            format!("ORDER BY time_status ASC, file_name {dir}, epoch_ms ASC, source_row_num ASC")
        }
        Some("row_num") | Some("source_row_num") => {
            format!("ORDER BY source_row_num {dir}")
        }
        _ => {
            format!("ORDER BY time_status ASC, epoch_ms {dir}, subsec_nanos {dir}, file_name ASC, source_row_num ASC")
        }
    };

    (where_clause, params, format!("{order_clause}, source_path ASC, stable_event_id ASC"))
}

/// Executes a keyset/paged query against an active timeline session database.
pub fn query_session_page(
    session_db_path: &Path,
    page: usize,
    page_size: usize,
    quick_search: Option<&str>,
    column_filters: Option<&[TimelineFilter]>,
    sort_column: Option<&str>,
    sort_desc: bool,
) -> Result<(Vec<CorrelatedTimelineEvent>, usize, bool), String> {
    if !session_db_path.exists() {
        return Err("Timeline session does not exist or has expired.".to_string());
    }

    let conn = Connection::open(session_db_path)
        .map_err(|e| format!("Failed to open session db: {e}"))?;

    let (where_sql, params, order_sql) =
        build_session_query_clauses(quick_search, column_filters, sort_column, sort_desc);

    // 1. Get exact total count for the current filter criteria
    let count_sql = format!("SELECT COUNT(*) FROM timeline_events {where_sql}");
    let mut count_stmt = conn
        .prepare(&count_sql)
        .map_err(|e| format!("Prepare count error: {e}"))?;
    let param_refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|p| p as &dyn rusqlite::ToSql).collect();
    let total_count: usize = count_stmt
        .query_row(&param_refs[..], |r| r.get(0))
        .map_err(|e| format!("Query count error: {e}"))?;

    let bounded_page = if page == 0 { 1 } else { page };
    let bounded_size = if page_size == 0 { 300 } else { page_size };
    let offset = (bounded_page - 1) * bounded_size;

    // 2. Fetch page rows
    let select_sql = format!(
        "SELECT stable_event_id, source_path, file_name, sheet_name, source_row_num,
                epoch_ms, time_status, utc_text, user, host, action, details,
                mitre_tags, raw_fields_json
         FROM timeline_events
         {where_sql}
         {order_sql}
         LIMIT ? OFFSET ?",
    );

    let mut select_stmt = conn
        .prepare(&select_sql)
        .map_err(|e| format!("Prepare select error: {e}"))?;

    let mut query_params = params.clone();
    query_params.push(rusqlite::types::Value::Integer(bounded_size as i64));
    query_params.push(rusqlite::types::Value::Integer(offset as i64));

    let q_param_refs: Vec<&dyn rusqlite::ToSql> =
        query_params.iter().map(|p| p as &dyn rusqlite::ToSql).collect();

    let event_rows = select_stmt
        .query_map(&q_param_refs[..], |r| {
            let row_num: i64 = r.get(4)?;
            let file_name: String = r.get(2)?;
            let path: String = r.get(1)?;
            let epoch_ms: Option<i64> = r.get(5)?;
            let utc_text: Option<String> = r.get(7)?;
            let user: Option<String> = r.get(8)?;
            let host: Option<String> = r.get(9)?;
            let action: Option<String> = r.get(10)?;
            let details: Option<String> = r.get(11)?;
            let tags_str: Option<String> = r.get(12)?;
            let raw_json: Option<String> = r.get(13)?;

            let mitre_tags = tags_str
                .map(|s| {
                    s.split(',')
                        .map(|t| t.trim().to_string())
                        .filter(|t| !t.is_empty())
                        .collect()
                })
                .unwrap_or_default();

            let raw_fields: HashMap<String, String> = raw_json
                .and_then(|j| serde_json::from_str(&j).ok())
                .unwrap_or_default();

            let platform = raw_fields
                .get("norm_platform")
                .or_else(|| raw_fields.get("platform"))
                .cloned();
            let log_source = raw_fields
                .get("norm_log_source")
                .or_else(|| raw_fields.get("log_source"))
                .cloned();

            Ok(CorrelatedTimelineEvent {
                file_name,
                path,
                row_num,
                epoch_ms,
                utc_text,
                user,
                host,
                action,
                details,
                mitre_tags,
                raw_fields,
                platform,
                log_source,
            })
        })
        .map_err(|e| format!("Query map error: {e}"))?;

    let mut events = Vec::new();
    for ev in event_rows {
        events.push(ev.map_err(|e| format!("Read timeline event: {e}"))?);
    }

    let has_more = offset + events.len() < total_count;
    Ok((events, total_count, has_more))
}

/// Cleans stale session databases older than 2 hours.
pub fn cleanup_stale_sessions(app: &AppHandle) {
    if let Ok(dir) = get_sessions_dir(app) {
        if let Ok(entries) = fs::read_dir(dir) {
            let now = SystemTime::now();
            let max_age = Duration::from_secs(2 * 60 * 60);
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("db") {
                    if let Ok(meta) = fs::metadata(&path) {
                        if let Ok(modified) = meta.modified() {
                            if let Ok(age) = now.duration_since(modified) {
                                if age > max_age {
                                    let _ = fs::remove_file(&path);
                                    let _ = fs::remove_file(path.with_extension("db-wal"));
                                    let _ = fs::remove_file(path.with_extension("db-shm"));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tauri Commands
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn prepare_unified_timeline_query(
    app: AppHandle,
    spec: TimelineQuerySpec,
) -> Result<TimelineBuildResult, String> {
    let session_id = format!(
        "session_{:x}_{:x}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        SESSION_COUNTER.fetch_add(1, Ordering::SeqCst)
    );
    let session_db_path = get_session_db_path(&app, &session_id)?;

    tauri::async_runtime::spawn_blocking(move || {
        cleanup_stale_sessions(&app);
        prepare_timeline_session_core(&app, &spec, &session_id, &session_db_path)
    })
    .await
    .map_err(|e| format!("Timeline build join error: {e}"))?
}

#[tauri::command]
pub async fn query_unified_timeline_page(
    app: AppHandle,
    session_id: String,
    page: usize,
    page_size: usize,
    quick_search: Option<String>,
    column_filters: Option<Vec<TimelineFilter>>,
    sort_column: Option<String>,
    sort_desc: Option<bool>,
) -> Result<TimelinePageResponse, String> {
    let session_db_path = get_session_db_path(&app, &session_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        let (events, total_count, has_more) = query_session_page(
            &session_db_path,
            page,
            page_size,
            quick_search.as_deref(),
            column_filters.as_deref(),
            sort_column.as_deref(),
            sort_desc.unwrap_or(false),
        )?;

        Ok(TimelinePageResponse {
            session_id,
            page,
            page_size,
            total_count,
            events,
            has_more,
            coverage_status: session_coverage(&Connection::open(&session_db_path).map_err(|e| e.to_string())?),
        })
    })
    .await
    .map_err(|e| format!("Timeline page join error: {e}"))?
}

#[tauri::command]
pub async fn count_unified_timeline(
    app: AppHandle,
    session_id: String,
    quick_search: Option<String>,
    column_filters: Option<Vec<TimelineFilter>>,
) -> Result<usize, String> {
    let session_db_path = get_session_db_path(&app, &session_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        let (_events, total_count, _has_more) = query_session_page(
            &session_db_path,
            1,
            1,
            quick_search.as_deref(),
            column_filters.as_deref(),
            None,
            false,
        )?;
        Ok(total_count)
    })
    .await
    .map_err(|e| format!("Timeline count join error: {e}"))?
}

#[tauri::command]
pub async fn get_unified_timeline_row_details(
    source_path: String,
    sheet: Option<String>,
    row_num: i64,
) -> Result<HashMap<String, String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let target = FileTarget {
            path: source_path.clone(),
            sheet,
            cache_db_path: None,
        };
        let (_sheet_name, db_path) = target
            .ensure_cached_db()
            .map_err(|e| format!("Failed to ensure cache for {}: {e}", source_path))?;
        let conn = db::open(&db_path).map_err(|e| format!("Failed to open cache db: {e}"))?;
        let columns = db::load_columns(&conn).map_err(|e| format!("Failed to load columns: {e}"))?;

        let mut select_cols = Vec::new();
        for col in &columns {
            select_cols.push(db::quote_ident(&col.sql_name));
        }

        let sql = format!(
            "SELECT {} FROM rows WHERE row_num = ?1 LIMIT 1",
            select_cols.join(", ")
        );
        let mut stmt = conn.prepare(&sql).map_err(|e| format!("Prepare error: {e}"))?;
        let mut rows = stmt.query([row_num]).map_err(|e| format!("Query error: {e}"))?;

        if let Some(row) = rows.next().map_err(|e| format!("Row error: {e}"))? {
            let mut result = HashMap::new();
            for (idx, col) in columns.iter().enumerate() {
                if let Ok(Some(val)) = row.get::<_, Option<String>>(idx) {
                    result.insert(col.original_name.clone(), val);
                }
            }
            return Ok(result);
        }

        Err(format!("Row {row_num} not found in {source_path}"))
    })
    .await
    .map_err(|e| format!("Row details join error: {e}"))?
}

#[tauri::command]
pub async fn cancel_unified_timeline_build(session_id: String) -> Result<bool, String> {
    set_session_cancelled(&session_id);
    Ok(true)
}

#[tauri::command]
pub async fn close_unified_timeline_session(app: AppHandle, session_id: String) -> Result<bool, String> {
    set_session_cancelled(&session_id);
    if let Ok(path) = get_session_db_path(&app, &session_id) {
        if path.exists() {
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(path.with_extension("db-wal"));
            let _ = fs::remove_file(path.with_extension("db-shm"));
        }
    }
    clear_session_cancellation(&session_id);
    Ok(true)
}

// ---------------------------------------------------------------------------
// Streaming Multi-Sheet Exports (Section 6)
// ---------------------------------------------------------------------------

const EXCEL_SHEET_ROW_LIMIT: usize = 1_000_000;

struct ExportRow {
    file_name: String,
    path: String,
    sheet_name: String,
    row_num: i64,
    utc_text: Option<String>,
    epoch_ms: Option<i64>,
    user: Option<String>,
    host: Option<String>,
    action: Option<String>,
    details: Option<String>,
    mitre_tags: Option<String>,
    raw_json: Option<String>,
    time_status: i64,
    source_record_num: String,
    archive_member: String,
    byte_offset: String,
    original_stamp: String,
    ts_field: String,
    ts_status: String,
    applied_tz: String,
    matched_iocs: String,
    ambiguous_cands: Option<[String; 2]>,
}

impl ExportRow {
    fn from_sql(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let file_name: String = r.get(0)?;
        let path: String = r.get(1)?;
        let sheet_name: String = r.get::<_, Option<String>>(2)?.unwrap_or_default();
        let row_num: i64 = r.get(3)?;
        let utc_text: Option<String> = r.get(4)?;
        let epoch_ms: Option<i64> = r.get(5)?;
        let user: Option<String> = r.get(6)?;
        let host: Option<String> = r.get(7)?;
        let action: Option<String> = r.get(8)?;
        let details: Option<String> = r.get(9)?;
        let mitre_tags: Option<String> = r.get(10)?;
        let raw_json: Option<String> = r.get(11)?;
        let time_status: i64 = r.get(12)?;

        let raw_map: HashMap<String, String> = raw_json
            .as_deref()
            .and_then(|j| serde_json::from_str(j).ok())
            .unwrap_or_default();
        let get_raw = |k: &str| raw_map.get(k).cloned().unwrap_or_default();
        let ambiguous_cands = raw_map
            .get("hunt_ambiguous_utc_candidates")
            .or_else(|| raw_map.get("ambiguous_utc_candidates"))
            .and_then(|s| serde_json::from_str::<[String; 2]>(s).ok());

        Ok(Self {
            file_name,
            path,
            sheet_name,
            row_num,
            utc_text,
            epoch_ms,
            user,
            host,
            action,
            details,
            mitre_tags,
            raw_json,
            time_status,
            source_record_num: get_raw("source_record_num"),
            archive_member: get_raw("archive_member"),
            byte_offset: get_raw("byte_offset"),
            original_stamp: get_raw("original_stamp"),
            ts_field: get_raw("hunt_timestamp_field"),
            ts_status: get_raw("hunt_timestamp_status"),
            applied_tz: get_raw("hunt_timezone"),
            matched_iocs: get_raw("matched_iocs"),
            ambiguous_cands,
        })
    }
}

const EVENT_EXPORT_SELECT_SQL: &str =
    "SELECT file_name, source_path, sheet_name, source_row_num, utc_text, epoch_ms,
            user, host, action, details, mitre_tags, raw_fields_json, time_status
     FROM timeline_events";

fn event_export_headers(raw_header: &'static str) -> [&'static str; 22] {
    [
        "#",
        "Source File",
        "File Path",
        "Sheet",
        "Source Row",
        "Source Record Num",
        "Archive Member",
        "Byte Offset",
        "Original Timestamp",
        "Timestamp (UTC)",
        "Epoch (ms)",
        "Timestamp Field",
        "Resolution Status",
        "Applied Timezone",
        "User / Identity",
        "Host / IP",
        "Operation / Action",
        "Details / Parameters",
        "MITRE / Threat Tags",
        "Matched IOCs",
        "Time Status",
        raw_header,
    ]
}

fn write_xlsx_event_row(
    sheet: &mut rust_xlsxwriter::Worksheet,
    excel_row: u32,
    seq_num: usize,
    ev: &ExportRow,
    oversized_raw_count: &mut usize,
) -> Result<(), String> {
    let w_str = |s: &mut rust_xlsxwriter::Worksheet, col: u16, val: &str| -> Result<(), String> {
        let safe = if val.encode_utf16().count() > 32767 {
            let truncated: String = val.chars().take(16000).collect();
            format!("{truncated} [truncated at Excel cell limit; see CSV]")
        } else {
            val.to_string()
        };
        s.write_string(excel_row, col, &safe).map_err(|e| format!("Write cell error: {e}"))?;
        Ok(())
    };
    sheet.write_number(excel_row, 0, seq_num as f64).map_err(|e| format!("Write cell error: {e}"))?;
    w_str(sheet, 1, &ev.file_name)?;
    w_str(sheet, 2, &ev.path)?;
    w_str(sheet, 3, &ev.sheet_name)?;
    sheet.write_number(excel_row, 4, ev.row_num as f64).map_err(|e| format!("Write cell error: {e}"))?;
    w_str(sheet, 5, &ev.source_record_num)?;
    w_str(sheet, 6, &ev.archive_member)?;
    w_str(sheet, 7, &ev.byte_offset)?;
    w_str(sheet, 8, &ev.original_stamp)?;
    w_str(sheet, 9, ev.utc_text.as_deref().unwrap_or("—"))?;
    if let Some(ep) = ev.epoch_ms {
        sheet.write_number(excel_row, 10, ep as f64).map_err(|e| format!("Write cell error: {e}"))?;
    }
    w_str(sheet, 11, &ev.ts_field)?;
    w_str(sheet, 12, &ev.ts_status)?;
    w_str(sheet, 13, &ev.applied_tz)?;
    w_str(sheet, 14, ev.user.as_deref().unwrap_or("—"))?;
    w_str(sheet, 15, ev.host.as_deref().unwrap_or("—"))?;
    w_str(sheet, 16, ev.action.as_deref().unwrap_or("—"))?;
    w_str(sheet, 17, ev.details.as_deref().unwrap_or("—"))?;
    w_str(sheet, 18, ev.mitre_tags.as_deref().unwrap_or("—"))?;
    w_str(sheet, 19, &ev.matched_iocs)?;
    let time_label = if ev.time_status == 0 { "dated" } else { "undated / unresolved" };
    w_str(sheet, 20, time_label)?;

    let raw = ev.raw_json.as_deref().unwrap_or("");
    let display = if raw.encode_utf16().count() > 32767 {
        *oversized_raw_count += 1;
        "[Excel cell limit exceeded; export CSV for the complete original field JSON]".to_string()
    } else {
        raw.to_string()
    };
    sheet.write_string(excel_row, 21, &display).map_err(|e| format!("Write cell error: {e}"))?;
    Ok(())
}

fn write_xlsx_event_partition(
    workbook: &mut rust_xlsxwriter::Workbook,
    base_sheet_name: &str,
    rows: &[ExportRow],
    bold_format: &rust_xlsxwriter::Format,
    create_when_empty: bool,
    sheet_ranges: &mut Vec<(String, usize, usize)>,
    oversized_raw_count: &mut usize,
) -> Result<(usize, usize), String> {
    if rows.is_empty() && !create_when_empty {
        return Ok((0, 0));
    }
    let headers = event_export_headers("Raw Fields JSON (CSV contains full value)");
    let mut part_num = 1usize;
    let mut sheet = workbook.add_worksheet();
    sheet.set_name(base_sheet_name).map_err(|e| format!("Set sheet name error: {e}"))?;
    for (c_idx, h) in headers.iter().enumerate() {
        sheet.write_string_with_format(0, c_idx as u16, *h, bold_format)
            .map_err(|e| format!("Write header error: {e}"))?;
    }
    let mut exported = 0usize;
    let mut row_in_sheet = 0usize;
    let mut range_start = 1usize;

    for ev in rows {
        if row_in_sheet >= EXCEL_SHEET_ROW_LIMIT {
            let done_name = if part_num == 1 {
                base_sheet_name.to_string()
            } else {
                format!("{base_sheet_name} {part_num}")
            };
            sheet_ranges.push((done_name, range_start, exported));
            part_num += 1;
            range_start = exported + 1;
            row_in_sheet = 0;

            sheet = workbook.add_worksheet();
            let next_name = format!("{base_sheet_name} {part_num}");
            sheet.set_name(&next_name).map_err(|e| format!("Set sheet name error: {e}"))?;
            for (c_idx, h) in headers.iter().enumerate() {
                sheet.write_string_with_format(0, c_idx as u16, *h, bold_format)
                    .map_err(|e| format!("Write header error: {e}"))?;
            }
        }
        row_in_sheet += 1;
        exported += 1;
        write_xlsx_event_row(sheet, row_in_sheet as u32, exported, ev, oversized_raw_count)?;
    }

    let final_name = if part_num == 1 {
        base_sheet_name.to_string()
    } else {
        format!("{base_sheet_name} {part_num}")
    };
    if exported > 0 {
        sheet_ranges.push((final_name, range_start, exported));
    } else {
        sheet_ranges.push((final_name, 0, 0));
    }
    Ok((exported, part_num))
}

#[tauri::command]
pub async fn export_unified_timeline_session_xlsx(
    app: AppHandle,
    session_id: String,
    dest_path: String,
    quick_search: Option<String>,
    column_filters: Option<Vec<TimelineFilter>>,
    sort_column: Option<String>,
    sort_desc: Option<bool>,
) -> Result<TimelineExportResult, String> {
    let session_db_path = get_session_db_path(&app, &session_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        export_unified_timeline_session_xlsx_to_path(
            &session_db_path,
            &dest_path,
            quick_search.as_deref(),
            column_filters.as_deref(),
            sort_column.as_deref(),
            sort_desc.unwrap_or(false),
        )
    })
    .await
    .map_err(|e| format!("Export XLSX task join error: {e}"))?
}

/// Exports a prepared timeline session SQLite database directly to an `.xlsx` workbook.
pub fn export_unified_timeline_session_xlsx_to_path(
    session_db_path: &Path,
    dest_path: &str,
    quick_search: Option<&str>,
    column_filters: Option<&[TimelineFilter]>,
    sort_column: Option<&str>,
    sort_desc: bool,
) -> Result<TimelineExportResult, String> {
    let dest_path = dest_path.to_string();
    let dest = PathBuf::from(&dest_path);
    let temp_path = dest.with_extension("tmp.xlsx");
    if temp_path.exists() {
        let _ = fs::remove_file(&temp_path);
    }

    let conn = Connection::open(session_db_path)
        .map_err(|e| format!("Failed to open session db: {e}"))?;

    let (where_sql, params, order_sql) = build_session_query_clauses(
        quick_search,
        column_filters,
        sort_column,
        sort_desc,
    );

    let count_sql = format!("SELECT COUNT(*) FROM timeline_events {where_sql}");
    let mut count_stmt = conn
        .prepare(&count_sql)
        .map_err(|e| format!("Prepare count error: {e}"))?;
    let param_refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|p| p as &dyn rusqlite::ToSql).collect();
    let expected_count: usize = count_stmt
        .query_row(&param_refs[..], |r| r.get(0))
        .map_err(|e| format!("Query count error: {e}"))?;

    let select_sql = format!("{EVENT_EXPORT_SELECT_SQL} {where_sql} {order_sql}");
    let mut stmt = conn
        .prepare(&select_sql)
        .map_err(|e| format!("Prepare export query error: {e}"))?;
    let rows = stmt
        .query_map(&param_refs[..], ExportRow::from_sql)
        .map_err(|e| format!("Export query error: {e}"))?;

    let mut dated_rows = Vec::new();
    let mut undated_rows = Vec::new();
    for res in rows {
        let ev = res.map_err(|e| format!("Read row error: {e}"))?;
        if ev.time_status == 0 {
            dated_rows.push(ev);
        } else {
            undated_rows.push(ev);
        }
    }

    let ind_results: Vec<BatchIndicatorResult> = conn
        .query_row("SELECT value FROM session_metadata WHERE key='indicator_results'", [], |r| r.get::<_, String>(0))
        .ok()
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();
    let has_indicators = !ind_results.is_empty();

    let mut workbook = rust_xlsxwriter::Workbook::new();
    let bold_format = rust_xlsxwriter::Format::new().set_bold();
    let mut sheet_ranges: Vec<(String, usize, usize)> = Vec::new();
    let mut oversized_raw_count = 0usize;

    let (master_count, master_sheets) = write_xlsx_event_partition(
        &mut workbook,
        "MASTER TIMELINE",
        &dated_rows,
        &bold_format,
        true,
        &mut sheet_ranges,
        &mut oversized_raw_count,
    )?;

    let (undated_ioc_count, undated_ioc_sheets) = if has_indicators {
        write_xlsx_event_partition(
            &mut workbook,
            "UNDATED IOC HITS",
            &undated_rows,
            &bold_format,
            false,
            &mut sheet_ranges,
            &mut oversized_raw_count,
        )?
    } else {
        (0, 0)
    };

    let (unresolved_timeline_count, unresolved_timeline_sheets) = if !has_indicators {
        write_xlsx_event_partition(
            &mut workbook,
            "UNRESOLVED TIMESTAMPS",
            &undated_rows,
            &bold_format,
            false,
            &mut sheet_ranges,
            &mut oversized_raw_count,
        )?
    } else {
        (0, 0)
    };

    let total_exported = master_count + undated_ioc_count + unresolved_timeline_count;
    let mut sheets_created = master_sheets + undated_ioc_sheets + unresolved_timeline_sheets;

    if total_exported != expected_count {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "Forensic completeness violation: expected {} matching events, but exported {}",
            expected_count, total_exported
        ));
    }

    let mut diagnostic_unresolved_count = 0usize;
    if unresolved_timeline_sheets == 0 && table_exists(&conn, "unresolved_timestamps").unwrap_or(false) {
        let mut u_stmt = conn
            .prepare(
                "SELECT file_name, source_path, sheet_name, source_row_num, original_stamp,
                        resolution_status, applied_timezone, ambiguous_utc_1, ambiguous_utc_2,
                        included_in_timeline, raw_summary
                 FROM unresolved_timestamps
                 ORDER BY id ASC
                 LIMIT ?1",
            )
            .map_err(|e| format!("Prepare unresolved diagnostics query error: {e}"))?;
        let diag_rows: Vec<_> = u_stmt
            .query_map([EXCEL_SHEET_ROW_LIMIT as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(8)?.unwrap_or_default(),
                    r.get::<_, i64>(9)?,
                    r.get::<_, Option<String>>(10)?.unwrap_or_default(),
                ))
            })
            .map_err(|e| format!("Query unresolved diagnostics error: {e}"))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| format!("Read unresolved diagnostics error: {e}"))?;

        if !diag_rows.is_empty() {
            let u_sheet = workbook.add_worksheet();
            u_sheet.set_name("UNRESOLVED TIMESTAMPS").map_err(|e| e.to_string())?;
            let u_headers = [
                "Source File",
                "File Path",
                "Sheet",
                "Source Row",
                "Original Timestamp",
                "Resolution Status",
                "Applied Timezone",
                "Ambiguous UTC Candidate 1",
                "Ambiguous UTC Candidate 2",
                "Included in Master Timeline",
                "Details / Raw Summary",
            ];
            for (i, h) in u_headers.iter().enumerate() {
                u_sheet.write_string_with_format(0, i as u16, *h, &bold_format).map_err(|e| e.to_string())?;
            }
            for (idx, row) in diag_rows.iter().enumerate() {
                let r = (idx + 1) as u32;
                u_sheet.write_string(r, 0, &row.0).map_err(|e| e.to_string())?;
                u_sheet.write_string(r, 1, &row.1).map_err(|e| e.to_string())?;
                u_sheet.write_string(r, 2, &row.2).map_err(|e| e.to_string())?;
                u_sheet.write_number(r, 3, row.3 as f64).map_err(|e| e.to_string())?;
                u_sheet.write_string(r, 4, &row.4).map_err(|e| e.to_string())?;
                u_sheet.write_string(r, 5, &row.5).map_err(|e| e.to_string())?;
                u_sheet.write_string(r, 6, &row.6).map_err(|e| e.to_string())?;
                u_sheet.write_string(r, 7, &row.7).map_err(|e| e.to_string())?;
                u_sheet.write_string(r, 8, &row.8).map_err(|e| e.to_string())?;
                u_sheet.write_string(r, 9, if row.9 != 0 { "true (undated IOC hit)" } else { "false (excluded diagnostic)" }).map_err(|e| e.to_string())?;
                u_sheet.write_string(r, 10, &row.10).map_err(|e| e.to_string())?;
            }
            diagnostic_unresolved_count = diag_rows.len();
            sheets_created += 1;
        }
    }

    let needs_complete_csv = oversized_raw_count > 0 || total_exported > EXCEL_SHEET_ROW_LIMIT;
    let complete_csv_note = if needs_complete_csv {
        let stem = dest.file_stem().and_then(|s| s.to_str()).unwrap_or("timeline");
        let csv_path = dest.with_file_name(format!("{stem}_complete.csv"));
        let csv_str = csv_path.to_string_lossy().to_string();
        export_unified_timeline_session_csv_to_path(
            session_db_path,
            &csv_str,
            quick_search,
            column_filters,
            sort_column,
            sort_desc,
        )?;
        csv_str
    } else {
        "Not required (all records fit within Excel limits)".to_string()
    };

    let manifest_sheet = workbook.add_worksheet();
    manifest_sheet
        .set_name("MANIFEST")
        .map_err(|e| format!("Set manifest sheet error: {e}"))?;

    let coverage = session_coverage(&conn);
    let source_errors: String = conn.query_row("SELECT value FROM session_metadata WHERE key='source_errors'", [], |r| r.get(0))
        .unwrap_or_else(|_| "[]".into());
    let source_counts: String = conn.query_row("SELECT value FROM session_metadata WHERE key='source_counts'", [], |r| r.get(0))
        .unwrap_or_else(|_| "{}".into());
    let time_json: String = conn.query_row("SELECT value FROM session_metadata WHERE key='source_time_coverage'", [], |r| r.get(0))
        .map_err(|e| format!("Read timestamp coverage: {e}"))?;
    let time_coverage: Vec<SourceTimeCoverage> = serde_json::from_str(&time_json).map_err(|e| e.to_string())?;
    let unresolved_excluded_total: usize = time_coverage.iter().map(|s| s.unresolved_excluded).sum();
    let active_filters_json = serde_json::json!({
        "quickSearch": quick_search,
        "columnFilters": column_filters.unwrap_or(&[]),
        "sortColumn": sort_column,
        "sortDesc": sort_desc,
    }).to_string();
    let manifest_meta = [
        ("Export Type", "logparser-DFIR Complete Master Timeline"),
        ("Application Version", env!("CARGO_PKG_VERSION")),
        ("Build Commit", env!("LOGPARSER_GIT_COMMIT")),
        ("Expected Matching Events", &expected_count.to_string()),
        ("Master Timeline Events", &master_count.to_string()),
        ("Undated IOC Hits", &undated_ioc_count.to_string()),
        ("Unresolved Timeline Events", &unresolved_timeline_count.to_string()),
        ("Total Exported Events", &total_exported.to_string()),
        ("Excluded Undated Events", &unresolved_excluded_total.to_string()),
        ("Unresolved Diagnostic Rows", &diagnostic_unresolved_count.to_string()),
        ("Oversized Raw Records (>32767 UTF-16)", &oversized_raw_count.to_string()),
        ("Complete CSV Companion", &complete_csv_note),
        ("Active Filters", &active_filters_json),
        ("Sheets Created", &sheets_created.to_string()),
        ("Forensic Coverage Status", coverage.as_str()),
        ("Source Coverage Note", "Export count reconciles Master Timeline + Undated IOC Hits + Unresolved Timeline Events without duplicate counting; excluded diagnostics are not added to Total Exported Events."),
    ];

    manifest_sheet
        .write_string_with_format(0, 0, "Property", &bold_format)
        .map_err(|e| format!("Write manifest: {e}"))?;
    manifest_sheet
        .write_string_with_format(0, 1, "Value", &bold_format)
        .map_err(|e| format!("Write manifest: {e}"))?;

    for (m_idx, (k, v)) in manifest_meta.iter().enumerate() {
        let r = (m_idx + 1) as u32;
        manifest_sheet.write_string(r, 0, *k).map_err(|e| format!("Write manifest: {e}"))?;
        manifest_sheet.write_string(r, 1, *v).map_err(|e| format!("Write manifest: {e}"))?;
    }

    let range_header_row = (manifest_meta.len() + 3) as u32;
    manifest_sheet
        .write_string_with_format(range_header_row, 0, "Sheet Name", &bold_format)
        .map_err(|e| format!("Write manifest: {e}"))?;
    manifest_sheet
        .write_string_with_format(range_header_row, 1, "Row Range", &bold_format)
        .map_err(|e| format!("Write manifest: {e}"))?;

    for (idx, (s_name, start, end)) in sheet_ranges.iter().enumerate() {
        let r = range_header_row + 1 + idx as u32;
        manifest_sheet.write_string(r, 0, s_name).map_err(|e| format!("Write manifest: {e}"))?;
        let desc = if *end >= *start && *start > 0 {
            format!("{start} .. {end} ({})", end - start + 1)
        } else {
            "0 rows".to_string()
        };
        manifest_sheet
            .write_string(r, 1, &desc)
            .map_err(|e| format!("Write manifest: {e}"))?;
    }

    let coverage_sheet = workbook.add_worksheet();
    coverage_sheet.set_name("SOURCE COVERAGE").map_err(|e| e.to_string())?;
    coverage_sheet.write_string(0, 0, "Source Path").map_err(|e| e.to_string())?;
    coverage_sheet.write_string(0, 1, "Matching Events").map_err(|e| e.to_string())?;
    coverage_sheet.write_string(0, 2, "Coverage / Error").map_err(|e| e.to_string())?;
    let counts: HashMap<String, usize> = serde_json::from_str(&source_counts).unwrap_or_default();
    let errors: Vec<SourceCoverageError> = serde_json::from_str(&source_errors).unwrap_or_default();
    let mut r = 1u32;
    for (path, count) in counts {
        coverage_sheet.write_string(r, 0, &path).map_err(|e| e.to_string())?;
        coverage_sheet.write_number(r, 1, count as f64).map_err(|e| e.to_string())?;
        coverage_sheet.write_string(r, 2, "Indexed source; see any errors below").map_err(|e| e.to_string())?;
        r += 1;
    }
    for err in errors {
        coverage_sheet.write_string(r, 0, &err.source_path).map_err(|e| e.to_string())?;
        coverage_sheet.write_string(r, 2, &err.error_message).map_err(|e| e.to_string())?;
        r += 1;
    }

    let time_sheet = workbook.add_worksheet();
    time_sheet.set_name("UTC COVERAGE").map_err(|e| e.to_string())?;
    let headers = ["Source path","Sheet","Fallback timezone","Date order","Examiner year","Dated hits","Unresolved hits","Timestamp fields","Unresolved excluded"];
    for (i,h) in headers.iter().enumerate() { time_sheet.write_string(0,i as u16,*h).map_err(|e| e.to_string())?; }
    for (i,s) in time_coverage.iter().enumerate() {
        let r = (i+1) as u32;
        time_sheet.write_string(r,0,&s.source_path).map_err(|e| e.to_string())?;
        time_sheet.write_string(r,1,&s.sheet).map_err(|e| e.to_string())?;
        time_sheet.write_string(r,2,s.timezone.as_deref().unwrap_or("none")).map_err(|e| e.to_string())?;
        time_sheet.write_string(r,3,s.date_convention.as_deref().unwrap_or("unspecified")).map_err(|e| e.to_string())?;
        if let Some(year) = s.examiner_year { time_sheet.write_number(r,4,year as f64).map_err(|e| e.to_string())?; }
        time_sheet.write_number(r,5,s.dated_matches as f64).map_err(|e| e.to_string())?;
        time_sheet.write_number(r,6,s.unresolved_matches as f64).map_err(|e| e.to_string())?;
        time_sheet.write_string(r,7,s.timestamp_fields.join(", ")).map_err(|e| e.to_string())?;
        time_sheet.write_number(r,8,s.unresolved_excluded as f64).map_err(|e| e.to_string())?;
    }

    let parameters: Option<String> = rusqlite::OptionalExtension::optional(conn.query_row(
        "SELECT value FROM session_metadata WHERE key='hunt_parameters'", [], |r| r.get(0)
    )).map_err(|e| format!("Read hunt parameters: {e}"))?;
    let parameter_sheet = workbook.add_worksheet();
    parameter_sheet.set_name("HUNT PARAMETERS").map_err(|e| e.to_string())?;
    parameter_sheet.write_string(0,0,"Parameter").map_err(|e| e.to_string())?;
    parameter_sheet.write_string(0,1,"Value (JSON; split into numbered parts where needed)").map_err(|e| e.to_string())?;
    let mut parameter_row = 1u32;
    if let Some(json) = parameters {
        let mut values: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&json).map_err(|e| e.to_string())?;
        values.insert("activeFilters".into(), serde_json::json!({
            "quickSearch": quick_search,
            "columnFilters": column_filters.unwrap_or(&[]),
            "sortColumn": sort_column,
            "sortDesc": sort_desc,
        }));
        values.entry("applicationVersion").or_insert_with(|| serde_json::Value::String(env!("CARGO_PKG_VERSION").into()));
        values.entry("buildCommit").or_insert_with(|| serde_json::Value::String(env!("LOGPARSER_GIT_COMMIT").into()));
        for (key, value) in values {
            let text = serde_json::to_string(&value).map_err(|e| e.to_string())?;
            let chars: Vec<char> = text.chars().collect();
            for (i, chunk) in chars.chunks(12000).enumerate() {
                let part: String = chunk.iter().collect();
                parameter_sheet.write_string(parameter_row,0,format!("{key} [{}]",i+1)).map_err(|e| e.to_string())?;
                parameter_sheet.write_string(parameter_row,1,part).map_err(|e| e.to_string())?;
                parameter_row += 1;
            }
        }
    } else {
        parameter_sheet.write_string(parameter_row,0,"Unavailable for this older session").map_err(|e| e.to_string())?;
    }

    if !ind_results.is_empty() {
        let ioc_sheet = workbook.add_worksheet();
        ioc_sheet.set_name("IOC SEARCH RESULTS").map_err(|e| e.to_string())?;
        let ioc_headers = ["Indicator", "Type", "Total Matching Records", "Matching Files"];
        for (i, h) in ioc_headers.iter().enumerate() {
            ioc_sheet.write_string_with_format(0, i as u16, *h, &bold_format).map_err(|e| e.to_string())?;
        }
        for (idx, item) in ind_results.iter().enumerate() {
            let r = (idx + 1) as u32;
            ioc_sheet.write_string(r, 0, &item.indicator).map_err(|e| e.to_string())?;
            ioc_sheet.write_string(r, 1, &item.indicator_type).map_err(|e| e.to_string())?;
            ioc_sheet.write_number(r, 2, item.total_matches as f64).map_err(|e| e.to_string())?;
            let files_str: String = item.file_hits.iter().map(|f| format!("{} ({})", f.file_name, f.match_count)).collect::<Vec<_>>().join("; ");
            ioc_sheet.write_string(r, 3, &files_str).map_err(|e| e.to_string())?;
        }
    }

    workbook
        .save(&temp_path)
        .map_err(|e| format!("Failed to save workbook to {}: {e}", temp_path.display()))?;

    fs::rename(&temp_path, &dest)
        .map_err(|e| format!("Failed to rename {} to {}: {e}", temp_path.display(), dest.display()))?;

    Ok(TimelineExportResult {
        dest_path,
        total_exported,
        sheets_created,
        manifest_sheet: "MANIFEST".to_string(),
    })
}

#[tauri::command]
pub async fn export_unified_timeline_session_csv(
    app: AppHandle,
    session_id: String,
    dest_path: String,
    quick_search: Option<String>,
    column_filters: Option<Vec<TimelineFilter>>,
    sort_column: Option<String>,
    sort_desc: Option<bool>,
) -> Result<TimelineExportResult, String> {
    let session_db_path = get_session_db_path(&app, &session_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        export_unified_timeline_session_csv_to_path(
            &session_db_path,
            &dest_path,
            quick_search.as_deref(),
            column_filters.as_deref(),
            sort_column.as_deref(),
            sort_desc.unwrap_or(false),
        )
    })
    .await
    .map_err(|e| format!("Export CSV task join error: {e}"))?
}

/// Exports a prepared timeline session SQLite database directly to a complete UTF-8 CSV file.
pub fn export_unified_timeline_session_csv_to_path(
    session_db_path: &Path,
    dest_path: &str,
    quick_search: Option<&str>,
    column_filters: Option<&[TimelineFilter]>,
    sort_column: Option<&str>,
    sort_desc: bool,
) -> Result<TimelineExportResult, String> {
    let dest_path = dest_path.to_string();
    let dest = PathBuf::from(&dest_path);
    let temp_path = dest.with_extension("tmp.csv");
    if temp_path.exists() {
        let _ = fs::remove_file(&temp_path);
    }

    let conn = Connection::open(session_db_path)
        .map_err(|e| format!("Failed to open session db: {e}"))?;

    let (where_sql, params, order_sql) = build_session_query_clauses(
        quick_search,
        column_filters,
        sort_column,
        sort_desc,
    );

    let count_sql = format!("SELECT COUNT(*) FROM timeline_events {where_sql}");
    let mut count_stmt = conn
        .prepare(&count_sql)
        .map_err(|e| format!("Prepare count error: {e}"))?;
    let param_refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|p| p as &dyn rusqlite::ToSql).collect();
    let expected_count: usize = count_stmt
        .query_row(&param_refs[..], |r| r.get(0))
        .map_err(|e| format!("Query count error: {e}"))?;

    let select_sql = format!("{EVENT_EXPORT_SELECT_SQL} {where_sql} {order_sql}");
    let mut stmt = conn
        .prepare(&select_sql)
        .map_err(|e| format!("Prepare select error: {e}"))?;
    let rows = stmt
        .query_map(&param_refs[..], ExportRow::from_sql)
        .map_err(|e| format!("Query error: {e}"))?;

    let file = fs::File::create(&temp_path)
        .map_err(|e| format!("Failed to create temp csv {}: {e}", temp_path.display()))?;
    let mut writer = csv::WriterBuilder::new().from_writer(std::io::BufWriter::new(file));
    writer
        .write_record(event_export_headers("Raw Fields JSON"))
        .map_err(|e| format!("Write CSV header error: {e}"))?;

    let mut total_exported = 0;
    for res in rows {
        let ev = res.map_err(|e| format!("Read row error: {e}"))?;
        total_exported += 1;
        let _ = ev.ambiguous_cands;
        writer
            .write_record([
                total_exported.to_string(),
                ev.file_name,
                ev.path,
                ev.sheet_name,
                ev.row_num.to_string(),
                ev.source_record_num,
                ev.archive_member,
                ev.byte_offset,
                ev.original_stamp,
                ev.utc_text.unwrap_or_else(|| "—".to_string()),
                ev.epoch_ms.map(|e| e.to_string()).unwrap_or_default(),
                ev.ts_field,
                ev.ts_status,
                ev.applied_tz,
                ev.user.unwrap_or_else(|| "—".to_string()),
                ev.host.unwrap_or_else(|| "—".to_string()),
                ev.action.unwrap_or_else(|| "—".to_string()),
                ev.details.unwrap_or_else(|| "—".to_string()),
                ev.mitre_tags.unwrap_or_else(|| "—".to_string()),
                ev.matched_iocs,
                if ev.time_status == 0 { "dated".to_string() } else { "undated / unresolved".to_string() },
                ev.raw_json.unwrap_or_default(),
            ])
            .map_err(|e| format!("Write CSV row error: {e}"))?;
    }

    writer.flush().map_err(|e| format!("Flush CSV error: {e}"))?;
    drop(writer);

    if total_exported != expected_count {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "Forensic completeness violation: expected {} matching events, but exported {}",
            expected_count, total_exported
        ));
    }

    fs::rename(&temp_path, &dest)
        .map_err(|e| format!("Failed to rename {} to {}: {e}", temp_path.display(), dest.display()))?;

    Ok(TimelineExportResult {
        dest_path,
        total_exported,
        sheets_created: 1,
        manifest_sheet: "None (CSV)".to_string(),
    })
}

// ---------------------------------------------------------------------------
// Unit Tests (Section 9.1 & 9.3)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_session_db(temp_path: &Path, count: usize) -> Result<Connection> {
        let conn = Connection::open(temp_path)?;
        init_session_db(&conn)?;
        let tx = conn.unchecked_transaction()?;
        {
            let mut insert = tx.prepare(
                "INSERT INTO timeline_events (
                     stable_event_id, source_path, file_name, sheet_name,
                     source_row_num, epoch_ms, time_status, utc_text,
                     user, host, action, details, mitre_tags, raw_fields_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?;
            for i in 1..=count {
                let epoch = if i % 10 == 0 { None } else { Some(1700000000000 + (i as i64 * 1000)) };
                let time_status = if epoch.is_some() { 0 } else { 1 };
                let user = if i % 2 == 0 { "alice" } else { "bob" };
                let host = if i % 3 == 0 { "WORKSTATION-1" } else { "SERVER-2" };
                let action = if i % 5 == 0 { "login" } else { "file_access" };
                insert.execute(params![
                    format!("test.log::{i}"),
                    "C:\\evidence\\test.log",
                    "test.log",
                    Option::<String>::None,
                    i as i64,
                    epoch,
                    time_status,
                    epoch.map(|_| "2026-11-08T00:00:00Z".to_string()),
                    user,
                    host,
                    action,
                    format!("details for event {i}"),
                    if i % 7 == 0 { "T1078, T1059" } else { "" },
                    format!("{{\"EventID\":\"{i}\"}}")
                ])?;
            }
        }
        tx.commit()?;
        Ok(conn)
    }

    #[test]
    fn test_session_paging_and_total_counts() {
        let temp_dir = std::env::temp_dir().join(format!("test_session_paging_{}", std::process::id()));
        let _ = fs::create_dir_all(&temp_dir);
        let db_path = temp_dir.join("session.db");

        let _ = create_test_session_db(&db_path, 1205).unwrap();

        // 1. Unfiltered page 1 (size 300)
        let (page1, total, has_more) =
            query_session_page(&db_path, 1, 300, None, None, None, false).unwrap();
        assert_eq!(total, 1205, "Total count must be exactly 1205");
        assert_eq!(page1.len(), 300, "Page 1 must contain exactly 300 rows");
        assert!(has_more, "Must have more pages");
        assert_eq!(page1.first().unwrap().row_num, 1);

        // 2. Page 5 (last page: 1205 - 1200 = 5 rows)
        let (page5, total5, has_more5) =
            query_session_page(&db_path, 5, 300, None, None, None, false).unwrap();
        assert_eq!(total5, 1205);
        assert_eq!(page5.len(), 5);
        assert!(!has_more5);

        // 3. Traversal across all pages yields all 1205 unique row IDs
        let mut all_ids = HashSet::new();
        for p in 1..=5 {
            let (page, _, _) = query_session_page(&db_path, p, 300, None, None, None, false).unwrap();
            for ev in page {
                all_ids.insert(ev.row_num);
            }
        }
        assert_eq!(all_ids.len(), 1205, "All 1205 IDs must be traversed without gaps or duplicates");

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_session_filtering_across_entire_dataset() {
        let temp_dir = std::env::temp_dir().join(format!("test_session_filters_{}", std::process::id()));
        let _ = fs::create_dir_all(&temp_dir);
        let db_path = temp_dir.join("session.db");

        let _ = create_test_session_db(&db_path, 1205).unwrap();

        // Quick search for "event 1200" (matches only record 1200, located on the final page)
        let (res, total, _) =
            query_session_page(&db_path, 1, 300, Some("event 1200"), None, None, false).unwrap();
        assert_eq!(total, 1, "Quick search must find record 1200 across all 1205 rows");
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].row_num, 1200);

        // Column filter: user == "alice"
        let filters = vec![TimelineFilter {
            field: "user".to_string(),
            operator: "equals".to_string(),
            value: "alice".to_string(),
        }];
        let (_, alice_total, _) =
            query_session_page(&db_path, 1, 300, None, Some(&filters), None, false).unwrap();
        assert_eq!(alice_total, 602, "Alice matches exactly 602 rows out of 1205");

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_undated_events_deterministic_order() {
        let temp_dir = std::env::temp_dir().join(format!("test_session_undated_{}", std::process::id()));
        let _ = fs::create_dir_all(&temp_dir);
        let db_path = temp_dir.join("session.db");

        let _ = create_test_session_db(&db_path, 100).unwrap();

        // In our fixture, every 10th record is undated (epoch = None, time_status = 1)
        // Deterministic order requires dated events first (time_status = 0), undated last (time_status = 1)
        let (all_events, total, _) =
            query_session_page(&db_path, 1, 100, None, None, None, false).unwrap();
        assert_eq!(total, 100);

        let first_undated_idx = all_events.iter().position(|e| e.epoch_ms.is_none()).unwrap();
        assert_eq!(first_undated_idx, 90, "First 90 events must be dated, last 10 undated");

        // Undated events must be sorted stably by file_name and source_row_num
        let undated = &all_events[90..];
        assert_eq!(undated.len(), 10);
        let undated_rows: Vec<i64> = undated.iter().map(|e| e.row_num).collect();
        assert_eq!(undated_rows, vec![10, 20, 30, 40, 50, 60, 70, 80, 90, 100]);

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
