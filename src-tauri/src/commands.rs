use crate::db::{self, ColumnMeta, ImportInfo};
use crate::export;
use crate::intel::analyst::{self, AnalystAnswer};
use crate::intel::ignore_rules::{self, IgnoreRulesListing, NewIgnoreRuleInput};
use crate::intel::matcher::{self, IntelScanSummary};
use crate::intel::{llm_parser, parser as guided_parser, query as guided_query, roles, time};
use crate::query::{self, QueryExpression, QueryPage, QuerySpec};
use crate::report::{self, ReportExportSummary};
use crate::semantic;
use crate::tabular_import;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{path::BaseDirectory, AppHandle, Emitter, Manager, State};

const IMPORT_CACHE_RECOVERY_MAX_ATTEMPTS: usize = 64;
const IMPORT_CACHE_RECOVERY_MAX_ELAPSED: Duration = Duration::from_secs(15);

#[derive(Debug)]
enum ImportCacheOpenError {
    Reimportable,
    Preserved(String),
}

fn cache_open_error_is_reimportable(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase)
    )
}

fn cache_metadata_error_is_reimportable(error: &rusqlite::Error, table: &str) -> bool {
    if cache_open_error_is_reimportable(error) {
        return true;
    }
    match error {
        rusqlite::Error::QueryReturnedNoRows => true,
        rusqlite::Error::SqliteFailure(code, Some(message)) => {
            code.code == rusqlite::ErrorCode::Unknown
                && (message == &format!("no such table: {table}")
                    || message.starts_with("no such column:"))
        }
        // Conversion/index/type failures mean the cache metadata itself does not match the
        // schema this version writes. Other SQLite failures may be transient access, I/O, or
        // contention errors and must preserve the existing database.
        rusqlite::Error::SqliteFailure(_, _) => false,
        rusqlite::Error::FromSqlConversionFailure(_, _, _)
        | rusqlite::Error::IntegralValueOutOfRange(_, _)
        | rusqlite::Error::Utf8Error(_)
        | rusqlite::Error::InvalidColumnIndex(_)
        | rusqlite::Error::InvalidColumnName(_)
        | rusqlite::Error::InvalidColumnType(_, _, _) => true,
        _ => false,
    }
}

fn load_existing_cache_metadata_for_import(
    conn: &rusqlite::Connection,
) -> Result<(Vec<ColumnMeta>, ImportInfo), ImportCacheOpenError> {
    let columns = db::load_columns(conn).map_err(|error| {
        if cache_metadata_error_is_reimportable(&error, "_meta") {
            ImportCacheOpenError::Reimportable
        } else {
            ImportCacheOpenError::Preserved(format!(
                "the existing cache opened, but its column metadata could not be read safely; it was preserved and was not re-imported: {error}"
            ))
        }
    })?;
    let info = db::load_import_info(conn).map_err(|error| {
        if cache_metadata_error_is_reimportable(&error, "_import_info") {
            ImportCacheOpenError::Reimportable
        } else {
            ImportCacheOpenError::Preserved(format!(
                "the existing cache opened, but its import metadata could not be read safely; it was preserved and was not re-imported: {error}"
            ))
        }
    })?;
    Ok((columns, info))
}

fn open_existing_cache_for_import(
    db_path: &Path,
) -> Result<rusqlite::Connection, ImportCacheOpenError> {
    open_existing_cache_for_import_with_limits(
        db_path,
        IMPORT_CACHE_RECOVERY_MAX_ATTEMPTS,
        IMPORT_CACHE_RECOVERY_MAX_ELAPSED,
    )
}

fn open_existing_cache_for_import_with_limits(
    db_path: &Path,
    max_attempts: usize,
    max_elapsed: Duration,
) -> Result<rusqlite::Connection, ImportCacheOpenError> {
    let started = std::time::Instant::now();
    let max_attempts = max_attempts.max(1);
    let mut attempts = 0_usize;
    let mut recovery_started = false;

    loop {
        attempts += 1;
        match db::open(db_path) {
            Ok(conn) => return Ok(conn),
            Err(error) if db::is_row_time_recovery_backlog(&error) => {
                recovery_started = true;
                if attempts >= max_attempts || started.elapsed() >= max_elapsed {
                    return Err(ImportCacheOpenError::Preserved(format!(
                        "timestamp recovery for the existing cache did not finish after {attempts} bounded open attempts; the existing cache was preserved and was not re-imported: {error}"
                    )));
                }
            }
            Err(error) if recovery_started => {
                return Err(ImportCacheOpenError::Preserved(format!(
                    "timestamp recovery for the existing cache could not continue after {attempts} bounded open attempts; the existing cache was preserved and was not re-imported: {error}"
                )));
            }
            Err(error) if cache_open_error_is_reimportable(&error) => {
                return Err(ImportCacheOpenError::Reimportable);
            }
            Err(error) => {
                return Err(ImportCacheOpenError::Preserved(format!(
                    "the existing cache could not be opened safely; it was preserved and was not re-imported. Retry after resolving database access or contention: {error}"
                )));
            }
        }
    }
}

pub struct AppStateInner {
    pub db_path: PathBuf,
    pub columns: Vec<ColumnMeta>,
    pub generation: u64,
}

#[derive(Default)]
pub struct AppState {
    pub loaded: Mutex<Option<AppStateInner>>,
    pub semantic: Arc<Mutex<Option<Arc<semantic::SemanticModel>>>>,
    semantic_cancel: Mutex<Option<Arc<AtomicBool>>>,
    next_generation: AtomicU64,
    /// Guards against overlapping `import_sheet` calls (e.g. a double-clicked "Load Sheet"
    /// button, or opening a second file while the first is still importing). Without this,
    /// concurrent imports can race on the same cache file and on which result last wins the
    /// `loaded` slot — see AGENT_NOTES.md 2026-07-08 for the QA pass that found this.
    busy: AtomicBool,
    /// Reject duplicate report IPC calls instead of allowing long-running workbook exports to
    /// race at publication.
    report_busy: Arc<AtomicBool>,
}

#[derive(Debug)]
struct ReportExportGuard {
    busy: Arc<AtomicBool>,
}

impl ReportExportGuard {
    fn acquire(busy: &Arc<AtomicBool>) -> Result<Self, String> {
        busy.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .map_err(|_| "another report export is already running".to_string())?;
        Ok(Self {
            busy: Arc::clone(busy),
        })
    }
}

impl Drop for ReportExportGuard {
    fn drop(&mut self) {
        self.busy.store(false, Ordering::SeqCst);
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportSummary {
    pub row_count: i64,
    pub columns: Vec<ColumnMeta>,
    pub cache_db_path: String,
    pub elapsed_ms: u128,
    pub from_cache: bool,
    pub released_ai_memory: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct ImportProgressPayload {
    rows_done: u64,
    rows_total: u64,
    phase: String,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub enum ExportFormat {
    Csv,
    Xlsx,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportSummary {
    pub row_count: i64,
    pub dest_path: String,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct ExportProgressPayload {
    rows_done: i64,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct IntelScanProgressPayload {
    rows_done: i64,
    rows_total: i64,
    phase: String,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct SemanticIndexProgressPayload {
    build_id: i64,
    rows_done: i64,
    rows_total: i64,
    documents_embedded: i64,
    mappings_written: i64,
    documents_skipped: i64,
    mappings_skipped: i64,
    cells_truncated: i64,
    columns_omitted: i64,
    chunks_omitted: i64,
    resumed_from_row: i64,
    phase: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticIndexStatus {
    pub ready: bool,
    pub rows_indexed: i64,
    pub documents_skipped: i64,
    pub mappings_skipped: i64,
    pub cells_truncated: i64,
    pub columns_omitted: i64,
    pub chunks_omitted: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemanticPreviewOutcome {
    used: bool,
    code: &'static str,
    message: String,
    selection_id: Option<String>,
}

enum SemanticPreparation {
    Selection(semantic::SemanticSelectionSummary),
    Fallback(SemanticPreviewOutcome),
}

impl SemanticPreviewOutcome {
    fn fallback(code: &'static str, reason: impl AsRef<str>) -> Self {
        Self {
            used: false,
            code,
            message: format!(
                "Semantic matching was not used: {} Exact and structured search remains available.",
                compact_diagnostic(reason.as_ref())
            ),
            selection_id: None,
        }
    }

    fn fallback_for_selection(
        code: &'static str,
        reason: impl AsRef<str>,
        selection_id: String,
    ) -> Self {
        let mut outcome = Self::fallback(code, reason);
        outcome.selection_id = Some(selection_id);
        outcome
    }

    fn applied(selection: &semantic::SemanticSelectionSummary) -> Self {
        Self {
            used: true,
            code: "applied",
            message: format!(
                "Semantic matching was used: the trusted selection retained {} document(s) and expands to {} raw row(s).",
                selection.documents_retained, selection.rows_matched
            ),
            selection_id: Some(selection.selection_id.clone()),
        }
    }
}

fn compact_diagnostic(value: &str) -> String {
    const MAX_DIAGNOSTIC_CHARS: usize = 1_024;
    let normalized = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut characters = normalized.chars();
    let mut compact = characters
        .by_ref()
        .take(MAX_DIAGNOSTIC_CHARS - 3)
        .collect::<String>();
    if characters.next().is_some() {
        compact.push_str("...");
    }
    if !compact
        .chars()
        .last()
        .is_some_and(|character| matches!(character, '.' | '!' | '?'))
    {
        compact.push('.');
    }
    compact
}

fn semantic_selection_id_for_preparation(preparation: &SemanticPreparation) -> Option<&str> {
    match preparation {
        SemanticPreparation::Selection(selection) if selection.documents_retained > 0 => {
            Some(selection.selection_id.as_str())
        }
        SemanticPreparation::Selection(_) | SemanticPreparation::Fallback(_) => None,
    }
}

fn prevalidate_semantic_preparation(
    preparation: SemanticPreparation,
    validate: impl FnOnce(&str) -> Result<(), String>,
) -> SemanticPreparation {
    match preparation {
        SemanticPreparation::Selection(selection) if selection.documents_retained > 0 => {
            match validate(&selection.selection_id) {
                Ok(()) => SemanticPreparation::Selection(selection),
                Err(error) => SemanticPreparation::Fallback(
                    SemanticPreviewOutcome::fallback_for_selection(
                        "selection_application_failed",
                        format!(
                            "the trusted semantic selection could not be attached to the validated preview ({error})"
                        ),
                        selection.selection_id,
                    ),
                ),
            }
        }
        other => other,
    }
}

/// The local model is invoked exactly once. In particular, model, grounding, database, or
/// validation errors must not be reinterpreted by a second potentially different inference.
fn plan_with_prevalidated_semantic_selection<T>(
    selection_id: Option<&str>,
    build: impl FnOnce(Option<&str>) -> Result<T, String>,
) -> Result<T, String> {
    build(selection_id)
}

fn expression_uses_semantic_selection(expression: &QueryExpression, selection_id: &str) -> bool {
    match expression {
        QueryExpression::And { children } | QueryExpression::Or { children } => children
            .iter()
            .any(|child| expression_uses_semantic_selection(child, selection_id)),
        QueryExpression::Not { child } => expression_uses_semantic_selection(child, selection_id),
        QueryExpression::SemanticSelection {
            selection_id: candidate,
        } => candidate == selection_id,
        QueryExpression::MatchNone
        | QueryExpression::Search { .. }
        | QueryExpression::Predicate { .. }
        | QueryExpression::RowIds { .. }
        | QueryExpression::IntelTactic { .. }
        | QueryExpression::IntelTechnique { .. }
        | QueryExpression::IntelAny => false,
    }
}

fn preview_uses_semantic_selection(
    preview: &guided_parser::GuidedQueryPreview,
    selection_id: &str,
) -> bool {
    preview
        .query_spec
        .as_ref()
        .and_then(|spec| spec.expression.as_ref())
        .is_some_and(|expression| expression_uses_semantic_selection(expression, selection_id))
}

fn prepare_semantic_selection(
    conn: &mut rusqlite::Connection,
    columns: &[ColumnMeta],
    query_text: &str,
    semantic_model: &Arc<Mutex<Option<Arc<semantic::SemanticModel>>>>,
    semantic_paths: &Result<(PathBuf, PathBuf, PathBuf), String>,
) -> SemanticPreparation {
    match semantic::semantic_index_ready(conn, columns) {
        Ok(false) => {
            return SemanticPreparation::Fallback(SemanticPreviewOutcome::fallback(
                "index_not_ready",
                "the semantic index is not ready yet; preparation may still be running. Preview again after semantic matching reports ready",
            ));
        }
        Err(error) => {
            return SemanticPreparation::Fallback(SemanticPreviewOutcome::fallback(
                "index_validation_failed",
                format!(
                    "the semantic index could not be validated because of a database or index-integrity error ({error})"
                ),
            ));
        }
        Ok(true) => {}
    }

    let (model_path, tokenizer_path, config_path) = match semantic_paths {
        Ok(paths) => paths,
        Err(error) => {
            return SemanticPreparation::Fallback(SemanticPreviewOutcome::fallback(
                "resource_unavailable",
                format!("required local semantic resources are unavailable ({error})"),
            ));
        }
    };
    let model = {
        let mut guard = match semantic_model.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return SemanticPreparation::Fallback(SemanticPreviewOutcome::fallback(
                    "model_lock_failed",
                    "the in-memory semantic model lock is unavailable; restart the application before relying on semantic matching",
                ));
            }
        };
        if guard.is_none() {
            match semantic::SemanticModel::load(model_path, tokenizer_path, config_path) {
                Ok(model) => *guard = Some(Arc::new(model)),
                Err(error) => {
                    return SemanticPreparation::Fallback(SemanticPreviewOutcome::fallback(
                        "model_load_failed",
                        format!("the local semantic model could not be loaded ({error})"),
                    ));
                }
            }
        }
        match guard.as_ref().cloned() {
            Some(model) => model,
            None => {
                return SemanticPreparation::Fallback(SemanticPreviewOutcome::fallback(
                    "model_initialization_failed",
                    "the local semantic model did not remain initialized",
                ));
            }
        }
    };

    match semantic::create_semantic_selection(
        conn,
        columns,
        model.as_ref(),
        query_text,
        semantic::SemanticSearchPolicy::default(),
    ) {
        Ok(selection) => SemanticPreparation::Selection(selection),
        Err(error) => SemanticPreparation::Fallback(SemanticPreviewOutcome::fallback(
            "selection_failed",
            format!("semantic candidate ranking or the database-backed selection failed ({error})"),
        )),
    }
}

fn record_semantic_preview_outcome(
    conn: &rusqlite::Connection,
    columns: &[ColumnMeta],
    query_text: &str,
    llm_audit_id: Option<i64>,
    outcome: &SemanticPreviewOutcome,
) -> Result<(), String> {
    let identity = llm_parser::dataset_identity(conn, columns)
        .map_err(|error| format!("binding semantic retrieval audit to the dataset: {error}"))?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _semantic_retrieval_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            llm_audit_id INTEGER,
            input_sha256 TEXT NOT NULL,
            dataset_schema_sha256 TEXT NOT NULL,
            dataset_import_sha256 TEXT NOT NULL,
            semantic_used INTEGER NOT NULL CHECK (semantic_used IN (0, 1)),
            outcome_code TEXT NOT NULL,
            detail TEXT NOT NULL,
            selection_id TEXT,
            created_at TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS _semantic_retrieval_audit_llm
            ON _semantic_retrieval_audit(llm_audit_id);",
    )
    .map_err(|error| format!("creating semantic retrieval audit table: {error}"))?;
    conn.execute(
        "INSERT INTO _semantic_retrieval_audit (
            llm_audit_id, input_sha256, dataset_schema_sha256, dataset_import_sha256,
            semantic_used, outcome_code, detail, selection_id, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![
            llm_audit_id,
            llm_parser::sha256_text(query_text.trim()),
            identity.schema_sha256,
            identity.import_sha256,
            if outcome.used { 1_i64 } else { 0_i64 },
            outcome.code,
            outcome.message,
            outcome.selection_id,
            chrono::Utc::now().to_rfc3339(),
        ],
    )
    .map_err(|error| format!("recording semantic retrieval outcome: {error}"))?;
    Ok(())
}

fn keep_primary_result_after_best_effort<T>(
    primary: Result<T, String>,
    best_effort: impl FnOnce() -> anyhow::Result<()>,
) -> Result<T, String> {
    let value = primary?;
    let _ = best_effort();
    Ok(value)
}

fn accept_and_advance_semantic_archive(
    conn: &mut rusqlite::Connection,
    audit_id: i64,
    intent_token: &str,
) -> Result<(), String> {
    let accepted = guided_parser::accept_llm_audit(conn, audit_id, intent_token)
        .map_err(|error| error.to_string());
    keep_primary_result_after_best_effort(accepted, || {
        semantic::archive_required_semantic_audits_slice(conn).map(|_| ())
    })
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct ReportExportProgressPayload {
    request_id: u64,
    rows_done: i64,
    sheet: String,
}

fn now_marker() -> String {
    chrono::Utc::now().to_rfc3339()
}

fn cancel_semantic_index_build(state: &AppState) {
    if let Ok(mut current) = state.semantic_cancel.lock() {
        if let Some(cancelled) = current.take() {
            cancelled.store(true, Ordering::SeqCst);
        }
    }
}

/// Advances the loaded-dataset epoch and clears its snapshot as one mutex-protected transition.
/// Publication holds the same mutex through its final rename, so a new import/removal cannot
/// advance the epoch in the interval between publication validation and replacement.
///
/// Lock order is `loaded` then `semantic_cancel`. Semantic request cleanup releases
/// `semantic_cancel` before it checks `loaded`, so the order cannot form an ABBA cycle.
fn advance_generation_and_clear_loaded(state: &AppState) -> Result<u64, String> {
    let mut loaded = state
        .loaded
        .lock()
        .map_err(|_| "app state lock poisoned".to_string())?;
    let generation = state.next_generation.fetch_add(1, Ordering::SeqCst) + 1;
    cancel_semantic_index_build(state);
    *loaded = None;
    Ok(generation)
}

fn clear_semantic_cancellation_if_current(
    current: &Mutex<Option<Arc<AtomicBool>>>,
    completed: &Arc<AtomicBool>,
) -> Result<(), String> {
    let mut current = current
        .lock()
        .map_err(|_| "semantic cancellation lock poisoned".to_string())?;
    if current
        .as_ref()
        .is_some_and(|active| Arc::ptr_eq(active, completed))
    {
        current.take();
    }
    Ok(())
}

fn finish_semantic_task<T>(
    task_result: Result<T, String>,
    cleanup_result: Result<(), String>,
) -> Result<T, String> {
    match task_result {
        Ok(result) => {
            cleanup_result?;
            Ok(result)
        }
        Err(error) => {
            let _ = cleanup_result;
            Err(error)
        }
    }
}

fn state_snapshot(state: &State<'_, AppState>) -> Result<(PathBuf, Vec<ColumnMeta>, u64), String> {
    let guard = state
        .loaded
        .lock()
        .map_err(|_| "app state lock poisoned".to_string())?;
    let inner = guard
        .as_ref()
        .ok_or_else(|| "no file loaded — call import_sheet first".to_string())?;
    Ok((
        inner.db_path.clone(),
        inner.columns.clone(),
        inner.generation,
    ))
}

fn loaded_generation_is_current(
    state: &AppState,
    expected_db_path: &Path,
    expected_generation: u64,
) -> Result<bool, String> {
    let guard = state
        .loaded
        .lock()
        .map_err(|_| "app state lock poisoned".to_string())?;
    Ok(
        state.next_generation.load(Ordering::SeqCst) == expected_generation
            && guard.as_ref().is_some_and(|inner| {
                inner.generation == expected_generation && inner.db_path == expected_db_path
            }),
    )
}

fn publish_export_if_current(
    app: &AppHandle,
    expected_db_path: &Path,
    expected_generation: u64,
    temporary_path: &Path,
    destination_path: &Path,
) -> anyhow::Result<()> {
    let state = app.state::<AppState>();
    publish_export_for_state_if_current(
        &state,
        expected_db_path,
        expected_generation,
        temporary_path,
        destination_path,
    )
}

fn publish_export_for_state_if_current(
    state: &AppState,
    expected_db_path: &Path,
    expected_generation: u64,
    temporary_path: &Path,
    destination_path: &Path,
) -> anyhow::Result<()> {
    with_current_loaded_generation(state, expected_db_path, expected_generation, || {
        export::publish_completed_export(temporary_path, destination_path)
    })
}

fn with_current_loaded_generation<T>(
    state: &AppState,
    expected_db_path: &Path,
    expected_generation: u64,
    action: impl FnOnce() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let guard = state
        .loaded
        .lock()
        .map_err(|_| anyhow::anyhow!("app state lock poisoned"))?;
    let still_current = state.next_generation.load(Ordering::SeqCst) == expected_generation
        && guard.as_ref().is_some_and(|inner| {
            inner.generation == expected_generation && inner.db_path == expected_db_path
        });
    if !still_current {
        anyhow::bail!("the loaded file or sheet changed while the export was running");
    }
    // Keep the state lock through the action/atomic replace. Every epoch transition takes this
    // same lock before incrementing `next_generation`, so no new generation can begin between
    // validation and publication.
    action()
}

#[tauri::command]
pub async fn list_sheets(path: String) -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        tabular_import::list_sheet_names(std::path::Path::new(&path)).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("sheet listing task join error: {e}"))?
}

#[tauri::command]
pub async fn import_sheet(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    sheet: String,
) -> Result<ImportSummary, String> {
    if state
        .busy
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err(
            "Another file is already being imported — please wait for it to finish.".to_string(),
        );
    }
    let generation = match advance_generation_and_clear_loaded(&state) {
        Ok(generation) => generation,
        Err(error) => {
            state.busy.store(false, Ordering::SeqCst);
            return Err(error);
        }
    };
    // Hand the AI models' memory (the ~1.1 GB guided-search LLM plus the semantic index
    // model and their inference buffers) back to the OS before the import's own
    // memory-heavy work starts — on RAM-constrained machines a resident model measurably
    // slows every later import. Both reload lazily on the next AI use.
    let released_ai_memory = release_ai_models(&state);
    let result = import_sheet_locked(&app, &state, path, sheet, generation).await;
    state.busy.store(false, Ordering::SeqCst);
    result.map(|mut summary| {
        summary.released_ai_memory = released_ai_memory;
        summary
    })
}

/// Stops the managed gpt-oss process and drops the embedded semantic model when it is idle.
/// `try_lock` keeps an in-flight semantic operation safe; skipping that release is intentional.
fn release_ai_models(state: &AppState) -> bool {
    let mut released = crate::local_ai_runtime::GLOBAL_SUPERVISOR
        .stop_if_idle()
        .unwrap_or(false);
    if let Ok(mut slot) = state.semantic.try_lock() {
        released |= slot.take().is_some();
    }
    released
}

/// Does the actual work of `import_sheet`, once the `busy` guard is held. The cache file at
/// `db_path` is only ever written by renaming a fully-built temp file into place — a crash, a
/// disk-full error, or any other failure partway through `tabular_import::import_into_db` leaves
/// only the `.tmp` file behind, never a broken `db_path`. On a cache hit, the recorded
/// `sheet_name` is checked against the requested sheet before trusting it, as defense in depth
/// against the (now hash-prevented, but still worth guarding) case of two different sheets
/// resolving to the same cache path.
async fn import_sheet_locked(
    app: &AppHandle,
    state: &State<'_, AppState>,
    path: String,
    sheet: String,
    generation: u64,
) -> Result<ImportSummary, String> {
    let start = std::time::Instant::now();
    let source_path = PathBuf::from(&path);

    let db_path = db::cache_db_path(&source_path, &sheet).map_err(|e| e.to_string())?;

    let app_for_task = app.clone();
    let path_for_task = source_path.clone();
    let sheet_for_task = sheet.clone();
    let db_path_for_task = db_path.clone();

    let (columns, row_count, from_cache, warning) = tauri::async_runtime::spawn_blocking(
        move || -> Result<(Vec<ColumnMeta>, i64, bool, Option<String>), String> {
            if db_path_for_task.exists() {
                match open_existing_cache_for_import(&db_path_for_task) {
                    Ok(conn) => match load_existing_cache_metadata_for_import(&conn) {
                        Ok((columns, info)) if info.sheet_name == sheet_for_task => {
                            return Ok((columns, info.row_count, true, None));
                        }
                        Ok(_) | Err(ImportCacheOpenError::Reimportable) => {}
                        Err(ImportCacheOpenError::Preserved(message)) => return Err(message),
                    },
                    Err(ImportCacheOpenError::Preserved(message)) => {
                        return Err(message);
                    }
                    Err(ImportCacheOpenError::Reimportable) => {}
                }
                // Cache file exists but isn't usable (sheet-name mismatch, or corrupt/partial
                // leftovers) — fall through and rebuild it below rather than failing outright.
            }

            let tmp_db_path = PathBuf::from(format!("{}.tmp", db_path_for_task.display()));
            let _ = std::fs::remove_file(&tmp_db_path);

            let import_result = tabular_import::import_into_db(
                &path_for_task,
                &sheet_for_task,
                &tmp_db_path,
                |done, total| {
                    let _ = app_for_task.emit(
                        "import-progress",
                        ImportProgressPayload {
                            rows_done: done,
                            rows_total: total,
                            phase: "reading".to_string(),
                        },
                    );
                },
            );
            let import_result = match import_result {
                Ok(result) => result,
                Err(err) => {
                    let _ = std::fs::remove_file(&tmp_db_path);
                    return Err(err.to_string());
                }
            };

            let _ = app_for_task.emit(
                "import-progress",
                ImportProgressPayload {
                    rows_done: import_result.row_count as u64,
                    rows_total: import_result.row_count as u64,
                    phase: "indexing".to_string(),
                },
            );

            let record_result = db::open(&tmp_db_path).and_then(|conn| {
                db::record_import_info(
                    &conn,
                    &ImportInfo {
                        source_path: path_for_task.display().to_string(),
                        sheet_name: sheet_for_task,
                        row_count: import_result.row_count,
                        imported_at: now_marker(),
                    },
                )
            });
            if let Err(err) = record_result {
                let _ = std::fs::remove_file(&tmp_db_path);
                return Err(err.to_string());
            }

            // Publish atomically: only a fully-imported, fully-recorded DB ever lands at
            // db_path. std::fs::rename fails on Windows if the target exists, so clear any
            // stale leftover first (only reachable via the mismatch/corruption fallback above).
            let _ = std::fs::remove_file(&db_path_for_task);
            std::fs::rename(&tmp_db_path, &db_path_for_task).map_err(|e| e.to_string())?;

            Ok((import_result.columns, import_result.row_count, false, import_result.warning))
        },
    )
    .await
    .map_err(|e| format!("import task join error: {e}"))??;

    {
        let mut guard = state
            .loaded
            .lock()
            .map_err(|_| "app state lock poisoned".to_string())?;
        if state.next_generation.load(Ordering::SeqCst) != generation {
            return Err(
                "the file import was canceled because the loaded-file state changed".into(),
            );
        }
        *guard = Some(AppStateInner {
            db_path: db_path.clone(),
            columns: columns.clone(),
            generation,
        });
    }

    Ok(ImportSummary {
        row_count,
        columns,
        cache_db_path: db_path.display().to_string(),
        elapsed_ms: start.elapsed().as_millis(),
        from_cache,
        released_ai_memory: false,
        warning,
    })
}

#[tauri::command]
pub async fn query_rows(state: State<'_, AppState>, spec: QuerySpec) -> Result<QueryPage, String> {
    // Row queries must never run as sync commands: those serialize on the main thread, so a
    // slow page fetch during background indexing would freeze the whole UI behind it.
    let (db_path, columns, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        query::query_rows(&conn, &columns, &spec).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("row query task join error: {e}"))?
}

#[tauri::command]
pub async fn count_rows(state: State<'_, AppState>, spec: QuerySpec) -> Result<i64, String> {
    let (db_path, columns, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        query::count_rows(&conn, &columns, &spec).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("row count task join error: {e}"))?
}

#[tauri::command]
pub async fn semantic_index_status(
    state: State<'_, AppState>,
) -> Result<SemanticIndexStatus, String> {
    let (db_path, columns, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let conn = db::open(&db_path).map_err(|error| error.to_string())?;
        let ready =
            semantic::semantic_index_ready(&conn, &columns).map_err(|error| error.to_string())?;
        let rows_indexed =
            semantic::semantic_indexed_rows(&conn, &columns).map_err(|error| error.to_string())?;
        let coverage = semantic::semantic_index_coverage(&conn, &columns)
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        Ok(SemanticIndexStatus {
            ready,
            rows_indexed,
            documents_skipped: coverage.documents_skipped,
            mappings_skipped: coverage.mappings_skipped,
            cells_truncated: coverage.cells_truncated,
            columns_omitted: coverage.columns_omitted,
            chunks_omitted: coverage.chunks_omitted,
        })
    })
    .await
    .map_err(|e| format!("semantic status task join error: {e}"))?
}

#[tauri::command]
pub async fn build_semantic_index(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<semantic::SemanticIndexSummary, String> {
    let (db_path, columns, generation) = state_snapshot(&state)?;
    let indexed_db_path = db_path.clone();
    let model_path = resolve_llm_resource(&app, semantic::MODEL_RESOURCE_PATH)?;
    let tokenizer_path = resolve_llm_resource(&app, semantic::TOKENIZER_RESOURCE_PATH)?;
    let config_path = resolve_llm_resource(&app, semantic::CONFIG_RESOURCE_PATH)?;
    let semantic_model = Arc::clone(&state.semantic);
    let cancellation = Arc::new(AtomicBool::new(false));
    {
        let mut current = state
            .semantic_cancel
            .lock()
            .map_err(|_| "semantic cancellation lock poisoned".to_string())?;
        if let Some(previous) = current.replace(Arc::clone(&cancellation)) {
            previous.store(true, Ordering::SeqCst);
        }
    }
    let app_for_task = app.clone();
    let task_cancellation = Arc::clone(&cancellation);
    let task_result = tauri::async_runtime::spawn_blocking(move || {
        let mut conn = db::open(&db_path).map_err(|error| error.to_string())?;
        let rows_total: i64 = conn
            .query_row("SELECT COUNT(*) FROM rows", [], |row| row.get(0))
            .map_err(|error| error.to_string())?;
        let _ = app_for_task.emit(
            "semantic-index-progress",
            SemanticIndexProgressPayload {
                build_id: 0,
                rows_done: 0,
                rows_total,
                documents_embedded: 0,
                mappings_written: 0,
                documents_skipped: 0,
                mappings_skipped: 0,
                cells_truncated: 0,
                columns_omitted: 0,
                chunks_omitted: 0,
                resumed_from_row: 0,
                phase: "loadingModel".to_string(),
            },
        );
        let model = {
            let mut guard = semantic_model
                .lock()
                .map_err(|_| "semantic model lock poisoned".to_string())?;
            if guard.is_none() {
                *guard = Some(Arc::new(
                    semantic::SemanticModel::load(&model_path, &tokenizer_path, &config_path)
                        .map_err(|error| error.to_string())?,
                ));
            }
            guard
                .as_ref()
                .cloned()
                .ok_or_else(|| "semantic model failed to initialize".to_string())?
        };
        let progress_app = app_for_task.clone();
        let summary = semantic::ensure_semantic_index_v2(
            &mut conn,
            &columns,
            model.as_ref(),
            || task_cancellation.load(Ordering::SeqCst),
            move |progress| {
                let _ = progress_app.emit(
                    "semantic-index-progress",
                    SemanticIndexProgressPayload {
                        build_id: progress.build_id,
                        rows_done: progress.rows_scanned,
                        rows_total: progress.rows_total,
                        documents_embedded: progress.documents_embedded,
                        mappings_written: progress.mappings_written,
                        documents_skipped: progress.documents_skipped,
                        mappings_skipped: progress.mappings_skipped,
                        cells_truncated: progress.cells_truncated,
                        columns_omitted: progress.columns_omitted,
                        chunks_omitted: progress.chunks_omitted,
                        resumed_from_row: progress.resumed_from_row,
                        phase: progress.phase,
                    },
                );
            },
        )
        .map_err(|error| error.to_string())?;
        Ok::<_, String>(summary)
    })
    .await
    .map_err(|error| format!("semantic index task join error: {error}"))
    .and_then(|result| result);

    // Always retire this request's cancellation handle, including worker errors and panics. If a
    // newer request replaced it while this one ran, pointer identity keeps the newer handle live.
    // A cleanup failure is secondary and therefore never hides the worker's primary error.
    let cleanup_result =
        clear_semantic_cancellation_if_current(&state.semantic_cancel, &cancellation);
    let result = finish_semantic_task(task_result, cleanup_result)?;

    if !loaded_generation_is_current(&state, &indexed_db_path, generation)? {
        return Err(
            "the loaded file or sheet changed while the semantic index was building".to_string(),
        );
    }
    Ok(result)
}

#[tauri::command]
pub async fn parse_guided_query(
    app: AppHandle,
    state: State<'_, AppState>,
    query_text: String,
) -> Result<guided_parser::GuidedQueryPreview, String> {
    let (db_path, columns, generation) = state_snapshot(&state)?;
    let parsed_db_path = db_path.clone();
    let semantic_model = Arc::clone(&state.semantic);
    let semantic_paths = (|| {
        Ok::<_, String>((
            resolve_llm_resource(&app, semantic::MODEL_RESOURCE_PATH)?,
            resolve_llm_resource(&app, semantic::TOKENIZER_RESOURCE_PATH)?,
            resolve_llm_resource(&app, semantic::CONFIG_RESOURCE_PATH)?,
        ))
    })();
    let app_clone = app.clone();
    let model_installed = crate::local_ai_manager::get_model_dir(&app)
        .map(|dir| dir.join(crate::local_ai_manager::FINAL_FILENAME).is_file())
        .unwrap_or(false);
    let preview = tauri::async_runtime::spawn_blocking(
        move || -> Result<guided_parser::GuidedQueryPreview, String> {
            let mut conn = db::open(&db_path).map_err(|e| e.to_string())?;
            let semantic_preparation = prepare_semantic_selection(
                &mut conn,
                &columns,
                &query_text,
                &semantic_model,
                &semantic_paths,
            );
            let semantic_preparation =
                prevalidate_semantic_preparation(semantic_preparation, |selection_id| {
                    semantic::validate_semantic_selection(&conn, &columns, selection_id)
                        .map_err(|error| error.to_string())
                });
            let semantic_selection_id =
                semantic_selection_id_for_preparation(&semantic_preparation);
            let mut preview = if model_installed {
                let _inference_guard = crate::local_ai_runtime::GLOBAL_SUPERVISOR
                    .acquire_inference()?;
                match crate::local_ai_runtime::GLOBAL_SUPERVISOR.start(&app_clone) {
                    Ok((port, token)) => {
                        let address: SocketAddr = format!("127.0.0.1:{port}")
                            .parse()
                            .map_err(|error| format!("Parsing loopback address: {error}"))?;
                        let mut planner =
                            crate::local_ai_runtime::GptOssPlanner::connect(address, token)
                                .map_err(|error| error.to_string())?;
                        plan_with_prevalidated_semantic_selection(
                            semantic_selection_id,
                            |selection_id| {
                                guided_parser::parse_guided_query_with_llm_and_semantic_selection(
                                    &conn,
                                    &columns,
                                    &query_text,
                                    &mut planner,
                                    &[],
                                    selection_id,
                                )
                                .map_err(|error| error.to_string())
                            },
                        )?
                    }
                    Err(error) => {
                        let mut preview =
                            guided_parser::parse_guided_query(&conn, &columns, &query_text)
                                .map_err(|parse_error| parse_error.to_string())?;
                        preview.match_explanation.insert(
                            0,
                            format!("Local AI runtime unavailable ({error}); used Deterministic Offline search."),
                        );
                        preview
                    }
                }
            } else {
                let mut preview = guided_parser::parse_guided_query(&conn, &columns, &query_text)
                    .map_err(|error| error.to_string())?;
                preview.match_explanation.insert(
                    0,
                    "Deterministic Offline search used (gpt-oss model not installed).".to_string(),
                );
                preview
            };
            let outcome = match semantic_preparation {
                SemanticPreparation::Fallback(outcome) => outcome,
                SemanticPreparation::Selection(selection)
                    if selection.documents_retained == 0 =>
                {
                    SemanticPreviewOutcome::fallback_for_selection(
                        "no_candidates",
                        "no semantic document candidates met the bounded ranking policy",
                        selection.selection_id,
                    )
                }
                SemanticPreparation::Selection(selection)
                    if preview_uses_semantic_selection(&preview, &selection.selection_id) =>
                {
                    preview
                        .match_explanation
                        .extend(selection.warnings.iter().cloned());
                    SemanticPreviewOutcome::applied(&selection)
                }
                SemanticPreparation::Selection(selection) => {
                    SemanticPreviewOutcome::fallback_for_selection(
                        "selection_not_applied",
                        "semantic candidates were ranked, but the validated preview contains no trusted semantic selection",
                        selection.selection_id,
                    )
                }
            };
            preview.semantic_status = Some(outcome.code.to_string());
            preview.match_explanation.push(outcome.message.clone());
            record_semantic_preview_outcome(
                &conn,
                &columns,
                &query_text,
                preview.audit_id,
                &outcome,
            )?;
            Ok(preview)
        },
    )
    .await
    .map_err(|error| format!("local AI parse task join error: {error}"))??;

    if !loaded_generation_is_current(&state, &parsed_db_path, generation)? {
        if let Some(audit_id) = preview.audit_id {
            if let Ok(conn) = db::open(&parsed_db_path) {
                let _ = guided_parser::set_llm_audit_decision(
                    &conn,
                    audit_id,
                    &preview.intent_token,
                    guided_parser::ExaminerDecision::Edited,
                );
            }
        }
        return Err(
            "the loaded file or sheet changed while local AI was parsing; the stale preview was discarded"
                .to_string(),
        );
    }
    Ok(preview)
}

#[tauri::command]
pub async fn accept_guided_query(
    state: State<'_, AppState>,
    intent_token: String,
    audit_id: i64,
) -> Result<(), String> {
    let (db_path, _, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut conn = db::open(&db_path).map_err(|error| error.to_string())?;
        accept_and_advance_semantic_archive(&mut conn, audit_id, &intent_token)
    })
    .await
    .map_err(|e| format!("guided accept task join error: {e}"))?
}

#[tauri::command]
pub async fn run_guided_query(
    state: State<'_, AppState>,
    intent_token: String,
    audit_id: i64,
    cursor: Option<query::Cursor>,
    limit: Option<u32>,
) -> Result<QueryPage, String> {
    let (db_path, columns, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut conn = db::open(&db_path).map_err(|e| e.to_string())?;
        accept_and_advance_semantic_archive(&mut conn, audit_id, &intent_token)?;
        guided_query::run_guided_query(&conn, &columns, &intent_token, cursor, limit)
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|e| format!("guided query task join error: {e}"))?
}

#[tauri::command]
pub async fn set_guided_parse_decision(
    state: State<'_, AppState>,
    audit_id: i64,
    intent_token: String,
    decision: guided_parser::ExaminerDecision,
) -> Result<(), String> {
    let (db_path, _, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let conn = db::open(&db_path).map_err(|error| error.to_string())?;
        guided_parser::set_llm_audit_decision(&conn, audit_id, &intent_token, decision)
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|e| format!("parse decision task join error: {e}"))?
}

#[tauri::command]
pub fn clear_loaded_file(state: State<'_, AppState>) -> Result<(), String> {
    advance_generation_and_clear_loaded(&state)?;
    Ok(())
}

fn resolve_llm_resource(app: &AppHandle, relative_path: &str) -> Result<PathBuf, String> {
    let bundled = app
        .path()
        .resolve(relative_path, BaseDirectory::Resource)
        .map_err(|error| format!("resolving local AI resource: {error}"))?;
    if bundled.is_file() {
        return Ok(bundled);
    }
    let development = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("resources")
        .join(relative_path);
    if development.is_file() {
        return Ok(development);
    }
    // Safe dev fallback: if 3b is requested but 1.5b is present on disk, use 1.5b
    if relative_path.contains("3b") {
        let fallback_rel = relative_path.replace("3b", "1.5b");
        if let Ok(b) = app.path().resolve(&fallback_rel, BaseDirectory::Resource) {
            if b.is_file() {
                return Ok(b);
            }
        }
        let dev_fallback = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join(&fallback_rel);
        if dev_fallback.is_file() {
            return Ok(dev_fallback);
        }
    }
    Err(format!(
        "local AI resource is missing: {}. Install an AI-enabled build or fetch the pinned model resources before running in development.",
        bundled.display()
    ))
}

#[tauri::command]
pub async fn detect_column_roles(
    state: State<'_, AppState>,
) -> Result<Vec<roles::ColumnRoleSuggestion>, String> {
    let (db_path, columns, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        roles::detect_column_roles(&conn, &columns).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("column role detection task join error: {e}"))?
}

#[tauri::command]
pub async fn set_column_role_status(
    state: State<'_, AppState>,
    role: String,
    sql_name: String,
    status: roles::RoleDecisionStatus,
) -> Result<roles::ColumnRoleSuggestion, String> {
    let (db_path, columns, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        roles::set_column_role_status(&conn, &columns, &role, &sql_name, status)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("column role update task join error: {e}"))?
}

// Ignore rules are per-file, stored in the currently loaded database like column roles are —
// not a shared global config. Same state_snapshot/db::open/spawn_blocking shape as
// set_column_role_status above; a file must be loaded to use any of these.

#[tauri::command]
pub async fn list_ignore_rules(state: State<'_, AppState>) -> Result<IgnoreRulesListing, String> {
    let (db_path, _, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        ignore_rules::list_ignore_rules(&conn).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("list ignore rules task join error: {e}"))?
}

#[tauri::command]
pub async fn add_custom_ignore_rule(
    state: State<'_, AppState>,
    input: NewIgnoreRuleInput,
) -> Result<IgnoreRulesListing, String> {
    let (db_path, _, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        ignore_rules::add_custom_ignore_rule(&conn, input).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("add ignore rule task join error: {e}"))?
}

#[tauri::command]
pub async fn delete_custom_ignore_rule(
    state: State<'_, AppState>,
    rule_id: String,
) -> Result<IgnoreRulesListing, String> {
    let (db_path, _, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        ignore_rules::delete_custom_ignore_rule(&conn, &rule_id).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("delete ignore rule task join error: {e}"))?
}

#[tauri::command]
pub async fn set_ignore_rule_enabled(
    state: State<'_, AppState>,
    rule_id: String,
    enabled: bool,
) -> Result<IgnoreRulesListing, String> {
    let (db_path, _, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        ignore_rules::set_ignore_rule_enabled(&conn, &rule_id, enabled).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("set ignore rule enabled task join error: {e}"))?
}

#[tauri::command]
pub async fn analyze_timestamp_column(
    state: State<'_, AppState>,
) -> Result<time::TimestampAnalysis, String> {
    let (db_path, columns, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || -> Result<time::TimestampAnalysis, String> {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        time::analyze_confirmed_timestamp_column(&conn, &columns).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("timestamp analysis task join error: {e}"))?
}

#[tauri::command]
pub async fn normalize_timestamp_column(
    app: AppHandle,
    state: State<'_, AppState>,
    naive_timezone: Option<String>,
    date_convention: Option<String>,
) -> Result<time::TimestampNormalizationSummary, String> {
    let (db_path, columns, generation) = state_snapshot(&state)?;
    let normalized_db_path = db_path.clone();
    let task_db_path = normalized_db_path.clone();
    let app_for_task = app.clone();
    let result = tauri::async_runtime::spawn_blocking(
        move || -> Result<time::TimestampNormalizationSummary, String> {
            let mut conn = db::open(&db_path).map_err(|e| e.to_string())?;
            time::normalize_timestamp_column_with_options_guarded(
                &mut conn,
                &columns,
                naive_timezone.as_deref(),
                date_convention.as_deref(),
                || {
                    let current_state = app_for_task.state::<AppState>();
                    loaded_generation_is_current(&current_state, &task_db_path, generation)
                        .map_err(|error| anyhow::anyhow!(error))
                },
            )
            .map_err(|e| e.to_string())
        },
    )
    .await
    .map_err(|e| format!("timestamp normalization task join error: {e}"))??;
    if !loaded_generation_is_current(&state, &normalized_db_path, generation)? {
        return Err(
            "timestamp normalization was superseded because the loaded file or sheet changed"
                .to_string(),
        );
    }
    Ok(result)
}

#[tauri::command]
pub async fn export_data(
    app: AppHandle,
    state: State<'_, AppState>,
    spec: QuerySpec,
    format: ExportFormat,
    dest_path: String,
) -> Result<ExportSummary, String> {
    let (db_path, columns, generation) = state_snapshot(&state)?;
    let exported_db_path = db_path.clone();
    let dest = PathBuf::from(&dest_path);
    let dest_for_task = dest.clone();
    let app_for_progress = app.clone();
    let app_for_publish = app.clone();

    let row_count = tauri::async_runtime::spawn_blocking(move || -> Result<i64, String> {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        let on_progress = |rows_done: i64| {
            let _ = app_for_progress.emit("export-progress", ExportProgressPayload { rows_done });
        };
        let publish = |temporary_path: &Path, destination_path: &Path| {
            publish_export_if_current(
                &app_for_publish,
                &exported_db_path,
                generation,
                temporary_path,
                destination_path,
            )
        };
        let result = match format {
            ExportFormat::Csv => export::export_csv_guarded(
                &conn,
                &columns,
                &spec,
                &dest_for_task,
                on_progress,
                publish,
            ),
            ExportFormat::Xlsx => export::export_xlsx_guarded(
                &conn,
                &columns,
                &spec,
                &dest_for_task,
                on_progress,
                publish,
            ),
        }
        .map_err(|e| e.to_string())?;
        Ok(result.row_count)
    })
    .await
    .map_err(|e| format!("export task join error: {e}"))??;

    Ok(ExportSummary {
        row_count,
        dest_path: dest.display().to_string(),
    })
}

#[tauri::command]
pub async fn export_guided_data(
    app: AppHandle,
    state: State<'_, AppState>,
    intent_token: String,
    audit_id: i64,
    format: ExportFormat,
    dest_path: String,
) -> Result<ExportSummary, String> {
    let (db_path, columns, generation) = state_snapshot(&state)?;
    let exported_db_path = db_path.clone();
    let dest = PathBuf::from(&dest_path);
    let dest_for_task = dest.clone();
    let app_for_progress = app.clone();
    let app_for_publish = app.clone();
    let row_count = tauri::async_runtime::spawn_blocking(move || -> Result<i64, String> {
        let conn = db::open(&db_path).map_err(|error| error.to_string())?;
        guided_parser::accept_llm_audit(&conn, audit_id, &intent_token)
            .map_err(|error| error.to_string())?;
        let intent =
            guided_parser::intent_from_token(&intent_token).map_err(|error| error.to_string())?;
        if !matches!(
            intent,
            guided_parser::GuidedIntent::RawEvidenceSearch { .. }
        ) {
            return Err(
                "AI result export is available only for audited raw evidence searches. For the MITRE-mapped view, use the Threat Report export."
                    .to_string(),
            );
        }
        let spec = guided_parser::query_spec_from_raw_intent(&intent, None, None)
            .map_err(|error| error.to_string())?;
        let normalized_sort = guided_query::normalized_raw_sort_direction(&conn, &columns, &intent)
            .map_err(|error| error.to_string())?;
        let on_progress = |rows_done: i64| {
            let _ = app_for_progress.emit("export-progress", ExportProgressPayload { rows_done });
        };
        let publish = |temporary_path: &Path, destination_path: &Path| {
            publish_export_if_current(
                &app_for_publish,
                &exported_db_path,
                generation,
                temporary_path,
                destination_path,
            )
        };
        let summary = match (format, normalized_sort) {
            (ExportFormat::Csv, Some((source_column, direction))) => {
                export::export_csv_normalized_time_guarded(
                    &conn,
                    &columns,
                    &spec,
                    &source_column,
                    direction,
                    &dest_for_task,
                    on_progress,
                    publish,
                )
            }
            (ExportFormat::Xlsx, Some((source_column, direction))) => {
                export::export_xlsx_normalized_time_guarded(
                    &conn,
                    &columns,
                    &spec,
                    &source_column,
                    direction,
                    &dest_for_task,
                    on_progress,
                    publish,
                )
            }
            (ExportFormat::Csv, None) => export::export_csv_guarded(
                &conn,
                &columns,
                &spec,
                &dest_for_task,
                on_progress,
                publish,
            ),
            (ExportFormat::Xlsx, None) => export::export_xlsx_guarded(
                &conn,
                &columns,
                &spec,
                &dest_for_task,
                on_progress,
                publish,
            ),
        }
        .map_err(|error| error.to_string())?;
        Ok(summary.row_count)
    })
    .await
    .map_err(|error| format!("AI result export task join error: {error}"))??;

    Ok(ExportSummary {
        row_count,
        dest_path: dest.display().to_string(),
    })
}

#[tauri::command]
pub async fn scan_intel_matches(
    app: AppHandle,
    state: State<'_, AppState>,
    evidence_columns: Vec<String>,
    include_bec: Option<bool>,
) -> Result<IntelScanSummary, String> {
    let (db_path, columns, _) = state_snapshot(&state)?;
    if evidence_columns.is_empty() {
        return Err("no evidence columns were provided".to_string());
    }

    for column in &evidence_columns {
        if !columns.iter().any(|meta| meta.sql_name == *column) {
            return Err(format!("unknown evidence column: {column}"));
        }
    }

    let include_bec = include_bec.unwrap_or(true);
    let app_for_task = app.clone();
    tauri::async_runtime::spawn_blocking(move || -> Result<IntelScanSummary, String> {
        let mut conn = db::open(&db_path).map_err(|e| e.to_string())?;
        // Suggested or confirmed (but never rejected) automatic mappings are sufficient for
        // optional MITRE enrichment. They no longer sit in front of raw AI retrieval.
        let mut requested_columns = evidence_columns.clone();
        requested_columns.sort();
        requested_columns.dedup();
        let active_columns = guided_query::active_evidence_columns(&conn)
            .map_err(|error| error.to_string())?;
        let columns_to_scan = if !active_columns.is_empty() {
            active_columns
        } else {
            requested_columns
        };
        if columns_to_scan.is_empty() {
            return Err("no columns available for threat enrichment".to_string());
        }
        let mut summary = matcher::scan_connection_with_options(
            &mut conn,
            &columns_to_scan,
            include_bec,
            |rows_done, rows_total, phase| {
                let _ = app_for_task.emit(
                    "intel-scan-progress",
                    IntelScanProgressPayload {
                        rows_done,
                        rows_total,
                        phase: phase.to_string(),
                    },
                );
            },
        )
        .map_err(|e| e.to_string())?;

        if let Ok(info) = db::load_import_info(&conn) {
            let file_name = Path::new(&info.source_path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| info.source_path.clone());
            for chain in &mut summary.chains {
                chain.file_path = Some(info.source_path.clone());
                chain.file_name = Some(file_name.clone());
            }
        }
        Ok(summary)
    })
    .await
    .map_err(|e| format!("intel scan task join error: {e}"))?
}

#[tauri::command]
pub async fn get_intel_matching_rows(
    state: State<'_, AppState>,
    filter_type: String,
    filter_value: String,
) -> Result<Vec<i64>, String> {
    let (db_path, _, _) = state_snapshot(&state)?;
    let conn = db::open(&db_path).map_err(|e| e.to_string())?;
    let _ = db::create_intel_schema(&conn);
    let trimmed = filter_value.trim();
    let mut rows = Vec::new();
    match filter_type.as_str() {
        "tactic" => {
            let mut stmt = conn
                .prepare(
                    "SELECT DISTINCT row_num FROM _intel_match 
                     WHERE tactic_name = ?1 OR tactic_id = ?1 
                     ORDER BY row_num ASC LIMIT 1000",
                )
                .map_err(|e| e.to_string())?;
            let mapped = stmt
                .query_map([trimmed], |r| r.get(0))
                .map_err(|e| e.to_string())?;
            for r in mapped {
                rows.push(r.map_err(|e| e.to_string())?);
            }
        }
        "technique" => {
            let mut stmt = conn
                .prepare(
                    "SELECT DISTINCT row_num FROM _intel_match 
                     WHERE technique_id = ?1 OR technique_name = ?1 
                     ORDER BY row_num ASC LIMIT 1000",
                )
                .map_err(|e| e.to_string())?;
            let mapped = stmt
                .query_map([trimmed], |r| r.get(0))
                .map_err(|e| e.to_string())?;
            for r in mapped {
                rows.push(r.map_err(|e| e.to_string())?);
            }
        }
        "chain" => {
            if let Ok(chain_id) = trimmed.parse::<i64>() {
                let sample_json: Result<String, _> = conn.query_row(
                    "SELECT sample_rows FROM _intel_chain WHERE chain_id = ?1",
                    [chain_id],
                    |r| r.get(0),
                );
                if let Ok(json_str) = sample_json {
                    if let Ok(parsed) = serde_json::from_str::<Vec<i64>>(&json_str) {
                        rows = parsed;
                    }
                }
            }
        }
        _ => return Err(format!("unknown filter type: {filter_type}")),
    }
    Ok(rows)
}

#[tauri::command]
pub async fn extract_iocs(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<crate::intel::ioc::IocExtractionSummary, String> {
    let (db_path, columns, _) = state_snapshot(&state)?;
    let app_for_task = app.clone();
    tauri::async_runtime::spawn_blocking(move || -> Result<crate::intel::ioc::IocExtractionSummary, String> {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        crate::intel::ioc::extract_iocs(
            &conn,
            &columns,
            |rows_done, rows_total, phase| {
                let _ = app_for_task.emit(
                    "ioc-extraction-progress",
                    IntelScanProgressPayload {
                        rows_done,
                        rows_total,
                        phase: phase.to_string(),
                    },
                );
            },
        )
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("ioc extraction task join error: {e}"))?
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AnalystProgressPayload {
    request_id: u64,
    phase: String,
}

#[tauri::command]
pub async fn ask_analyst(
    app: AppHandle,
    state: State<'_, AppState>,
    ask_text: String,
    request_id: u64,
    files: Option<Vec<FileTarget>>,
) -> Result<AnalystAnswer, String> {
    let trimmed = ask_text.trim().to_string();
    if trimmed.is_empty() {
        return Err("ask the analyst something first".to_string());
    }

    let intent = analyst::classify_ask(&trimmed);

    // If multiple files are loaded and this is a cross-file query, perform multi-file correlation!
    if let Some(ref target_files) = files {
        if target_files.len() > 1 {
            let lower_ask = trimmed.to_lowercase();
            let is_cross_file = intent == analyst::AnalystIntent::Timeline
                || intent == analyst::AnalystIntent::Hunt
                || intent == analyst::AnalystIntent::Chains
                || intent == analyst::AnalystIntent::Map
                || lower_ask.contains("across")
                || lower_ask.contains("all files")
                || lower_ask.contains("correlate")
                || lower_ask.contains("correlation")
                || lower_ask.contains("files")
                || lower_ask.contains("suspicious")
                || lower_ask.contains("attack")
                || lower_ask.contains("breach")
                || lower_ask.contains("rogue")
                || lower_ask.contains("device")
                || lower_ask.contains("user")
                || lower_ask.contains("exfiltration")
                || lower_ask.contains("communication")
                || lower_ask.contains("c2")
                || lower_ask.contains("beacon")
                || lower_ask.contains("traffic");

            if is_cross_file {
                let targets = target_files.clone();
                let app_progress = app.clone();
                return tauri::async_runtime::spawn_blocking(move || {
                    let _ = app_progress.emit(
                        "analyst-progress",
                        AnalystProgressPayload {
                            request_id,
                            phase: if intent == analyst::AnalystIntent::Hunt {
                                "hunt".to_string()
                            } else {
                                "timeline".to_string()
                            },
                        },
                    );
                    if intent == analyst::AnalystIntent::Hunt {
                        analyst::multi_file_hunt(&targets, &trimmed).map_err(|e| e.to_string())
                    } else {
                        analyst::multi_file_timeline(&targets, &trimmed).map_err(|e| e.to_string())
                    }
                })
                .await
                .map_err(|e| format!("multi-file analyst join error: {e}"))?;
            }
        }
    }

    let (db_path, columns, generation) = state_snapshot(&state)?;
    let answered_db_path = db_path.clone();
    let app_for_progress = app.clone();
    let answer = tauri::async_runtime::spawn_blocking(move || -> Result<AnalystAnswer, String> {
        let mut conn = db::open(&db_path).map_err(|e| e.to_string())?;
        analyst::ask(&mut conn, &columns, &trimmed, |phase| {
            let _ = app_for_progress.emit(
                "analyst-progress",
                AnalystProgressPayload {
                    request_id,
                    phase: phase.to_string(),
                },
            );
        })
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("analyst task join error: {e}"))??;
    // A long pipeline run must not publish an answer about a file that is no longer loaded.
    if !loaded_generation_is_current(&state, &answered_db_path, generation)? {
        return Err("the analyst run was superseded because the loaded file or sheet changed"
            .to_string());
    }
    Ok(answer)
}

#[tauri::command]
pub async fn export_report(
    app: AppHandle,
    state: State<'_, AppState>,
    dest_path: String,
    request_id: u64,
) -> Result<ReportExportSummary, String> {
    let report_guard = ReportExportGuard::acquire(&state.report_busy)?;
    let (db_path, columns, generation) = state_snapshot(&state)?;
    let exported_db_path = db_path.clone();
    let dest = PathBuf::from(&dest_path);
    let dest_for_task = dest.clone();
    let app_for_progress = app.clone();
    let app_for_publish = app.clone();

    tauri::async_runtime::spawn_blocking(move || -> Result<ReportExportSummary, String> {
        let _report_guard = report_guard;
        let mut conn = db::open(&db_path).map_err(|e| e.to_string())?;
        let publish = |temporary_path: &Path, destination_path: &Path| {
            publish_export_if_current(
                &app_for_publish,
                &exported_db_path,
                generation,
                temporary_path,
                destination_path,
            )
        };
        report::export_report_guarded(
            &mut conn,
            &columns,
            &dest_for_task,
            |rows_done, sheet| {
                let _ = app_for_progress.emit(
                    "report-export-progress",
                    ReportExportProgressPayload {
                        request_id,
                        rows_done,
                        sheet: sheet.to_string(),
                    },
                );
            },
            publish,
        )
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("report export task join error: {e}"))?
}

fn format_row_snippet(
    conn: &rusqlite::Connection,
    columns: &[ColumnMeta],
    row_num: i64,
    query: &str,
) -> Result<String, rusqlite::Error> {
    if columns.is_empty() {
        return Ok(format!("Row #{row_num}"));
    }
    let select_cols: Vec<String> = columns
        .iter()
        .map(|c| db::quote_ident(&c.sql_name))
        .collect();
    let sql = format!(
        "SELECT {} FROM rows WHERE row_num = ?1",
        select_cols.join(", ")
    );
    let mut stmt = conn.prepare(&sql)?;
    let row_values: Vec<String> = stmt.query_row([row_num], |row| {
        let mut vals = Vec::with_capacity(columns.len());
        for i in 0..columns.len() {
            let val: Option<String> = row.get(i).unwrap_or(None);
            vals.push(val.unwrap_or_default());
        }
        Ok(vals)
    })?;

    let lower_q = query.to_lowercase();
    let mut priority_parts = Vec::new();
    let mut other_parts = Vec::new();

    for (col, val) in columns.iter().zip(row_values.iter()) {
        let trimmed = val.trim();
        if trimmed.is_empty() {
            continue;
        }
        let part = format!("{}: {}", col.original_name, trimmed);
        if !lower_q.is_empty() && trimmed.to_lowercase().contains(&lower_q) {
            priority_parts.push(part);
        } else {
            other_parts.push(part);
        }
    }

    let mut combined: Vec<String> = priority_parts;
    for part in other_parts {
        if combined.len() >= 4 {
            break;
        }
        combined.push(part);
    }

    let full_text = combined.join(" | ");
    if full_text.chars().count() > 180 {
        let truncated: String = full_text.chars().take(177).collect();
        Ok(format!("{truncated}…"))
    } else {
        Ok(full_text)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FileTarget {
    pub path: String,
    pub sheet: Option<String>,
    pub cache_db_path: Option<String>,
}

impl FileTarget {
    pub fn resolve_sheet_and_db_path(&self) -> Result<(String, PathBuf), anyhow::Error> {
        let explicit_sheet = self.sheet.clone().unwrap_or_default();
        if let Some(ref p) = self.cache_db_path {
            let candidate = PathBuf::from(p);
            if candidate.exists() {
                let resolved_sheet = if !explicit_sheet.is_empty() {
                    explicit_sheet
                } else {
                    tabular_import::list_sheet_names(Path::new(&self.path))
                        .ok()
                        .and_then(|sheets| sheets.into_iter().next())
                        .unwrap_or_default()
                };
                return Ok((resolved_sheet, candidate));
            }
        }
        if !explicit_sheet.is_empty() {
            let db_path = db::cache_db_path(Path::new(&self.path), &explicit_sheet)?;
            return Ok((explicit_sheet, db_path));
        }
        let empty_sheet_path = db::cache_db_path(Path::new(&self.path), "")?;
        if empty_sheet_path.exists() {
            return Ok((String::new(), empty_sheet_path));
        }
        let default_sheet = tabular_import::list_sheet_names(Path::new(&self.path))
            .ok()
            .and_then(|sheets| sheets.into_iter().next())
            .unwrap_or_default();
        let db_path = db::cache_db_path(Path::new(&self.path), &default_sheet)?;
        Ok((default_sheet, db_path))
    }

    pub fn ensure_cached_db(&self) -> Result<(String, PathBuf), anyhow::Error> {
        let (sheet_name, db_path) = self.resolve_sheet_and_db_path()?;
        if db_path.exists() {
            return Ok((sheet_name, db_path));
        }
        let src_path = Path::new(&self.path);
        if src_path.is_file() {
            let import_sheet = if sheet_name.is_empty() {
                tabular_import::list_sheet_names(src_path)
                    .ok()
                    .and_then(|sheets| sheets.into_iter().next())
                    .unwrap_or_else(|| "Sheet1".to_string())
            } else {
                sheet_name.clone()
            };
            let target_db_path = db::cache_db_path(src_path, &import_sheet)?;
            if target_db_path.exists() {
                return Ok((import_sheet, target_db_path));
            }
            let tmp_db_path = PathBuf::from(format!(
                "{}.tmp.{}",
                target_db_path.display(),
                std::process::id()
            ));
            let _ = std::fs::remove_file(&tmp_db_path);
            match tabular_import::import_into_db(src_path, &import_sheet, &tmp_db_path, |_, _| {}) {
                Ok(import_result) => {
                    let record_res = db::open(&tmp_db_path).and_then(|conn| {
                        db::record_import_info(
                            &conn,
                            &ImportInfo {
                                source_path: self.path.clone(),
                                sheet_name: import_sheet.clone(),
                                row_count: import_result.row_count,
                                imported_at: now_marker(),
                            },
                        )
                    });
                    if record_res.is_ok() {
                        if !target_db_path.exists() {
                            let _ = std::fs::rename(&tmp_db_path, &target_db_path);
                        }
                        let _ = std::fs::remove_file(&tmp_db_path);
                        if target_db_path.exists() {
                            return Ok((import_sheet, target_db_path));
                        }
                    } else {
                        let _ = std::fs::remove_file(&tmp_db_path);
                    }
                }
                Err(_) => {
                    let _ = std::fs::remove_file(&tmp_db_path);
                }
            }
        }
        Ok((sheet_name, db_path))
    }
}

#[derive(Serialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CrossFileSnippet {
    pub row_num: i64,
    pub preview: String,
}

#[derive(Serialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CrossFileSearchResult {
    pub path: String,
    pub sheet: String,
    pub file_name: String,
    pub total_rows: i64,
    pub match_count: i64,
    pub snippets: Vec<CrossFileSnippet>,
    pub error: Option<String>,
}

#[derive(Serialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct BatchCacheResult {
    pub path: String,
    pub sheet: Option<String>,
    pub file_name: String,
    pub row_count: i64,
    pub columns: Vec<ColumnMeta>,
    pub cache_db_path: String,
    pub from_cache: bool,
    pub warning: Option<String>,
    pub error: Option<String>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct BatchCacheProgressPayload {
    index: usize,
    total: usize,
    path: String,
    file_name: String,
    row_count: i64,
    cache_db_path: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredEvidenceFile {
    pub path: String,
    pub name: String,
    pub extension: String,
    pub size_bytes: u64,
    pub is_compressed: bool,
    pub detected_format: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderScanSummary {
    pub folder_path: String,
    pub total_files_found: usize,
    pub total_bytes: u64,
    pub files: Vec<DiscoveredEvidenceFile>,
    pub regular_files_seen: usize,
    pub unsupported_files: Vec<String>,
    pub scan_errors: Vec<String>,
    pub skipped_links: Vec<String>,
}

pub fn is_forensic_evidence_file(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    // Explicit shell history dotfiles must be accepted before rejecting hidden dotfiles.
    if lower == ".bash_history"
        || lower == ".zsh_history"
        || lower.ends_with(".bash_history")
        || lower.ends_with(".zsh_history")
    {
        return true;
    }
    if lower.starts_with('.')
        || lower.ends_with(".tmp")
        || lower.ends_with(".lock")
        || lower.ends_with(".sqlite3")
        || lower.ends_with(".sqlite3-wal")
        || lower.ends_with(".sqlite3-shm")
        || lower.ends_with(".db")
    {
        return false;
    }
    // Compressed logs & triage archives (.gz, .xz, .bz2, .zip)
    if lower.ends_with(".gz")
        || lower.ends_with(".xz")
        || lower.ends_with(".bz2")
        || lower.ends_with(".zip")
    {
        return true;
    }
    // JSON & JSONL
    if lower.ends_with(".json") || lower.ends_with(".jsonl") || lower.ends_with(".ndjson") {
        return true;
    }
    // Windows Event Logs
    if lower.ends_with(".evtx") {
        return true;
    }
    // Delimited
    if lower.ends_with(".csv") || lower.ends_with(".tsv") || lower.ends_with(".tab") {
        return true;
    }
    // System / plain text logs (including extensionless Linux logs)
    if lower.ends_with(".log")
        || lower.ends_with(".syslog")
        || lower.ends_with(".txt")
        || lower.ends_with(".xml")
        || lower == "syslog"
        || lower == "messages"
        || lower == "secure"
        || lower == "auth.log"
        || lower == "cron"
        || lower == "maillog"
        || lower == "dmesg"
        || lower == "boot.log"
        || lower == "minion"
        || lower == "bash_history"
    {
        return true;
    }
    // Date-rotated Linux logs: messages-20261201, audit.log-20261201, minion-20261201, secure-20261201
    if lower.starts_with("messages-")
        || lower.starts_with("secure-")
        || lower.starts_with("cron-")
        || lower.starts_with("maillog-")
        || lower.starts_with("minion-")
        || lower.starts_with("audit.log-")
        || lower.starts_with("access.log-")
        || lower.starts_with("error.log-")
        || lower.starts_with("mysqld.log-")
        || lower.starts_with("amazon-ssm-agent.log-")
        || lower.contains(".log-")
    {
        return true;
    }
    // Excel workbooks
    if lower.ends_with(".xlsx")
        || lower.ends_with(".xls")
        || lower.ends_with(".xlsm")
        || lower.ends_with(".xlsb")
        || lower.ends_with(".ods")
    {
        return true;
    }
    // Rotated plain-text logs: auth.log.1, syslog.2, messages.3, audit.log.1, minion.1
    if let Some((stem, last)) = lower.rsplit_once('.') {
        if !last.is_empty()
            && last.chars().all(|c| c.is_ascii_digit())
            && (stem.ends_with(".log")
                || stem.ends_with(".txt")
                || stem == "syslog"
                || stem == "messages"
                || stem == "secure"
                || stem == "cron"
                || stem == "maillog"
                || stem == "minion")
        {
            return true;
        }
    }

    false
}

#[derive(Default)]
pub struct EvidenceInventory {
    pub files: Vec<DiscoveredEvidenceFile>,
    pub regular_files_seen: usize,
    pub unsupported_files: Vec<String>,
    pub scan_errors: Vec<String>,
    pub skipped_links: Vec<String>,
}

/// Inventory first, classify second. Never follow links outside the evidence
/// tree, and report every traversal failure or unsupported regular file.
pub fn inventory_evidence(root: &Path, max_depth: usize) -> EvidenceInventory {
    let mut inventory = EvidenceInventory::default();
    let mut pending = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = pending.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                inventory.scan_errors.push(format!("{}: {e}", dir.display()));
                continue;
            }
        };
        for result in entries {
            let entry = match result {
                Ok(entry) => entry,
                Err(e) => {
                    inventory.scan_errors.push(format!("{}: {e}", dir.display()));
                    continue;
                }
            };
            let path = entry.path();
            let metadata = match std::fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(e) => {
                    inventory.scan_errors.push(format!("{}: {e}", path.display()));
                    continue;
                }
            };
            let is_link = metadata.file_type().is_symlink();
            #[cfg(windows)]
            let is_link = {
                use std::os::windows::fs::MetadataExt;
                is_link || metadata.file_attributes() & 0x400 != 0
            };
            if is_link {
                inventory.skipped_links.push(path.to_string_lossy().into_owned());
                continue;
            }
            if metadata.is_dir() {
                if depth < max_depth {
                    pending.push((path, depth + 1));
                } else {
                    inventory.scan_errors.push(format!("{}: recursion disabled or depth limit reached", path.display()));
                }
                continue;
            }
            if !metadata.is_file() {
                inventory.unsupported_files.push(path.to_string_lossy().into_owned());
                continue;
            }
            inventory.regular_files_seen += 1;
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Err(e) = std::fs::File::open(&path) {
                inventory.scan_errors.push(format!("{}: {e}", path.display()));
                continue;
            }
            let is_compressed = crate::universal_import::compression_and_inner_name(&path).0 != crate::universal_import::CompressionKind::None;
            let detected_format = match crate::universal_import::detect_format(&path) {
                Ok(format) => format!("{format:?}"),
                Err(e) => {
                    inventory.scan_errors.push(format!("{}: format detection: {e:#}", path.display()));
                    continue;
                }
            };
            inventory.files.push(DiscoveredEvidenceFile {
                path: path.to_string_lossy().into_owned(),
                name,
                extension: path.extension().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default(),
                size_bytes: metadata.len(),
                is_compressed,
                detected_format,
            });
        }
    }
    inventory.files.sort_by(|a, b| a.path.cmp(&b.path));
    inventory.unsupported_files.sort();
    inventory.scan_errors.sort();
    inventory.skipped_links.sort();
    inventory
}

pub fn scan_dir_recursive(
    dir: &Path,
    current_depth: usize,
    max_depth: usize,
    discovered: &mut Vec<DiscoveredEvidenceFile>,
) {
    if current_depth <= max_depth {
        discovered.extend(inventory_evidence(dir, max_depth - current_depth).files);
    }
}

#[tauri::command]
pub async fn scan_evidence_directory(
    folder_path: String,
    recursive: Option<bool>,
) -> Result<FolderScanSummary, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let root = Path::new(&folder_path);
        if !root.exists() || !root.is_dir() {
            return Err(format!("Directory does not exist or is not a folder: {folder_path}"));
        }

        let is_recursive = recursive.unwrap_or(true);
        let max_depth = if is_recursive { usize::MAX } else { 0 };
        let inventory = inventory_evidence(root, max_depth);
        let total_bytes: u64 = inventory.files.iter().map(|f| f.size_bytes).sum();
        let total_files_found = inventory.files.len();

        Ok(FolderScanSummary {
            folder_path,
            total_files_found,
            total_bytes,
            files: inventory.files,
            regular_files_seen: inventory.regular_files_seen,
            unsupported_files: inventory.unsupported_files,
            scan_errors: inventory.scan_errors,
            skipped_links: inventory.skipped_links,
        })
    })
    .await
    .map_err(|e| format!("folder scan error: {e}"))?
}

#[tauri::command]
pub async fn batch_ensure_cached(
    app: AppHandle,
    files: Vec<FileTarget>,
) -> Result<Vec<BatchCacheResult>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let total = files.len();
        let mut results = Vec::with_capacity(total);

        for (idx, target) in files.into_iter().enumerate() {
            let file_name = Path::new(&target.path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| target.path.clone());

            let sheet_name = if let Some(ref s) = target.sheet {
                if !s.is_empty() {
                    s.clone()
                } else {
                    match tabular_import::list_sheet_names(Path::new(&target.path)) {
                        Ok(sheets) => sheets.into_iter().next().unwrap_or_else(|| "Sheet1".to_string()),
                        Err(e) => {
                            let res = BatchCacheResult {
                                path: target.path.clone(),
                                sheet: None,
                                file_name: file_name.clone(),
                                row_count: 0,
                                columns: Vec::new(),
                                cache_db_path: String::new(),
                                from_cache: false,
                                warning: None,
                                error: Some(format!("Could not read sheets: {e}")),
                            };
                            let _ = app.emit(
                                "batch-cache-progress",
                                BatchCacheProgressPayload {
                                    index: idx + 1,
                                    total,
                                    path: target.path,
                                    file_name,
                                    row_count: 0,
                                    cache_db_path: None,
                                    error: res.error.clone(),
                                },
                            );
                            results.push(res);
                            continue;
                        }
                    }
                }
            } else {
                match tabular_import::list_sheet_names(Path::new(&target.path)) {
                    Ok(sheets) => sheets.into_iter().next().unwrap_or_else(|| "Sheet1".to_string()),
                    Err(e) => {
                        let res = BatchCacheResult {
                            path: target.path.clone(),
                            sheet: None,
                            file_name: file_name.clone(),
                            row_count: 0,
                            columns: Vec::new(),
                            cache_db_path: String::new(),
                            from_cache: false,
                            warning: None,
                            error: Some(format!("Could not read sheets: {e}")),
                        };
                        let _ = app.emit(
                            "batch-cache-progress",
                            BatchCacheProgressPayload {
                                index: idx + 1,
                                total,
                                path: target.path,
                                file_name,
                                row_count: 0,
                                cache_db_path: None,
                                error: res.error.clone(),
                            },
                        );
                        results.push(res);
                        continue;
                    }
                }
            };

            let db_path = match db::cache_db_path(Path::new(&target.path), &sheet_name) {
                Ok(p) => p,
                Err(e) => {
                    let res = BatchCacheResult {
                        path: target.path.clone(),
                        sheet: Some(sheet_name),
                        file_name: file_name.clone(),
                        row_count: 0,
                        columns: Vec::new(),
                        cache_db_path: String::new(),
                        from_cache: false,
                        warning: None,
                        error: Some(format!("Could not determine cache path: {e}")),
                    };
                    let _ = app.emit(
                        "batch-cache-progress",
                        BatchCacheProgressPayload {
                            index: idx + 1,
                            total,
                            path: target.path,
                            file_name,
                            row_count: 0,
                            cache_db_path: None,
                            error: res.error.clone(),
                        },
                    );
                    results.push(res);
                    continue;
                }
            };

            // Check if existing cache is usable
            if db_path.exists() {
                if let Ok(conn) = open_existing_cache_for_import(&db_path) {
                    if let Ok((columns, info)) = load_existing_cache_metadata_for_import(&conn) {
                        if info.sheet_name == sheet_name {
                            let res = BatchCacheResult {
                                path: target.path.clone(),
                                sheet: Some(sheet_name),
                                file_name: file_name.clone(),
                                row_count: info.row_count,
                                columns,
                                cache_db_path: db_path.display().to_string(),
                                from_cache: true,
                                warning: None,
                                error: None,
                            };
                            let _ = app.emit(
                                "batch-cache-progress",
                                BatchCacheProgressPayload {
                                    index: idx + 1,
                                    total,
                                    path: target.path,
                                    file_name,
                                    row_count: info.row_count,
                                    cache_db_path: Some(db_path.display().to_string()),
                                    error: None,
                                },
                            );
                            results.push(res);
                            continue;
                        }
                    }
                }
            }

            // Ingest file into cache
            let tmp_db_path = PathBuf::from(format!("{}.tmp", db_path.display()));
            let _ = std::fs::remove_file(&tmp_db_path);

            let import_outcome = tabular_import::import_into_db(
                Path::new(&target.path),
                &sheet_name,
                &tmp_db_path,
                |_, _| {},
            );

            let res = match import_outcome {
                Ok(import_result) => {
                    let record_result = db::open(&tmp_db_path).and_then(|conn| {
                        db::record_import_info(
                            &conn,
                            &ImportInfo {
                                source_path: target.path.clone(),
                                sheet_name: sheet_name.clone(),
                                row_count: import_result.row_count,
                                imported_at: now_marker(),
                            },
                        )
                    });

                    if let Err(e) = record_result {
                        let _ = std::fs::remove_file(&tmp_db_path);
                        BatchCacheResult {
                            path: target.path.clone(),
                            sheet: Some(sheet_name),
                            file_name: file_name.clone(),
                            row_count: 0,
                            columns: Vec::new(),
                            cache_db_path: String::new(),
                            from_cache: false,
                            warning: None,
                            error: Some(format!("Failed to record metadata: {e}")),
                        }
                    } else {
                        let _ = std::fs::remove_file(&db_path);
                        if let Err(e) = std::fs::rename(&tmp_db_path, &db_path) {
                            BatchCacheResult {
                                path: target.path.clone(),
                                sheet: Some(sheet_name),
                                file_name: file_name.clone(),
                                row_count: 0,
                                columns: Vec::new(),
                                cache_db_path: String::new(),
                                from_cache: false,
                                warning: None,
                                error: Some(format!("Failed to finalize cache: {e}")),
                            }
                        } else {
                            BatchCacheResult {
                                path: target.path.clone(),
                                sheet: Some(sheet_name),
                                file_name: file_name.clone(),
                                row_count: import_result.row_count,
                                columns: import_result.columns,
                                cache_db_path: db_path.display().to_string(),
                                from_cache: false,
                                warning: import_result.warning,
                                error: None,
                            }
                        }
                    }
                }
                Err(err) => {
                    let _ = std::fs::remove_file(&tmp_db_path);
                    BatchCacheResult {
                        path: target.path.clone(),
                        sheet: Some(sheet_name),
                        file_name: file_name.clone(),
                        row_count: 0,
                        columns: Vec::new(),
                        cache_db_path: String::new(),
                        from_cache: false,
                        warning: None,
                        error: Some(err.to_string()),
                    }
                }
            };

            let _ = app.emit(
                "batch-cache-progress",
                BatchCacheProgressPayload {
                    index: idx + 1,
                    total,
                    path: target.path,
                    file_name,
                    row_count: res.row_count,
                    cache_db_path: if res.cache_db_path.is_empty() {
                        None
                    } else {
                        Some(res.cache_db_path.clone())
                    },
                    error: res.error.clone(),
                },
            );
            results.push(res);
        }

        Ok(results)
    })
    .await
    .map_err(|e| format!("batch cache task join error: {e}"))?
}

#[tauri::command]
pub async fn cross_search_files(
    files: Vec<FileTarget>,
    query: String,
) -> Result<Vec<CrossFileSearchResult>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let clean_query = query.trim().to_string();
        let mut results = Vec::with_capacity(files.len());

        for target in files {
            let file_name = Path::new(&target.path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| target.path.clone());
            let (sheet_name, db_path) = match target.ensure_cached_db() {
                Ok(pair) => pair,
                Err(e) => {
                    results.push(CrossFileSearchResult {
                        path: target.path,
                        sheet: target.sheet.unwrap_or_default(),
                        file_name,
                        total_rows: 0,
                        match_count: 0,
                        snippets: Vec::new(),
                        error: Some(format!("Could not determine cache path: {e}")),
                    });
                    continue;
                }
            };

            if !db_path.exists() {
                results.push(CrossFileSearchResult {
                    path: target.path,
                    sheet: sheet_name,
                    file_name,
                    total_rows: 0,
                    match_count: 0,
                    snippets: Vec::new(),
                    error: Some("Cache database not found; re-open file to index.".to_string()),
                });
                continue;
            }

            let conn = match db::open(&db_path) {
                Ok(c) => c,
                Err(e) => {
                    results.push(CrossFileSearchResult {
                        path: target.path,
                        sheet: sheet_name,
                        file_name,
                        total_rows: 0,
                        match_count: 0,
                        snippets: Vec::new(),
                        error: Some(format!("Failed to open cache database: {e}")),
                    });
                    continue;
                }
            };

            let total_rows: i64 = conn
                .query_row("SELECT count(*) FROM rows", [], |r| r.get(0))
                .unwrap_or(0);

            if clean_query.is_empty() {
                results.push(CrossFileSearchResult {
                    path: target.path,
                    sheet: sheet_name,
                    file_name,
                    total_rows,
                    match_count: 0,
                    snippets: Vec::new(),
                    error: None,
                });
                continue;
            }

            let escaped = clean_query.replace('"', "\"\"");
            let phrase = format!("\"{escaped}\"");

            let mut match_count: i64 = conn
                .query_row(
                    "SELECT count(*) FROM rows_fts WHERE rows_fts MATCH ?1",
                    [&phrase],
                    |r| r.get(0),
                )
                .unwrap_or(0);

            let mut used_match_term = phrase.clone();

            if match_count == 0
                && !clean_query.contains(' ')
                && !clean_query.contains('*')
            {
                let prefix_phrase = format!("\"{escaped}\"*");
                if let Ok(count) = conn.query_row(
                    "SELECT count(*) FROM rows_fts WHERE rows_fts MATCH ?1",
                    [&prefix_phrase],
                    |r| r.get(0),
                ) {
                    if count > 0 {
                        match_count = count;
                        used_match_term = prefix_phrase;
                    }
                }
            }

            let mut snippets = Vec::new();
            if match_count > 0 {
                if let Ok(mut stmt) =
                    conn.prepare("SELECT rowid FROM rows_fts WHERE rows_fts MATCH ?1 LIMIT 3")
                {
                    if let Ok(rows) = stmt.query_map([&used_match_term], |r| r.get::<_, i64>(0)) {
                        let row_ids: Vec<i64> = rows.filter_map(|r| r.ok()).collect();
                        if let Ok(columns) = db::load_columns(&conn) {
                            for rid in row_ids {
                                if let Ok(snip) =
                                    format_row_snippet(&conn, &columns, rid, &clean_query)
                                {
                                    snippets.push(CrossFileSnippet {
                                        row_num: rid,
                                        preview: snip,
                                    });
                                }
                            }
                        }
                    }
                }
            }

            results.push(CrossFileSearchResult {
                path: target.path,
                sheet: sheet_name,
                file_name,
                total_rows,
                match_count,
                snippets,
                error: None,
            });
        }

        Ok(results)
    })
    .await
    .map_err(|e| format!("cross search task join error: {e}"))?
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct BatchFileHit {
    pub file_name: String,
    pub path: String,
    pub sheet: String,
    pub match_count: i64,
    pub sample_row_nums: Vec<i64>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct BatchIndicatorResult {
    pub indicator: String,
    pub indicator_type: String,
    pub total_matches: i64,
    pub file_hits: Vec<BatchFileHit>,
}

#[tauri::command]
pub async fn cross_search_batch_files(
    files: Vec<FileTarget>,
    indicators: Vec<String>,
) -> Result<Vec<BatchIndicatorResult>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut clean_indicators: Vec<String> = Vec::new();
        for ind in indicators {
            let trimmed = ind.trim().to_string();
            if !trimmed.is_empty() && !clean_indicators.iter().any(|existing| existing == &trimmed) {
                clean_indicators.push(trimmed);
            }
        }

        if clean_indicators.is_empty() {
            return Ok(Vec::new());
        }

        let mut results: Vec<BatchIndicatorResult> = clean_indicators.iter()
            .map(|indicator| BatchIndicatorResult {
                indicator: indicator.clone(),
                indicator_type: crate::intel::universal_ioc::hunt_indicator_type(indicator).0.as_str().to_string(),
                total_matches: 0,
                file_hits: Vec::new(),
            }).collect();

        // One scan per source, not a separate FTS query per indicator. A source
        // failure must not be presented as a clean zero-hit result.
        for target in &files {
            let file_name = Path::new(&target.path).file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| target.path.clone());
            let (sheet_name, db_path) = target.ensure_cached_db()
                .map_err(|e| format!("Incomplete hunt: {}: {e}", target.path))?;
            let conn = db::open(&db_path)
                .map_err(|e| format!("Incomplete hunt: {}: {e}", target.path))?;
            let columns = db::load_columns(&conn)
                .map_err(|e| format!("Incomplete hunt: {}: {e}", target.path))?;
            let mut counts = vec![0i64; results.len()];
            let mut samples = vec![Vec::<i64>::new(); results.len()];
            crate::intel::universal_ioc::visit_hunt_matches(
                &conn, &columns, &clean_indicators, |row_num, hits| {
                    for &i in hits {
                        counts[i] += 1;
                        if row_num > 0 && samples[i].len() < 3 { samples[i].push(row_num); }
                    }
                }
            ).map_err(|e| format!("Incomplete hunt: {}: {e}", target.path))?;
            for (i, result) in results.iter_mut().enumerate() {
                if counts[i] > 0 {
                    result.total_matches += counts[i];
                    result.file_hits.push(BatchFileHit {
                        file_name: file_name.clone(),
                        path: target.path.clone(),
                        sheet: sheet_name.clone(),
                        match_count: counts[i],
                        sample_row_nums: std::mem::take(&mut samples[i]),
                    });
                }
            }
        }

        // Sort descending by total_matches so hits are at top
        results.sort_by(|a, b| b.total_matches.cmp(&a.total_matches));

        Ok(results)
    })
    .await
    .map_err(|e| format!("cross_search_batch_files join error: {e}"))?
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CrossFileIocOccurrence {
    pub file_name: String,
    pub path: String,
    pub sheet: String,
    pub count: i64,
    pub first_row: i64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CrossFileIocItem {
    pub ioc_type: String,
    pub value: String,
    pub occurrences: Vec<CrossFileIocOccurrence>,
    pub total_count: i64,
    pub file_count: usize,
    pub is_private: bool,
    pub vpn_label: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CrossFileIocSummary {
    pub files_scanned: usize,
    pub total_unique_iocs: usize,
    pub overlapping_count: usize,
    pub items: Vec<CrossFileIocItem>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CrossIocProgressPayload {
    done: usize,
    total: usize,
    current_file: String,
}

#[tauri::command]
pub async fn cross_ioc_overlap(
    app: AppHandle,
    files: Vec<FileTarget>,
) -> Result<CrossFileIocSummary, String> {
    cross_ioc_overlap_with_app(Some(app), files).await
}

pub async fn cross_ioc_overlap_with_app(
    app: Option<AppHandle>,
    files: Vec<FileTarget>,
) -> Result<CrossFileIocSummary, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let total_files = files.len();
        let worker_count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 8)
            .min(total_files.max(1));

        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let done_count = std::sync::atomic::AtomicUsize::new(0);

        let per_file_results: Vec<
            Option<(
                usize,
                String,
                String,
                String,
                crate::intel::ioc::IocExtractionSummary,
            )>,
        > = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(worker_count);
            for _ in 0..worker_count {
                let files_ref = &files;
                let next_idx_ref = &next_idx;
                let done_ref = &done_count;
                let app_ref = &app;
                handles.push(s.spawn(move || {
                    let mut local_out = Vec::new();
                    loop {
                        let idx =
                            next_idx_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if idx >= files_ref.len() {
                            break;
                        }
                        let target = &files_ref[idx];
                        let file_name = Path::new(&target.path)
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| target.path.clone());

                        let extracted = (|| {
                            let (sheet_name, db_path) = target.ensure_cached_db().ok()?;
                            let conn = db::open(&db_path).ok()?;
                            let columns = db::load_columns(&conn).ok()?;
                            let summary = crate::intel::ioc::extract_iocs(
                                &conn,
                                &columns,
                                |_, _, _| {},
                            )
                            .ok()?;
                            Some((
                                idx,
                                file_name.clone(),
                                target.path.clone(),
                                sheet_name,
                                summary,
                            ))
                        })();

                        let completed =
                            done_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                        if let Some(ref handle) = app_ref {
                            let _ = handle.emit(
                                "cross-ioc-progress",
                                CrossIocProgressPayload {
                                    done: completed,
                                    total: total_files,
                                    current_file: file_name,
                                },
                            );
                        }

                        local_out.push(extracted);
                    }
                    local_out
                }));
            }

            let mut combined = Vec::with_capacity(total_files);
            for h in handles {
                if let Ok(part) = h.join() {
                    combined.extend(part);
                }
            }
            combined
        });

        let mut valid_results: Vec<(
            usize,
            String,
            String,
            String,
            crate::intel::ioc::IocExtractionSummary,
        )> = per_file_results.into_iter().flatten().collect();
        valid_results.sort_by_key(|(idx, _, _, _, _)| *idx);

        let mut map: HashMap<(String, String), CrossFileIocItem> = HashMap::new();
        let mut scanned_count = 0;

        for (_idx, file_name, target_path, sheet_name, summary) in valid_results {
            scanned_count += 1;

            // 1. IPs
            for ip in summary.ip_indicators {
                let key = ("ip".to_string(), ip.ip.clone());
                let entry = map.entry(key).or_insert_with(|| CrossFileIocItem {
                    ioc_type: "ip".to_string(),
                    value: ip.ip.clone(),
                    occurrences: Vec::new(),
                    total_count: 0,
                    file_count: 0,
                    is_private: ip.is_private,
                    vpn_label: ip.vpn_label.clone(),
                });
                entry.total_count += ip.occurrence_count;
                if entry.vpn_label.is_none() && ip.vpn_label.is_some() {
                    entry.vpn_label = ip.vpn_label;
                }
                entry.occurrences.push(CrossFileIocOccurrence {
                    file_name: file_name.clone(),
                    path: target_path.clone(),
                    sheet: sheet_name.clone(),
                    count: ip.occurrence_count,
                    first_row: ip.first_row,
                });
            }

            // 2. Domains
            for d in summary.domain_indicators {
                let key = ("domain".to_string(), d.domain.clone());
                let entry = map.entry(key).or_insert_with(|| CrossFileIocItem {
                    ioc_type: "domain".to_string(),
                    value: d.domain.clone(),
                    occurrences: Vec::new(),
                    total_count: 0,
                    file_count: 0,
                    is_private: false,
                    vpn_label: None,
                });
                entry.total_count += d.occurrence_count;
                entry.occurrences.push(CrossFileIocOccurrence {
                    file_name: file_name.clone(),
                    path: target_path.clone(),
                    sheet: sheet_name.clone(),
                    count: d.occurrence_count,
                    first_row: d.first_row,
                });
            }

            // 3. URLs
            for u in summary.url_indicators {
                let key = ("url".to_string(), u.url.clone());
                let entry = map.entry(key).or_insert_with(|| CrossFileIocItem {
                    ioc_type: "url".to_string(),
                    value: u.url.clone(),
                    occurrences: Vec::new(),
                    total_count: 0,
                    file_count: 0,
                    is_private: false,
                    vpn_label: None,
                });
                entry.total_count += u.occurrence_count;
                entry.occurrences.push(CrossFileIocOccurrence {
                    file_name: file_name.clone(),
                    path: target_path.clone(),
                    sheet: sheet_name.clone(),
                    count: u.occurrence_count,
                    first_row: u.first_row,
                });
            }

            // 4. Emails
            for em in summary.email_indicators {
                let key = ("email".to_string(), em.email.clone());
                let entry = map.entry(key).or_insert_with(|| CrossFileIocItem {
                    ioc_type: "email".to_string(),
                    value: em.email.clone(),
                    occurrences: Vec::new(),
                    total_count: 0,
                    file_count: 0,
                    is_private: false,
                    vpn_label: None,
                });
                entry.total_count += em.occurrence_count;
                entry.occurrences.push(CrossFileIocOccurrence {
                    file_name: file_name.clone(),
                    path: target_path.clone(),
                    sheet: sheet_name.clone(),
                    count: em.occurrence_count,
                    first_row: em.first_row,
                });
            }

            // 5. User Agents
            for ua in summary.user_agent_indicators {
                let key = ("user_agent".to_string(), ua.user_agent.clone());
                let entry = map.entry(key).or_insert_with(|| CrossFileIocItem {
                    ioc_type: "user_agent".to_string(),
                    value: ua.user_agent.clone(),
                    occurrences: Vec::new(),
                    total_count: 0,
                    file_count: 0,
                    is_private: false,
                    vpn_label: None,
                });
                entry.total_count += ua.occurrence_count;
                entry.occurrences.push(CrossFileIocOccurrence {
                    file_name: file_name.clone(),
                    path: target_path.clone(),
                    sheet: sheet_name.clone(),
                    count: ua.occurrence_count,
                    first_row: ua.first_row,
                });
            }

            // 6. Correlation Indicators (DeviceID, SessionID, AppID, UniqueTokenID, CorrelationID/RequestID, Hashes, MailboxGUID, MessageIDs, FileID)
            for ci in summary.correlation_indicators {
                let key = (ci.kind.clone(), ci.value.clone());
                let entry = map.entry(key).or_insert_with(|| CrossFileIocItem {
                    ioc_type: ci.kind.clone(),
                    value: ci.value.clone(),
                    occurrences: Vec::new(),
                    total_count: 0,
                    file_count: 0,
                    is_private: false,
                    vpn_label: None,
                });
                entry.total_count += ci.occurrence_count;
                entry.occurrences.push(CrossFileIocOccurrence {
                    file_name: file_name.clone(),
                    path: target_path.clone(),
                    sheet: sheet_name.clone(),
                    count: ci.occurrence_count,
                    first_row: ci.first_row,
                });
            }
        }

        let mut items: Vec<CrossFileIocItem> = map
            .into_values()
            .map(|mut item| {
                item.file_count = item.occurrences.len();
                item
            })
            .collect();

        // Sort: items appearing across multiple files first (descending file_count), then descending total occurrences
        items.sort_by(|a, b| {
            b.file_count
                .cmp(&a.file_count)
                .then_with(|| b.total_count.cmp(&a.total_count))
        });

        let overlapping_count = items.iter().filter(|i| i.file_count >= 2).count();
        let total_unique_iocs = items.len();

        Ok(CrossFileIocSummary {
            files_scanned: scanned_count,
            total_unique_iocs,
            overlapping_count,
            items,
        })
    })
    .await
    .map_err(|e| format!("cross ioc overlap task join error: {e}"))?
}

#[tauri::command]
pub async fn export_ioc_overlap_file(
    dest_path: String,
    items: Vec<CrossFileIocItem>,
) -> Result<usize, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let path = PathBuf::from(&dest_path);
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("json")
            .to_lowercase();

        let count = items.len();

        match ext.as_str() {
            "csv" => {
                let file = std::fs::File::create(&path).map_err(|e| e.to_string())?;
                let mut writer = csv::Writer::from_writer(std::io::BufWriter::new(file));
                writer
                    .write_record([
                        "Type",
                        "Indicator Value",
                        "File Count",
                        "Total Occurrences",
                        "Private / VPN",
                        "File Breakdown",
                    ])
                    .map_err(|e| e.to_string())?;

                for item in &items {
                    let mut tag = String::new();
                    if item.is_private {
                        tag.push_str("Private IP");
                    }
                    if let Some(ref vpn) = item.vpn_label {
                        if !tag.is_empty() {
                            tag.push_str(" | ");
                        }
                        tag.push_str(&format!("VPN: {vpn}"));
                    }
                    let breakdown = item
                        .occurrences
                        .iter()
                        .map(|o| format!("{} ({})", o.file_name, o.count))
                        .collect::<Vec<_>>()
                        .join("; ");

                    writer
                        .write_record([
                            &item.ioc_type,
                            &item.value,
                            &item.file_count.to_string(),
                            &item.total_count.to_string(),
                            &tag,
                            &breakdown,
                        ])
                        .map_err(|e| e.to_string())?;
                }
                writer.flush().map_err(|e| e.to_string())?;
            }
            "xlsx" => {
                let mut workbook = rust_xlsxwriter::Workbook::new();
                let worksheet = workbook.add_worksheet();
                worksheet
                    .set_name("Shared IOC Overlap")
                    .map_err(|e| e.to_string())?;

                let bold = rust_xlsxwriter::Format::new().set_bold();

                let headers = [
                    "Type",
                    "Indicator Value",
                    "File Count",
                    "Total Occurrences",
                    "Private / VPN",
                    "File Breakdown",
                ];

                for (col, h) in headers.iter().enumerate() {
                    worksheet
                        .write_string_with_format(0, col as u16, *h, &bold)
                        .map_err(|e| e.to_string())?;
                }

                for (idx, item) in items.iter().enumerate() {
                    let row = (idx + 1) as u32;
                    let mut tag = String::new();
                    if item.is_private {
                        tag.push_str("Private IP");
                    }
                    if let Some(ref vpn) = item.vpn_label {
                        if !tag.is_empty() {
                            tag.push_str(" | ");
                        }
                        tag.push_str(&format!("VPN: {vpn}"));
                    }
                    let breakdown = item
                        .occurrences
                        .iter()
                        .map(|o| format!("{} ({})", o.file_name, o.count))
                        .collect::<Vec<_>>()
                        .join("; ");

                    worksheet
                        .write_string(row, 0, &item.ioc_type)
                        .map_err(|e| e.to_string())?;
                    worksheet
                        .write_string(row, 1, &item.value)
                        .map_err(|e| e.to_string())?;
                    worksheet
                        .write_number(row, 2, item.file_count as f64)
                        .map_err(|e| e.to_string())?;
                    worksheet
                        .write_number(row, 3, item.total_count as f64)
                        .map_err(|e| e.to_string())?;
                    worksheet
                        .write_string(row, 4, &tag)
                        .map_err(|e| e.to_string())?;
                    worksheet
                        .write_string(row, 5, &breakdown)
                        .map_err(|e| e.to_string())?;
                }

                worksheet.set_column_width(0, 18).map_err(|e| e.to_string())?;
                worksheet.set_column_width(1, 45).map_err(|e| e.to_string())?;
                worksheet.set_column_width(2, 14).map_err(|e| e.to_string())?;
                worksheet.set_column_width(3, 18).map_err(|e| e.to_string())?;
                worksheet.set_column_width(4, 20).map_err(|e| e.to_string())?;
                worksheet.set_column_width(5, 50).map_err(|e| e.to_string())?;
                if items.len() <= 5000 {
                    worksheet.autofit();
                }
                workbook.save(&path).map_err(|e| e.to_string())?;
            }
            _ => {
                let json_str =
                    serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?;
                std::fs::write(&path, json_str.as_bytes()).map_err(|e| e.to_string())?;
            }
        }

        Ok(count)
    })
    .await
    .map_err(|e| format!("export task join error: {e}"))?
}

#[tauri::command]
pub async fn export_batch_iocs_file(
    dest_path: String,
    results: Vec<BatchIndicatorResult>,
) -> Result<usize, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let path = PathBuf::from(&dest_path);
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("xlsx")
            .to_lowercase();

        let count = results.len();

        match ext.as_str() {
            "csv" => {
                let file = std::fs::File::create(&path).map_err(|e| e.to_string())?;
                let mut writer = csv::Writer::from_writer(std::io::BufWriter::new(file));
                writer
                    .write_record([
                        "Searched Indicator",
                        "Indicator Type",
                        "Total Event Hits",
                        "Status",
                        "Participating Files Breakdown",
                    ])
                    .map_err(|e| e.to_string())?;

                for item in &results {
                    let status = if item.total_matches > 0 {
                        format!("Hit across {} file(s)", item.file_hits.len())
                    } else {
                        "No Matches Found".to_string()
                    };
                    let breakdown = item
                        .file_hits
                        .iter()
                        .map(|fh| format!("{} ({} rows)", fh.file_name, fh.match_count))
                        .collect::<Vec<_>>()
                        .join("; ");

                    writer
                        .write_record([
                            &item.indicator,
                            &item.indicator_type,
                            &item.total_matches.to_string(),
                            &status,
                            &breakdown,
                        ])
                        .map_err(|e| e.to_string())?;
                }
                writer.flush().map_err(|e| e.to_string())?;
            }
            "xlsx" => {
                let mut workbook = rust_xlsxwriter::Workbook::new();
                let worksheet = workbook.add_worksheet();
                worksheet
                    .set_name("Searched Indicators & Hits")
                    .map_err(|e| e.to_string())?;

                let bold = rust_xlsxwriter::Format::new().set_bold();

                let headers = [
                    "Searched Indicator",
                    "Indicator Type",
                    "Total Event Hits",
                    "Status",
                    "Participating Files Breakdown",
                ];

                for (col, h) in headers.iter().enumerate() {
                    worksheet
                        .write_string_with_format(0, col as u16, *h, &bold)
                        .map_err(|e| e.to_string())?;
                }

                for (idx, item) in results.iter().enumerate() {
                    let row = (idx + 1) as u32;
                    let status = if item.total_matches > 0 {
                        format!("Hit across {} file(s)", item.file_hits.len())
                    } else {
                        "No Matches Found".to_string()
                    };
                    let breakdown = item
                        .file_hits
                        .iter()
                        .map(|fh| format!("{} ({} rows)", fh.file_name, fh.match_count))
                        .collect::<Vec<_>>()
                        .join("; ");

                    worksheet
                        .write_string(row, 0, &item.indicator)
                        .map_err(|e| e.to_string())?;
                    worksheet
                        .write_string(row, 1, &item.indicator_type)
                        .map_err(|e| e.to_string())?;
                    worksheet
                        .write_number(row, 2, item.total_matches as f64)
                        .map_err(|e| e.to_string())?;
                    worksheet
                        .write_string(row, 3, &status)
                        .map_err(|e| e.to_string())?;
                    worksheet
                        .write_string(row, 4, &breakdown)
                        .map_err(|e| e.to_string())?;
                }

                worksheet.set_column_width(0, 38).map_err(|e| e.to_string())?;
                worksheet.set_column_width(1, 18).map_err(|e| e.to_string())?;
                worksheet.set_column_width(2, 18).map_err(|e| e.to_string())?;
                worksheet.set_column_width(3, 25).map_err(|e| e.to_string())?;
                worksheet.set_column_width(4, 70).map_err(|e| e.to_string())?;
                if results.len() <= 5000 {
                    worksheet.autofit();
                }
                workbook.save(&path).map_err(|e| e.to_string())?;
            }
            _ => {
                let json_str =
                    serde_json::to_string_pretty(&results).map_err(|e| e.to_string())?;
                std::fs::write(&path, json_str.as_bytes()).map_err(|e| e.to_string())?;
            }
        }

        Ok(count)
    })
    .await
    .map_err(|e| format!("export batch iocs task join error: {e}"))?
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedCaseIocList {
    pub name: String,
    pub indicators: Vec<String>,
    pub source_paths: Vec<String>,
    pub saved_at: String,
}
fn case_ioc_path(app: &AppHandle, name: &str) -> Result<PathBuf, String> {
    use sha2::{Digest, Sha256};
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 128 {
        return Err("Case name must contain 1–128 characters".into());
    }
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?.join("case-iocs");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let digest = Sha256::digest(name.as_bytes());
    Ok(dir.join(format!("{digest:x}.json")))
}
#[tauri::command]
pub async fn save_case_ioc_list(app: AppHandle, name: String, indicators: Vec<String>, source_paths: Vec<String>) -> Result<SavedCaseIocList, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use std::io::Write;
        if indicators.len() > 100_000 || indicators.iter().map(|s| s.len()).sum::<usize>() > 16 * 1024 * 1024 {
            return Err("IOC list exceeds local storage limits".into());
        }
        crate::intel::universal_ioc::HuntMatcher::compile(&indicators).map_err(|e| e.to_string())?;
        let path = case_ioc_path(&app, &name)?;
        let saved = SavedCaseIocList {
            name: name.trim().to_string(), indicators, source_paths, saved_at: chrono::Utc::now().to_rfc3339(),
        };
        let parent = path.parent().ok_or("Case list parent is missing")?;
        let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
        serde_json::to_writer_pretty(temp.as_file_mut(), &saved).map_err(|e| e.to_string())?;
        temp.flush().map_err(|e| e.to_string())?;
        temp.as_file().sync_all().map_err(|e| e.to_string())?;
        temp.persist(&path).map_err(|e| e.to_string())?;
        Ok(saved)
    }).await.map_err(|e| e.to_string())?
}
#[tauri::command]
pub async fn load_case_ioc_list(app: AppHandle, name: String) -> Result<SavedCaseIocList, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let path = case_ioc_path(&app, &name)?;
        let bytes = std::fs::read(&path).map_err(|e| format!("Cannot load case IOC list: {e}"))?;
        let saved: SavedCaseIocList = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if saved.name != name.trim() { return Err("Case IOC list identity mismatch".into()); }
        Ok(saved)
    }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn export_text_file(dest_path: String, content: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let path = PathBuf::from(&dest_path);
        std::fs::write(&path, content.as_bytes()).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("export text file task join error: {e}"))?
}

#[tauri::command]
pub async fn get_unified_ioc_events(
    files: Vec<FileTarget>,
    ioc_value: String,
) -> Result<Vec<analyst::CorrelatedTimelineEvent>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        Ok(analyst::extract_unified_events_for_ioc(&files, &ioc_value))
    })
    .await
    .map_err(|e| format!("get_unified_ioc_events join error: {e}"))?
}

#[tauri::command]
pub async fn get_unified_batch_events(
    files: Vec<FileTarget>,
    indicators: Vec<String>,
    from_epoch_ms: Option<i64>,
    to_epoch_ms: Option<i64>,
    max_events: Option<usize>,
    include_access_time: Option<bool>,
    fse_high_risk_only: Option<bool>,
    hide_benign_noise: Option<bool>,
) -> Result<Vec<analyst::CorrelatedTimelineEvent>, String> {
    let cap = max_events.or(Some(analyst::MAX_IPC_TIMELINE_EVENTS));
    let opts = analyst::TimelineFilterOptions {
        include_access_time: include_access_time.unwrap_or(false),
        fse_high_risk_only: fse_high_risk_only.unwrap_or(false),
        hide_benign_noise: hide_benign_noise.unwrap_or(true),
    };
    tauri::async_runtime::spawn_blocking(move || {
        Ok(analyst::extract_unified_events_for_indicators_windowed_with_options(
            &files,
            &indicators,
            from_epoch_ms,
            to_epoch_ms,
            cap,
            &opts,
        )
        .events)
    })
    .await
    .map_err(|e| format!("get_unified_batch_events join error: {e}"))?
}

#[tauri::command]
pub async fn get_unified_batch_events_windowed(
    files: Vec<FileTarget>,
    indicators: Vec<String>,
    from_epoch_ms: Option<i64>,
    to_epoch_ms: Option<i64>,
    max_events: Option<usize>,
    include_access_time: Option<bool>,
    fse_high_risk_only: Option<bool>,
    hide_benign_noise: Option<bool>,
) -> Result<analyst::WindowedTimelineBatch, String> {
    let cap = max_events.or(Some(analyst::MAX_IPC_TIMELINE_EVENTS));
    let opts = analyst::TimelineFilterOptions {
        include_access_time: include_access_time.unwrap_or(false),
        fse_high_risk_only: fse_high_risk_only.unwrap_or(false),
        hide_benign_noise: hide_benign_noise.unwrap_or(true),
    };
    tauri::async_runtime::spawn_blocking(move || {
        Ok(analyst::extract_unified_events_for_indicators_windowed_with_options(
            &files,
            &indicators,
            from_epoch_ms,
            to_epoch_ms,
            cap,
            &opts,
        ))
    })
    .await
    .map_err(|e| format!("get_unified_batch_events_windowed join error: {e}"))?
}

#[tauri::command]
pub async fn get_case_time_bounds(
    files: Vec<FileTarget>,
) -> Result<analyst::CaseTimeBounds, String> {
    tauri::async_runtime::spawn_blocking(move || Ok(analyst::compute_case_time_bounds(&files)))
        .await
        .map_err(|e| format!("get_case_time_bounds join error: {e}"))?
}

#[tauri::command]
pub async fn export_unified_multisheet_xlsx(
    files: Vec<FileTarget>,
    events: Option<Vec<analyst::CorrelatedTimelineEvent>>,
    dest_path: String,
    indicators: Option<Vec<String>>,
    from_epoch_ms: Option<i64>,
    to_epoch_ms: Option<i64>,
    include_access_time: Option<bool>,
    fse_high_risk_only: Option<bool>,
    hide_benign_noise: Option<bool>,
) -> Result<export::UnifiedExportSummary, String> {
    let opts = analyst::TimelineFilterOptions {
        include_access_time: include_access_time.unwrap_or(false),
        fse_high_risk_only: fse_high_risk_only.unwrap_or(false),
        hide_benign_noise: hide_benign_noise.unwrap_or(true),
    };
    tauri::async_runtime::spawn_blocking(move || {
        let path = std::path::PathBuf::from(&dest_path);
        let resolved_events = match events {
            Some(ev) if !ev.is_empty() => ev,
            _ => {
                let inds = indicators.unwrap_or_default();
                analyst::extract_unified_events_for_indicators_windowed_with_options(
                    &files,
                    &inds,
                    from_epoch_ms,
                    to_epoch_ms,
                    None,
                    &opts,
                )
                .events
            }
        };
        export::export_unified_multisheet_xlsx(&files, &resolved_events, &path)
            .map_err(|e| format!("export_unified_multisheet_xlsx error: {e}"))
    })
    .await
    .map_err(|e| format!("export_unified_multisheet_xlsx join error: {e}"))?
}

#[derive(Serialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FileIntelBreakdown {
    pub file_name: String,
    pub path: String,
    pub sheet: Option<String>,
    pub rows_scanned: i64,
    pub match_count: i64,
    pub matched_rows: i64,
    pub top_tactics: Vec<String>,
    pub error: Option<String>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct MultiIntelScanProgressPayload {
    pub current_file: String,
    pub file_index: usize,
    pub file_total: usize,
    pub rows_done: i64,
    pub rows_total: i64,
    pub phase: String,
}

#[derive(Serialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct MultiFileIntelSummary {
    pub total_files_scanned: usize,
    pub total_rows_scanned: i64,
    pub total_match_count: i64,
    pub total_matched_rows: i64,
    pub rows_scanned: i64,
    pub match_count: i64,
    pub matched_rows: i64,
    pub file_breakdowns: Vec<FileIntelBreakdown>,
    pub tactics: Vec<matcher::IntelCountSummary>,
    pub techniques: Vec<matcher::IntelCountSummary>,
    pub chains: Vec<crate::intel::chains::IntelChainSummary>,
    pub correlated_events: Vec<analyst::CorrelatedTimelineEvent>,
}

pub fn scan_all_files_intel_matches_internal<F>(
    files: Vec<FileTarget>,
    include_bec: Option<bool>,
    progress: F,
) -> Result<MultiFileIntelSummary, String>
where
    F: Fn(MultiIntelScanProgressPayload) + Send + Sync + 'static,
{
    if files.is_empty() {
        return Err("No files provided for multi-file threat enrichment".to_string());
    }

    let include_bec = include_bec.unwrap_or(true);
    let file_total = files.len();
    let mut total_files_scanned = 0;
    let mut total_rows_scanned: i64 = 0;
    let mut total_match_count: i64 = 0;
    let mut total_matched_rows: i64 = 0;

    let mut file_breakdowns = Vec::with_capacity(file_total);
    let mut aggregated_tactics: HashMap<String, matcher::IntelCountSummary> = HashMap::new();
    let mut aggregated_techniques: HashMap<String, matcher::IntelCountSummary> = HashMap::new();
    let mut all_chains = Vec::new();
    let mut cross_file_chain_events = Vec::new();
    let mut all_correlated_events = Vec::new();

    for (idx, target) in files.into_iter().enumerate() {
        let file_name = Path::new(&target.path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| target.path.clone());
        let (_sheet_name, db_path) = match target.ensure_cached_db() {
            Ok(pair) => pair,
            Err(e) => {
                file_breakdowns.push(FileIntelBreakdown {
                    file_name,
                    path: target.path,
                    sheet: target.sheet,
                    rows_scanned: 0,
                    match_count: 0,
                    matched_rows: 0,
                    top_tactics: Vec::new(),
                    error: Some(e.to_string()),
                });
                continue;
            }
        };

        if !db_path.exists() {
            file_breakdowns.push(FileIntelBreakdown {
                file_name,
                path: target.path,
                sheet: target.sheet,
                rows_scanned: 0,
                match_count: 0,
                matched_rows: 0,
                top_tactics: Vec::new(),
                error: Some("database cache not found".to_string()),
            });
            continue;
        }

        let mut conn = match db::open(&db_path) {
            Ok(c) => c,
            Err(e) => {
                file_breakdowns.push(FileIntelBreakdown {
                    file_name,
                    path: target.path,
                    sheet: target.sheet,
                    rows_scanned: 0,
                    match_count: 0,
                    matched_rows: 0,
                    top_tactics: Vec::new(),
                    error: Some(e.to_string()),
                });
                continue;
            }
        };

        let columns = match db::load_columns(&conn) {
            Ok(cols) => cols,
            Err(e) => {
                file_breakdowns.push(FileIntelBreakdown {
                    file_name,
                    path: target.path,
                    sheet: target.sheet,
                    rows_scanned: 0,
                    match_count: 0,
                    matched_rows: 0,
                    top_tactics: Vec::new(),
                    error: Some(e.to_string()),
                });
                continue;
            }
        };

        if !analyst::row_time_available(&conn).unwrap_or(false) {
            let _ = time::normalize_timestamp_column_auto_fallback(&mut conn, &columns, Some("UTC"), Some("month_first"));
        }

        let active_columns = guided_query::active_evidence_columns(&conn).unwrap_or_default();
        if active_columns.is_empty() {
            file_breakdowns.push(FileIntelBreakdown {
                file_name,
                path: target.path,
                sheet: target.sheet,
                rows_scanned: 0,
                match_count: 0,
                matched_rows: 0,
                top_tactics: Vec::new(),
                error: Some("no evidence columns detected for threat scan".to_string()),
            });
            continue;
        }

        let file_name_clone = file_name.clone();
        let scan_res = matcher::scan_connection_with_options(
            &mut conn,
            &active_columns,
            include_bec,
            |rows_done, rows_total, phase| {
                progress(MultiIntelScanProgressPayload {
                    current_file: file_name_clone.clone(),
                    file_index: idx + 1,
                    file_total,
                    rows_done,
                    rows_total,
                    phase: phase.to_string(),
                });
            },
        );

        match scan_res {
            Ok(summary) => {
                total_files_scanned += 1;
                total_rows_scanned += summary.rows_scanned;
                total_match_count += summary.match_count;
                total_matched_rows += summary.matched_rows;

                let top_tactics: Vec<String> =
                    summary.tactics.iter().take(3).map(|t| t.name.clone()).collect();

                file_breakdowns.push(FileIntelBreakdown {
                    file_name: file_name.clone(),
                    path: target.path.clone(),
                    sheet: target.sheet.clone(),
                    rows_scanned: summary.rows_scanned,
                    match_count: summary.match_count,
                    matched_rows: summary.matched_rows,
                    top_tactics,
                    error: None,
                });

                for tactic in summary.tactics {
                    let entry = aggregated_tactics.entry(tactic.id.clone()).or_insert_with(|| {
                        matcher::IntelCountSummary {
                            id: tactic.id.clone(),
                            name: tactic.name.clone(),
                            match_count: 0,
                            row_count: 0,
                        }
                    });
                    entry.match_count += tactic.match_count;
                    entry.row_count += tactic.row_count;
                }

                for tech in summary.techniques {
                    let entry = aggregated_techniques.entry(tech.id.clone()).or_insert_with(|| {
                        matcher::IntelCountSummary {
                            id: tech.id.clone(),
                            name: tech.name.clone(),
                            match_count: 0,
                            row_count: 0,
                        }
                    });
                    entry.match_count += tech.match_count;
                    entry.row_count += tech.row_count;
                }

                for mut chain in summary.chains {
                    chain.file_path = Some(target.path.clone());
                    chain.file_name = Some(file_name.clone());
                    all_chains.push(chain);
                }

                if summary.matched_rows > 0 {
                    if let Ok(cf_evts) = crate::intel::chains::collect_cross_file_events_from_db(
                        &conn,
                        &target.path,
                        &file_name,
                    ) {
                        cross_file_chain_events.extend(cf_evts);
                    }
                }

                // Extract matched rows for the unified grid (capped for IPC safety)
                let mut matched_row_ids = Vec::new();
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT DISTINCT row_num FROM _intel_match ORDER BY row_num ASC LIMIT ?1",
                ) {
                    if let Ok(rows) = stmt.query_map(
                        [analyst::MAX_IPC_TIMELINE_EVENTS as i64],
                        |r| r.get::<_, i64>(0),
                    ) {
                        for r in rows.flatten() {
                            matched_row_ids.push(r);
                        }
                    }
                }

                let (events, _) = analyst::extract_correlated_events_for_rows_windowed(
                    &conn,
                    &columns,
                    &matched_row_ids,
                    &file_name,
                    &target.path,
                    None,
                    None,
                    Some(analyst::MAX_IPC_TIMELINE_EVENTS),
                );
                all_correlated_events.extend(events);
                all_correlated_events.sort_by(|a, b| {
                    match (a.epoch_ms, b.epoch_ms) {
                        (Some(ea), Some(eb)) => ea.cmp(&eb),
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => a.file_name.cmp(&b.file_name).then(a.row_num.cmp(&b.row_num)),
                    }
                });
                if all_correlated_events.len() > analyst::MAX_IPC_TIMELINE_EVENTS {
                    all_correlated_events.truncate(analyst::MAX_IPC_TIMELINE_EVENTS);
                }
            }
            Err(e) => {
                file_breakdowns.push(FileIntelBreakdown {
                    file_name,
                    path: target.path,
                    sheet: target.sheet,
                    rows_scanned: 0,
                    match_count: 0,
                    matched_rows: 0,
                    top_tactics: Vec::new(),
                    error: Some(e.to_string()),
                });
            }
        }
    }

    let mut tactics: Vec<matcher::IntelCountSummary> = aggregated_tactics.into_values().collect();
    tactics.sort_by(|a, b| b.match_count.cmp(&a.match_count));

    let mut techniques: Vec<matcher::IntelCountSummary> = aggregated_techniques.into_values().collect();
    techniques.sort_by(|a, b| b.match_count.cmp(&a.match_count));

    all_correlated_events.sort_by(|a, b| {
        match (a.epoch_ms, b.epoch_ms) {
            (Some(ea), Some(eb)) => ea.cmp(&eb),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.file_name.cmp(&b.file_name).then(a.row_num.cmp(&b.row_num)),
        }
    });

    let cross_chains = crate::intel::chains::compute_cross_file_chains(
        &cross_file_chain_events,
        all_chains.len(),
    );
    all_chains.extend(cross_chains);
    all_chains.sort_by(|a, b| {
        b.tactic_count
            .cmp(&a.tactic_count)
            .then_with(|| b.score.cmp(&a.score))
            .then_with(|| b.event_count.cmp(&a.event_count))
            .then_with(|| a.first_row.cmp(&b.first_row))
    });

    for (index, chain) in all_chains.iter_mut().enumerate() {
        chain.chain_id = (index as i64) + 1;
    }

    Ok(MultiFileIntelSummary {
        total_files_scanned,
        total_rows_scanned,
        total_match_count,
        total_matched_rows,
        rows_scanned: total_rows_scanned,
        match_count: total_match_count,
        matched_rows: total_matched_rows,
        file_breakdowns,
        tactics,
        techniques,
        chains: all_chains,
        correlated_events: all_correlated_events,
    })
}

pub fn load_cached_intel_matches_internal(
    files: Vec<FileTarget>,
) -> Result<Option<MultiFileIntelSummary>, String> {
    if files.is_empty() {
        return Ok(None);
    }

    let file_total = files.len();
    let mut total_files_scanned = 0;
    let mut total_rows_scanned: i64 = 0;
    let mut total_match_count: i64 = 0;
    let mut total_matched_rows: i64 = 0;

    let mut file_breakdowns = Vec::with_capacity(file_total);
    let mut aggregated_tactics: HashMap<String, matcher::IntelCountSummary> = HashMap::new();
    let mut aggregated_techniques: HashMap<String, matcher::IntelCountSummary> = HashMap::new();
    let mut all_chains = Vec::new();
    let mut cross_file_chain_events = Vec::new();
    let mut all_correlated_events = Vec::new();

    for target in files {
        let file_name = Path::new(&target.path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| target.path.clone());
        let (_sheet_name, db_path) = match target.ensure_cached_db() {
            Ok(pair) => pair,
            Err(_) => continue,
        };
        if !db_path.exists() {
            return Ok(None);
        }
        let conn = match db::open(&db_path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let columns = match db::load_columns(&conn) {
            Ok(cols) => cols,
            Err(_) => continue,
        };
        let summary = match matcher::load_cached_scan_summary(&conn) {
            Ok(Some(s)) => s,
            Ok(None) => {
                let active_cols = guided_query::active_evidence_columns(&conn).unwrap_or_default();
                if !active_cols.is_empty() {
                    return Ok(None);
                }
                continue;
            }
            Err(_) => return Ok(None),
        };

        total_files_scanned += 1;
        total_rows_scanned += summary.rows_scanned;
        total_match_count += summary.match_count;
        total_matched_rows += summary.matched_rows;

        let top_tactics: Vec<String> =
            summary.tactics.iter().take(3).map(|t| t.name.clone()).collect();

        file_breakdowns.push(FileIntelBreakdown {
            file_name: file_name.clone(),
            path: target.path.clone(),
            sheet: target.sheet.clone(),
            rows_scanned: summary.rows_scanned,
            match_count: summary.match_count,
            matched_rows: summary.matched_rows,
            top_tactics,
            error: None,
        });

        for tactic in summary.tactics {
            let entry = aggregated_tactics.entry(tactic.id.clone()).or_insert_with(|| {
                matcher::IntelCountSummary {
                    id: tactic.id.clone(),
                    name: tactic.name.clone(),
                    match_count: 0,
                    row_count: 0,
                }
            });
            entry.match_count += tactic.match_count;
            entry.row_count += tactic.row_count;
        }

        for tech in summary.techniques {
            let entry = aggregated_techniques.entry(tech.id.clone()).or_insert_with(|| {
                matcher::IntelCountSummary {
                    id: tech.id.clone(),
                    name: tech.name.clone(),
                    match_count: 0,
                    row_count: 0,
                }
            });
            entry.match_count += tech.match_count;
            entry.row_count += tech.row_count;
        }

        for mut chain in summary.chains {
            chain.file_path = Some(target.path.clone());
            chain.file_name = Some(file_name.clone());
            all_chains.push(chain);
        }

        if summary.matched_rows > 0 {
            if let Ok(cf_evts) = crate::intel::chains::collect_cross_file_events_from_db(
                &conn,
                &target.path,
                &file_name,
            ) {
                cross_file_chain_events.extend(cf_evts);
            }
        }

        let mut matched_row_ids = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT DISTINCT row_num FROM _intel_match ORDER BY row_num ASC LIMIT ?1",
        ) {
            if let Ok(rows) = stmt.query_map(
                [analyst::MAX_IPC_TIMELINE_EVENTS as i64],
                |r| r.get::<_, i64>(0),
            ) {
                for r in rows.flatten() {
                    matched_row_ids.push(r);
                }
            }
        }

        let (events, _) = analyst::extract_correlated_events_for_rows_windowed(
            &conn,
            &columns,
            &matched_row_ids,
            &file_name,
            &target.path,
            None,
            None,
            Some(analyst::MAX_IPC_TIMELINE_EVENTS),
        );
        all_correlated_events.extend(events);
        all_correlated_events.sort_by(|a, b| {
            match (a.epoch_ms, b.epoch_ms) {
                (Some(ea), Some(eb)) => ea.cmp(&eb),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => a.file_name.cmp(&b.file_name).then(a.row_num.cmp(&b.row_num)),
            }
        });
        if all_correlated_events.len() > analyst::MAX_IPC_TIMELINE_EVENTS {
            all_correlated_events.truncate(analyst::MAX_IPC_TIMELINE_EVENTS);
        }
    }

    if total_files_scanned == 0 {
        return Ok(None);
    }

    let mut tactics: Vec<matcher::IntelCountSummary> = aggregated_tactics.into_values().collect();
    tactics.sort_by(|a, b| b.match_count.cmp(&a.match_count));

    let mut techniques: Vec<matcher::IntelCountSummary> = aggregated_techniques.into_values().collect();
    techniques.sort_by(|a, b| b.match_count.cmp(&a.match_count));

    let cross_chains = crate::intel::chains::compute_cross_file_chains(
        &cross_file_chain_events,
        all_chains.len(),
    );
    all_chains.extend(cross_chains);
    all_chains.sort_by(|a, b| {
        b.tactic_count
            .cmp(&a.tactic_count)
            .then_with(|| b.score.cmp(&a.score))
            .then_with(|| b.event_count.cmp(&a.event_count))
            .then_with(|| a.first_row.cmp(&b.first_row))
    });

    for (index, chain) in all_chains.iter_mut().enumerate() {
        chain.chain_id = (index as i64) + 1;
    }

    Ok(Some(MultiFileIntelSummary {
        total_files_scanned,
        total_rows_scanned,
        total_match_count,
        total_matched_rows,
        rows_scanned: total_rows_scanned,
        match_count: total_match_count,
        matched_rows: total_matched_rows,
        file_breakdowns,
        tactics,
        techniques,
        chains: all_chains,
        correlated_events: all_correlated_events,
    }))
}

pub fn get_intel_events_across_files_internal(
    files: &[FileTarget],
    filter_type: &str,
    filter_value: &str,
    max_events: Option<usize>,
) -> Result<analyst::WindowedTimelineBatch, String> {
    let cap = max_events.or(Some(analyst::MAX_IPC_TIMELINE_EVENTS));
    let trimmed = filter_value.trim();
    let mut all_events: Vec<analyst::CorrelatedTimelineEvent> = Vec::new();
    let mut total_matched: usize = 0;
    let mut scanned_files: usize = 0;

    for target in files {
        let file_name = Path::new(&target.path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| target.path.clone());
        let (_sheet_name, db_path) = match target.ensure_cached_db() {
            Ok(pair) => pair,
            Err(_) => continue,
        };
        if !db_path.exists() {
            continue;
        }
        let conn = match db::open(&db_path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let has_intel: i64 = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_intel_match')",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if has_intel == 0 {
            continue;
        }

        let file_total: i64 = match filter_type {
            "tactic" => conn
                .query_row(
                    "SELECT COUNT(DISTINCT row_num) FROM _intel_match
                     WHERE lower(tactic_name) = lower(?1) OR lower(tactic_id) = lower(?1)",
                    [trimmed],
                    |r| r.get(0),
                )
                .unwrap_or(0),
            "technique" => conn
                .query_row(
                    "SELECT COUNT(DISTINCT row_num) FROM _intel_match
                     WHERE lower(technique_id) = lower(?1) OR lower(technique_name) = lower(?1)",
                    [trimmed],
                    |r| r.get(0),
                )
                .unwrap_or(0),
            _ => conn
                .query_row("SELECT COUNT(DISTINCT row_num) FROM _intel_match", [], |r| r.get(0))
                .unwrap_or(0),
        };

        if file_total <= 0 {
            continue;
        }

        scanned_files += 1;
        total_matched += file_total as usize;

        let columns = match db::load_columns(&conn) {
            Ok(cols) => cols,
            Err(_) => continue,
        };

        let limit_val = cap.unwrap_or(usize::MAX).min(i64::MAX as usize) as i64;
        let mut row_ids = Vec::new();
        match filter_type {
            "tactic" => {
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT DISTINCT row_num FROM _intel_match
                     WHERE lower(tactic_name) = lower(?1) OR lower(tactic_id) = lower(?1)
                     ORDER BY row_num ASC LIMIT ?2",
                ) {
                    if let Ok(rows) =
                        stmt.query_map(rusqlite::params![trimmed, limit_val], |r| r.get::<_, i64>(0))
                    {
                        row_ids.extend(rows.flatten());
                    }
                }
            }
            "technique" => {
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT DISTINCT row_num FROM _intel_match
                     WHERE lower(technique_id) = lower(?1) OR lower(technique_name) = lower(?1)
                     ORDER BY row_num ASC LIMIT ?2",
                ) {
                    if let Ok(rows) =
                        stmt.query_map(rusqlite::params![trimmed, limit_val], |r| r.get::<_, i64>(0))
                    {
                        row_ids.extend(rows.flatten());
                    }
                }
            }
            _ => {
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT DISTINCT row_num FROM _intel_match ORDER BY row_num ASC LIMIT ?1",
                ) {
                    if let Ok(rows) = stmt.query_map([limit_val], |r| r.get::<_, i64>(0)) {
                        row_ids.extend(rows.flatten());
                    }
                }
            }
        }

        let (events, _) = analyst::extract_correlated_events_for_rows_windowed(
            &conn,
            &columns,
            &row_ids,
            &file_name,
            &target.path,
            None,
            None,
            cap,
        );
        all_events.extend(events);
        all_events.sort_by(|a, b| {
            match (a.epoch_ms, b.epoch_ms) {
                (Some(ea), Some(eb)) => ea.cmp(&eb),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => a.file_name.cmp(&b.file_name).then(a.row_num.cmp(&b.row_num)),
            }
        });
        if let Some(limit) = cap {
            if all_events.len() > limit {
                all_events.truncate(limit);
            }
        }
    }

    let effective_cap = cap.unwrap_or(total_matched);
    let truncated = cap.map_or(false, |limit| total_matched > limit || all_events.len() < total_matched);

    Ok(analyst::WindowedTimelineBatch {
        events: all_events,
        total_matched,
        truncated,
        max_events: effective_cap,
        scanned_files,
        hidden_noise_count: 0,
    })
}

#[tauri::command]
pub async fn get_intel_events_across_files(
    files: Vec<FileTarget>,
    filter_type: String,
    filter_value: String,
    max_events: Option<usize>,
) -> Result<analyst::WindowedTimelineBatch, String> {
    tauri::async_runtime::spawn_blocking(move || {
        get_intel_events_across_files_internal(&files, &filter_type, &filter_value, max_events)
    })
    .await
    .map_err(|e| format!("get_intel_events_across_files join error: {e}"))?
}

pub fn get_intel_chain_events_internal(
    files: &[FileTarget],
    sample_file_rows: &[crate::intel::chains::ChainFileRow],
) -> Result<Vec<analyst::CorrelatedTimelineEvent>, String> {
    let mut grouped: HashMap<String, Vec<i64>> = HashMap::new();
    for item in sample_file_rows {
        grouped.entry(item.path.clone()).or_default().push(item.row_num);
    }
    if grouped.is_empty() {
        return Ok(Vec::new());
    }

    let target_map: HashMap<String, &FileTarget> = files
        .iter()
        .map(|f| (f.path.clone(), f))
        .collect();

    let mut all_events = Vec::new();
    for (path, mut row_ids) in grouped {
        row_ids.sort_unstable();
        row_ids.dedup();
        let fallback_target = FileTarget {
            path: path.clone(),
            sheet: None,
            cache_db_path: None,
        };
        let target = target_map.get(&path).copied().unwrap_or(&fallback_target);
        let file_name = Path::new(&target.path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| target.path.clone());
        let (_sheet_name, db_path) = match target.ensure_cached_db() {
            Ok(pair) => pair,
            Err(_) => continue,
        };
        if !db_path.exists() {
            continue;
        }
        let conn = match db::open(&db_path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let columns = match db::load_columns(&conn) {
            Ok(cols) => cols,
            Err(_) => continue,
        };
        let (events, _) = analyst::extract_correlated_events_for_rows_windowed(
            &conn,
            &columns,
            &row_ids,
            &file_name,
            &target.path,
            None,
            None,
            Some(analyst::MAX_IPC_TIMELINE_EVENTS),
        );
        all_events.extend(events);
    }

    all_events.sort_by(|a, b| {
        match (a.epoch_ms, b.epoch_ms) {
            (Some(ea), Some(eb)) => ea.cmp(&eb),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.file_name.cmp(&b.file_name).then(a.row_num.cmp(&b.row_num)),
        }
    });
    if all_events.len() > analyst::MAX_IPC_TIMELINE_EVENTS {
        all_events.truncate(analyst::MAX_IPC_TIMELINE_EVENTS);
    }

    Ok(all_events)
}

#[tauri::command]
pub async fn get_intel_chain_events(
    files: Vec<FileTarget>,
    sample_file_rows: Vec<crate::intel::chains::ChainFileRow>,
) -> Result<Vec<analyst::CorrelatedTimelineEvent>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        get_intel_chain_events_internal(&files, &sample_file_rows)
    })
    .await
    .map_err(|e| format!("get_intel_chain_events join error: {e}"))?
}

#[tauri::command]
pub async fn load_cached_intel_matches(
    files: Vec<FileTarget>,
) -> Result<Option<MultiFileIntelSummary>, String> {
    tauri::async_runtime::spawn_blocking(move || load_cached_intel_matches_internal(files))
        .await
        .map_err(|e| format!("load_cached_intel_matches join error: {e}"))?
}

#[tauri::command]
pub async fn scan_all_files_intel_matches(
    app: AppHandle,
    files: Vec<FileTarget>,
    include_bec: Option<bool>,
) -> Result<MultiFileIntelSummary, String> {
    let app_for_task = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        scan_all_files_intel_matches_internal(files, include_bec, move |payload| {
            let _ = app_for_task.emit("multi-intel-scan-progress", payload.clone());
            let _ = app_for_task.emit(
                "intel-scan-progress",
                IntelScanProgressPayload {
                    rows_done: payload.rows_done,
                    rows_total: payload.rows_total,
                    phase: format!(
                        "[{}/{}] {}: {}",
                        payload.file_index, payload.file_total, payload.current_file, payload.phase
                    ),
                },
            );
        })
    })
    .await
    .map_err(|e| format!("scan_all_files_intel_matches join error: {e}"))?
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawField {
    pub column_name: String,
    pub value: String,
    pub inferred_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileRowRawDetails {
    pub file_name: String,
    pub file_path: String,
    pub row_num: i64,
    pub fields: Vec<RawField>,
}

#[tauri::command]
pub async fn get_row_raw_details(
    target: FileTarget,
    row_num: i64,
) -> Result<FileRowRawDetails, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let file_name = Path::new(&target.path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| target.path.clone());
        let (_sheet_name, db_path) = target
            .ensure_cached_db()
            .map_err(|e| format!("Could not determine cache path: {e}"))?;

        if !db_path.exists() {
            return Err(format!("Cache DB not found at {}", db_path.display()));
        }

        let conn = rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("Could not open cache DB: {e}"))?;

        let columns = db::load_columns(&conn)
            .map_err(|e| format!("Could not load columns: {e}"))?;

        let col_names = columns
            .iter()
            .map(|c| format!("\"{}\"", c.sql_name))
            .collect::<Vec<_>>()
            .join(", ");

        let sql = format!("SELECT {col_names} FROM rows WHERE row_num = ?1 LIMIT 1");
        let mut stmt = conn.prepare(&sql).map_err(|e| format!("SQL prepare error: {e}"))?;
        let mut rows = stmt.query(rusqlite::params![row_num]).map_err(|e| format!("SQL query error: {e}"))?;

        let mut fields = Vec::with_capacity(columns.len());
        if let Some(row) = rows.next().map_err(|e| format!("Row error: {e}"))? {
            for (idx, col) in columns.iter().enumerate() {
                let val: Option<String> = row.get(idx).unwrap_or(None);
                fields.push(RawField {
                    column_name: col.original_name.clone(),
                    value: val.unwrap_or_default(),
                    inferred_type: col.inferred_type.clone(),
                });
            }
        } else {
            return Err(format!("Row {row_num} not found in database"));
        }

        Ok(FileRowRawDetails {
            file_name,
            file_path: target.path,
            row_num,
            fields,
        })
    })
    .await
    .map_err(|e| format!("get_row_raw_details join error: {e}"))?
}


#[tauri::command]
pub async fn add_universal_iocs(
    raw_content: String,
    description: Option<String>,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let (db_path, _, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let mut conn = db::open(&db_path).map_err(|e| e.to_string())?;
        crate::universal_import::create_audit_tables_if_needed(&conn).map_err(|e| e.to_string())?;
        let (added, skipped) = crate::intel::universal_ioc::insert_bulk_iocs(
            &mut conn,
            &raw_content,
            description.as_deref(),
        )
        .map_err(|e| e.to_string())?;

        Ok(serde_json::json!({
            "added": added,
            "skipped": skipped
        }))
    })
    .await
    .map_err(|e| format!("add_universal_iocs join error: {e}"))?
}

#[tauri::command]
pub async fn list_universal_iocs(
    state: State<'_, AppState>,
) -> Result<Vec<crate::intel::universal_ioc::UniversalIocEntry>, String> {
    let (db_path, _, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || -> Result<Vec<crate::intel::universal_ioc::UniversalIocEntry>, String> {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        crate::universal_import::create_audit_tables_if_needed(&conn).map_err(|e| e.to_string())?;
        let mut stmt = conn
            .prepare("SELECT id, ioc_type, value, description, enabled, is_exclusion, added_at FROM _universal_iocs ORDER BY id DESC")
            .map_err(|e| e.to_string())?;

        let rows = stmt
            .query_map([], |r| {
                Ok(crate::intel::universal_ioc::UniversalIocEntry {
                    id: r.get(0)?,
                    ioc_type: r.get(1)?,
                    value: r.get(2)?,
                    description: r.get(3)?,
                    enabled: r.get::<_, i64>(4)? != 0,
                    is_exclusion: r.get::<_, i64>(5)? != 0,
                    added_at: r.get(6)?,
                })
            })
            .map_err(|e| e.to_string())?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    })
    .await
    .map_err(|e| format!("list_universal_iocs join error: {e}"))?
}

#[tauri::command]
pub async fn toggle_universal_ioc(
    id: i64,
    enabled: bool,
    is_exclusion: bool,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let (db_path, _, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        conn.execute(
            "UPDATE _universal_iocs SET enabled = ?1, is_exclusion = ?2 WHERE id = ?3",
            rusqlite::params![if enabled { 1 } else { 0 }, if is_exclusion { 1 } else { 0 }, id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })
    .await
    .map_err(|e| format!("toggle_universal_ioc join error: {e}"))?
}

#[tauri::command]
pub async fn remove_universal_ioc(
    id: i64,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let (db_path, _, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        conn.execute("DELETE FROM _universal_iocs WHERE id = ?1", rusqlite::params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    })
    .await
    .map_err(|e| format!("remove_universal_ioc join error: {e}"))?
}

#[tauri::command]
pub async fn run_universal_ioc_scan(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<crate::intel::universal_ioc::UniversalScanSummary, String> {
    let (db_path, _, _) = state_snapshot(&state)?;
    let app_for_task = app.clone();
    tauri::async_runtime::spawn_blocking(move || -> Result<crate::intel::universal_ioc::UniversalScanSummary, String> {
        let mut conn = db::open(&db_path).map_err(|e| e.to_string())?;
        crate::universal_import::create_audit_tables_if_needed(&conn).map_err(|e| e.to_string())?;
        crate::intel::universal_ioc::execute_universal_ioc_scan(&mut conn, |done, total| {
            let _ = app_for_task.emit("universal-ioc-progress", serde_json::json!({
                "done": done,
                "total": total
            }));
        })
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("run_universal_ioc_scan join error: {e}"))?
}

#[tauri::command]
pub async fn get_universal_ioc_matches(
    state: State<'_, AppState>,
) -> Result<Vec<crate::intel::universal_ioc::IocMatchItem>, String> {
    let (db_path, _, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || -> Result<Vec<crate::intel::universal_ioc::IocMatchItem>, String> {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT match_id, row_num, ioc_id, ioc_type, ioc_value, matched_field, matched_value,
                        match_kind, is_suppressed, timestamp_utc, source_file, event_summary, raw_evidence
                 FROM _ioc_matches ORDER BY match_id ASC",
            )
            .map_err(|e| e.to_string())?;

        let rows = stmt
            .query_map([], |r| {
                Ok(crate::intel::universal_ioc::IocMatchItem {
                    match_id: r.get(0)?,
                    row_num: r.get(1)?,
                    ioc_id: r.get(2)?,
                    ioc_type: r.get(3)?,
                    ioc_value: r.get(4)?,
                    matched_field: r.get(5)?,
                    matched_value: r.get(6)?,
                    match_kind: r.get(7)?,
                    is_suppressed: r.get::<_, i64>(8)? != 0,
                    timestamp_utc: r.get(9)?,
                    source_file: r.get(10)?,
                    event_summary: r.get(11)?,
                    raw_evidence: r.get(12)?,
                })
            })
            .map_err(|e| e.to_string())?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?);
        }
        Ok(out)
    })
    .await
    .map_err(|e| format!("get_universal_ioc_matches join error: {e}"))?
}

#[tauri::command]
pub async fn get_ingest_audit(
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let (db_path, _, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        crate::universal_import::create_audit_tables_if_needed(&conn).map_err(|e| e.to_string())?;

        let total_rows: i64 = conn.query_row("SELECT COUNT(*) FROM rows", [], |r| r.get(0)).unwrap_or(0);
        let failures_count: i64 = conn.query_row("SELECT COUNT(*) FROM _parse_failures", [], |r| r.get(0)).unwrap_or(0);
        let matches_count: i64 = conn.query_row("SELECT COUNT(*) FROM _ioc_matches", [], |r| r.get(0)).unwrap_or(0);
        let iocs_count: i64 = conn.query_row("SELECT COUNT(*) FROM _universal_iocs", [], |r| r.get(0)).unwrap_or(0);

        let mut fail_stmt = conn.prepare(
            "SELECT id, source_path, record_num, raw_payload, error_message, occurred_at FROM _parse_failures ORDER BY id ASC LIMIT 100"
        ).map_err(|e| e.to_string())?;

        let fail_rows = fail_stmt.query_map([], |r| {
            Ok(serde_json::json!({
                "id": r.get::<_, i64>(0)?,
                "sourcePath": r.get::<_, String>(1)?,
                "recordNum": r.get::<_, i64>(2)?,
                "rawPayload": r.get::<_, Option<String>>(3)?,
                "errorMessage": r.get::<_, String>(4)?,
                "occurredAt": r.get::<_, String>(5)?,
            }))
        }).map_err(|e| e.to_string())?;

        let mut failures = Vec::new();
        for f in fail_rows {
            if let Ok(val) = f {
                failures.push(val);
            }
        }

        Ok(serde_json::json!({
            "totalRows": total_rows,
            "failuresCount": failures_count,
            "matchesCount": matches_count,
            "iocsCount": iocs_count,
            "failures": failures
        }))
    })
    .await
    .map_err(|e| format!("get_ingest_audit join error: {e}"))?
}

#[tauri::command]
pub async fn get_log_analytics_summary(
    state: State<'_, AppState>,
) -> Result<crate::universal_import::LogAnalyticsSummary, String> {
    let (db_path, _, _) = state_snapshot(&state)?;
    tauri::async_runtime::spawn_blocking(move || -> Result<crate::universal_import::LogAnalyticsSummary, String> {
        let conn = db::open(&db_path).map_err(|e| e.to_string())?;
        crate::universal_import::compute_log_analytics_summary(&conn).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("get_log_analytics_summary join error: {e}"))?
}

#[tauri::command]
pub async fn export_forensic_workbook(
    dest_path: String,
    analyst_name: String,
    files: Option<Vec<FileTarget>>,
    batch_results: Option<Vec<BatchIndicatorResult>>,
    events: Option<Vec<crate::intel::analyst::CorrelatedTimelineEvent>>,
    indicators: Option<Vec<String>>,
    from_epoch_ms: Option<i64>,
    to_epoch_ms: Option<i64>,
    include_access_time: Option<bool>,
    fse_high_risk_only: Option<bool>,
    hide_benign_noise: Option<bool>,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let targets = files.unwrap_or_default();
    let opts = analyst::TimelineFilterOptions {
        include_access_time: include_access_time.unwrap_or(false),
        fse_high_risk_only: fse_high_risk_only.unwrap_or(false),
        hide_benign_noise: hide_benign_noise.unwrap_or(true),
    };
    if !targets.is_empty() {
        tauri::async_runtime::spawn_blocking(move || -> Result<serde_json::Value, String> {
            let resolved_events = match events {
                Some(ev) if !ev.is_empty() => Some(ev),
                _ if indicators.as_ref().map_or(false, |v| !v.is_empty())
                    || from_epoch_ms.is_some()
                    || to_epoch_ms.is_some() =>
                {
                    let inds = indicators.unwrap_or_default();
                    let batch = analyst::extract_unified_events_for_indicators_windowed_with_options(
                        &targets,
                        &inds,
                        from_epoch_ms,
                        to_epoch_ms,
                        None,
                        &opts,
                    );
                    if batch.events.is_empty() {
                        None
                    } else {
                        Some(batch.events)
                    }
                }
                _ => None,
            };
            let res = crate::universal_export::export_multi_file_forensic_workbook(
                &targets,
                batch_results.as_deref(),
                resolved_events.as_deref(),
                Path::new(&dest_path),
                &analyst_name,
            )
            .map_err(|e| e.to_string())?;

            Ok(serde_json::json!({
                "xlsxPath": res.xlsx_path,
                "csvTimelinePath": res.csv_timeline_path,
                "totalExported": res.total_exported_records,
                "timelineOffloadedToCsv": res.timeline_offloaded_to_csv,
                "note": res.note
            }))
        })
        .await
        .map_err(|e| format!("export_forensic_workbook join error: {e}"))?
    } else {
        let (db_path, _, _) = state_snapshot(&state)?;
        tauri::async_runtime::spawn_blocking(move || -> Result<serde_json::Value, String> {
            let conn = db::open(&db_path).map_err(|e| e.to_string())?;
            let res = crate::universal_export::export_forensic_workbook(
                &conn,
                Path::new(&dest_path),
                &analyst_name,
            )
            .map_err(|e| e.to_string())?;

            Ok(serde_json::json!({
                "xlsxPath": res.xlsx_path,
                "csvTimelinePath": res.csv_timeline_path,
                "totalExported": res.total_exported_records,
                "timelineOffloadedToCsv": res.timeline_offloaded_to_csv,
                "note": res.note
            }))
        })
        .await
        .map_err(|e| format!("export_forensic_workbook join error: {e}"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    const SELECTION_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn release_ai_models_is_a_no_op_on_empty_state_and_skips_held_locks() {
        let state = AppState::default();
        assert!(!release_ai_models(&state), "nothing resident → nothing released");

        // A lock held by an in-flight AI operation must be skipped, not blocked on.
        let semantic_guard = state.semantic.lock().unwrap();
        assert!(!release_ai_models(&state));
        drop(semantic_guard);
    }

    #[test]
    fn test_get_row_raw_details() {
        tauri::async_runtime::block_on(async {
            let temp_dir = std::env::temp_dir().join(format!("lp_raw_test_{}", std::process::id()));
            let _ = std::fs::create_dir_all(&temp_dir);
            let db_path = temp_dir.join("sample.sqlite");

            let conn = Connection::open(&db_path).unwrap();
            let cols = vec![
                ColumnMeta {
                    sql_name: "col_0".into(),
                    original_name: "UserPrincipalName".into(),
                    col_index: 0,
                    inferred_type: "text".into(),
                },
                ColumnMeta {
                    sql_name: "col_1".into(),
                    original_name: "IPAddress".into(),
                    col_index: 1,
                    inferred_type: "ip".into(),
                },
            ];
            db::create_schema(&conn, &cols).unwrap();
            conn.execute(
                "INSERT INTO rows (row_num, col_0, col_1) VALUES (42, 'alice@domain.local', '10.0.0.99')",
                [],
            )
            .unwrap();
            drop(conn);

            let target = FileTarget {
                path: "activity.xlsx".to_string(),
                sheet: Some("Activity".to_string()),
                cache_db_path: Some(db_path.to_string_lossy().to_string()),
            };

            let details = get_row_raw_details(target, 42).await.expect("should retrieve raw row details");
            assert_eq!(details.row_num, 42);
            assert_eq!(details.fields.len(), 2);
            assert_eq!(details.fields[0].column_name, "UserPrincipalName");
            assert_eq!(details.fields[0].value, "alice@domain.local");
            assert_eq!(details.fields[1].column_name, "IPAddress");
            assert_eq!(details.fields[1].value, "10.0.0.99");

            let _ = std::fs::remove_dir_all(&temp_dir);
        });
    }

    fn test_columns() -> Vec<ColumnMeta> {
        vec![ColumnMeta {
            sql_name: "description".to_string(),
            original_name: "Description".to_string(),
            col_index: 0,
            inferred_type: "text".to_string(),
        }]
    }

    fn import_cache_test_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "log-parser-{label}-{}-{}.sqlite3",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ))
    }

    fn create_existing_cache_with_abandoned_stage(path: &Path, stage_rows: i64) {
        let columns = test_columns();
        let mut conn = Connection::open(path).unwrap();
        db::create_schema(&conn, &columns).unwrap();
        conn.execute(
            "INSERT INTO rows (row_num, description) VALUES (1, 'preserved evidence')",
            [],
        )
        .unwrap();
        db::record_import_info(
            &conn,
            &ImportInfo {
                source_path: "preserved.xlsx".to_string(),
                sheet_name: "Evidence".to_string(),
                row_count: 1,
                imported_at: "2026-07-17T00:00:00Z".to_string(),
            },
        )
        .unwrap();
        conn.execute_batch(
            "CREATE TABLE _column_roles (marker TEXT NOT NULL);
             INSERT INTO _column_roles(marker) VALUES ('role-marker');
             CREATE TABLE _llm_parse_audit (marker TEXT NOT NULL);
             INSERT INTO _llm_parse_audit(marker) VALUES ('audit-marker');
             CREATE TABLE _semantic_v2_active (marker TEXT NOT NULL);
             INSERT INTO _semantic_v2_active(marker) VALUES ('semantic-marker');
             CREATE TABLE _row_time_stage_interrupted (
                row_num INTEGER PRIMARY KEY,
                epoch_ms INTEGER NOT NULL,
                utc_text TEXT NOT NULL,
                source_text TEXT NOT NULL,
                parse_status TEXT NOT NULL
             );",
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        {
            let mut insert = tx
                .prepare(
                    "INSERT INTO _row_time_stage_interrupted (
                        row_num, epoch_ms, utc_text, source_text, parse_status
                     ) VALUES (?1, ?1, 'x', 'x', 'test')",
                )
                .unwrap();
            for row_num in 1..=stage_rows {
                insert.execute([row_num]).unwrap();
            }
        }
        tx.commit().unwrap();
    }

    fn marker(conn: &Connection, table: &str) -> String {
        conn.query_row(&format!("SELECT marker FROM {table}"), [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn cache_open_retries_timestamp_recovery_without_replacing_saved_state() {
        let path = import_cache_test_path("import-cache-recovery");
        create_existing_cache_with_abandoned_stage(&path, 32_769);

        let conn = open_existing_cache_for_import(&path)
            .expect("normal cache loading must drive bounded timestamp recovery to completion");
        let (columns, info) = load_existing_cache_metadata_for_import(&conn).unwrap();
        assert_eq!(columns.len(), 1);
        assert_eq!(columns[0].sql_name, "description");
        assert_eq!(columns[0].original_name, "Description");
        assert_eq!(info.sheet_name, "Evidence");
        assert_eq!(marker(&conn, "_column_roles"), "role-marker");
        assert_eq!(marker(&conn, "_llm_parse_audit"), "audit-marker");
        assert_eq!(marker(&conn, "_semantic_v2_active"), "semantic-marker");
        assert_eq!(
            conn.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM sqlite_master
                    WHERE type = 'table' AND name = '_row_time_stage_interrupted'
                 )",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0
        );
        drop(conn);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn exhausted_timestamp_recovery_returns_preservation_error_without_reimport() {
        let path = import_cache_test_path("import-cache-recovery-limit");
        create_existing_cache_with_abandoned_stage(&path, 32_769);

        let error =
            match open_existing_cache_for_import_with_limits(&path, 1, Duration::from_secs(60)) {
                Err(ImportCacheOpenError::Preserved(message)) => message,
                Err(other) => panic!("unexpected cache-open classification: {other:?}"),
                Ok(_) => panic!("one bounded pass must leave an explicit recovery backlog"),
            };
        assert!(error.contains("existing cache was preserved"));
        assert!(error.contains("was not re-imported"));

        let raw = Connection::open(&path).unwrap();
        assert_eq!(marker(&raw, "_column_roles"), "role-marker");
        assert_eq!(marker(&raw, "_llm_parse_audit"), "audit-marker");
        assert_eq!(marker(&raw, "_semantic_v2_active"), "semantic-marker");
        assert_eq!(
            raw.query_row(
                "SELECT COUNT(*) FROM _row_time_stage_interrupted",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );
        drop(raw);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn cache_error_policy_preserves_contention_and_reimports_only_corruption() {
        let busy = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            Some("database is busy".to_string()),
        );
        assert!(!cache_open_error_is_reimportable(&busy));
        assert!(!cache_metadata_error_is_reimportable(&busy, "_meta"));

        let corrupt = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
            Some("database disk image is malformed".to_string()),
        );
        assert!(cache_open_error_is_reimportable(&corrupt));
        assert!(cache_metadata_error_is_reimportable(&corrupt, "_meta"));
    }

    #[test]
    fn metadata_read_contention_returns_preservation_error_and_keeps_markers() {
        let path = import_cache_test_path("import-cache-metadata-busy");
        create_existing_cache_with_abandoned_stage(&path, 0);
        let reader = Connection::open(&path).unwrap();
        reader.busy_timeout(Duration::from_millis(1)).unwrap();
        let writer = Connection::open(&path).unwrap();
        writer.execute_batch("BEGIN EXCLUSIVE").unwrap();

        match load_existing_cache_metadata_for_import(&reader) {
            Err(ImportCacheOpenError::Preserved(message)) => {
                assert!(message.contains("preserved"));
                assert!(message.contains("not re-imported"));
            }
            other => panic!("metadata contention must preserve the cache: {other:?}"),
        }
        writer.execute_batch("ROLLBACK").unwrap();
        assert_eq!(marker(&reader, "_column_roles"), "role-marker");
        assert_eq!(marker(&reader, "_llm_parse_audit"), "audit-marker");
        assert_eq!(marker(&reader, "_semantic_v2_active"), "semantic-marker");
        drop(writer);
        drop(reader);
        let _ = std::fs::remove_file(path);
    }

    fn selection(documents_retained: usize) -> semantic::SemanticSelectionSummary {
        semantic::SemanticSelectionSummary {
            selection_id: SELECTION_ID.to_string(),
            documents_above_threshold: documents_retained,
            documents_retained,
            rows_matched: documents_retained as i64,
            documents_truncated: false,
            index_documents_skipped: 0,
            index_mappings_skipped: 0,
            index_cells_truncated: 0,
            index_columns_omitted: 0,
            index_chunks_omitted: 0,
            broad_row_warning: false,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn stale_semantic_selection_degrades_before_the_single_planner_attempt() {
        let mut validations = 0;
        let preparation =
            prevalidate_semantic_preparation(SemanticPreparation::Selection(selection(2)), |_| {
                validations += 1;
                Err("selection belongs to a superseded build".to_string())
            });
        assert_eq!(validations, 1);
        assert_eq!(semantic_selection_id_for_preparation(&preparation), None);
        let SemanticPreparation::Fallback(fallback) = &preparation else {
            panic!("a rejected semantic selection must become an explicit fallback");
        };
        assert!(!fallback.used);
        assert_eq!(fallback.code, "selection_application_failed");
        assert_eq!(fallback.selection_id.as_deref(), Some(SELECTION_ID));
        assert!(fallback
            .message
            .contains("selection belongs to a superseded build"));
        assert!(fallback
            .message
            .contains("Exact and structured search remains available"));

        let mut attempts = 0;
        let preview = plan_with_prevalidated_semantic_selection(
            semantic_selection_id_for_preparation(&preparation),
            |candidate| {
                attempts += 1;
                assert_eq!(candidate, None);
                Ok("literal plan")
            },
        )
        .unwrap();
        assert_eq!(preview, "literal plan");
        assert_eq!(attempts, 1);
    }

    #[test]
    fn non_selection_planner_error_is_attempted_once_and_not_relabelled() {
        let preparation =
            prevalidate_semantic_preparation(SemanticPreparation::Selection(selection(2)), |_| {
                Ok(())
            });
        let mut attempts = 0;
        let error = plan_with_prevalidated_semantic_selection::<()>(
            semantic_selection_id_for_preparation(&preparation),
            |candidate| {
                attempts += 1;
                assert_eq!(candidate, Some(SELECTION_ID));
                Err("grounding rejected the model plan".to_string())
            },
        )
        .unwrap_err();

        assert_eq!(attempts, 1);
        assert_eq!(error, "grounding rejected the model plan");
    }

    #[test]
    fn only_a_retained_and_exact_selection_id_is_treated_as_applied() {
        let preparation = SemanticPreparation::Selection(selection(2));
        assert_eq!(
            semantic_selection_id_for_preparation(&preparation),
            Some(SELECTION_ID)
        );

        let expression = QueryExpression::And {
            children: vec![
                QueryExpression::Search {
                    value: "lsass".to_string(),
                },
                QueryExpression::Or {
                    children: vec![QueryExpression::SemanticSelection {
                        selection_id: SELECTION_ID.to_string(),
                    }],
                },
            ],
        };
        assert!(expression_uses_semantic_selection(
            &expression,
            SELECTION_ID
        ));
        assert!(!expression_uses_semantic_selection(
            &expression,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        ));

        let empty = SemanticPreparation::Selection(selection(0));
        assert_eq!(semantic_selection_id_for_preparation(&empty), None);
        let fallback = SemanticPreparation::Fallback(SemanticPreviewOutcome::fallback(
            "index_not_ready",
            "the semantic index is still building",
        ));
        assert_eq!(semantic_selection_id_for_preparation(&fallback), None);
    }

    #[test]
    fn semantic_non_use_audit_preserves_specific_reason_and_dataset_binding() {
        let conn = Connection::open_in_memory().unwrap();
        let columns = test_columns();
        db::create_schema(&conn, &columns).unwrap();
        conn.execute(
            "INSERT INTO rows (row_num, description) VALUES (1, 'exact evidence')",
            [],
        )
        .unwrap();
        db::record_import_info(
            &conn,
            &ImportInfo {
                source_path: "audit-test.xlsx".to_string(),
                sheet_name: "Evidence".to_string(),
                row_count: 1,
                imported_at: "2026-07-17T00:00:00Z".to_string(),
            },
        )
        .unwrap();
        let identity = llm_parser::dataset_identity(&conn, &columns).unwrap();
        let query = "  find credential access  ";
        let outcome = SemanticPreviewOutcome::fallback_for_selection(
            "selection_failed",
            "ranking failed because the active build changed",
            SELECTION_ID.to_string(),
        );

        record_semantic_preview_outcome(&conn, &columns, query, Some(42), &outcome).unwrap();

        let stored: (
            i64,
            String,
            String,
            String,
            i64,
            String,
            String,
            Option<String>,
        ) = conn
            .query_row(
                "SELECT llm_audit_id, input_sha256, dataset_schema_sha256,
                        dataset_import_sha256, semantic_used, outcome_code, detail, selection_id
                 FROM _semantic_retrieval_audit",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(stored.0, 42);
        assert_eq!(stored.1, llm_parser::sha256_text(query.trim()));
        assert_eq!(stored.2, identity.schema_sha256);
        assert_eq!(stored.3, identity.import_sha256);
        assert_eq!(stored.4, 0);
        assert_eq!(stored.5, "selection_failed");
        assert_eq!(stored.6, outcome.message);
        assert_eq!(stored.7.as_deref(), Some(SELECTION_ID));
    }

    #[test]
    fn diagnostics_are_whitespace_compacted_and_unicode_safe() {
        let reason = format!("model   error\n{}", "é".repeat(2_000));
        let compact = compact_diagnostic(&reason);
        assert!(compact.starts_with("model error é"));
        assert!(compact.ends_with("..."));
        assert!(compact.chars().count() <= 1_024);
    }

    #[test]
    fn cancellation_cleanup_keeps_newer_request_and_primary_error() {
        let completed = Arc::new(AtomicBool::new(false));
        let newer = Arc::new(AtomicBool::new(false));
        let current = Mutex::new(Some(Arc::clone(&newer)));

        clear_semantic_cancellation_if_current(&current, &completed).unwrap();
        assert!(current
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, &newer)));

        *current.lock().unwrap() = Some(Arc::clone(&completed));
        clear_semantic_cancellation_if_current(&current, &completed).unwrap();
        assert!(current.lock().unwrap().is_none());

        let result = finish_semantic_task::<()>(
            Err("semantic worker failed".to_string()),
            Err("cleanup failed".to_string()),
        );
        assert_eq!(result.unwrap_err(), "semantic worker failed");
        let cleanup_error =
            finish_semantic_task(Ok(()), Err("cleanup failed".to_string())).unwrap_err();
        assert_eq!(cleanup_error, "cleanup failed");
    }

    #[test]
    fn loaded_generation_check_rejects_replaced_timestamp_context() {
        let state = AppState::default();
        let expected_path = PathBuf::from("expected.sqlite3");
        *state.loaded.lock().unwrap() = Some(AppStateInner {
            db_path: expected_path.clone(),
            columns: Vec::new(),
            generation: 7,
        });
        state.next_generation.store(7, Ordering::SeqCst);
        assert!(loaded_generation_is_current(&state, &expected_path, 7).unwrap());
        assert!(!loaded_generation_is_current(&state, &expected_path, 8).unwrap());
        assert!(
            !loaded_generation_is_current(&state, Path::new("replacement.sqlite3"), 7).unwrap()
        );
        *state.loaded.lock().unwrap() = None;
        assert!(!loaded_generation_is_current(&state, &expected_path, 7).unwrap());
    }

    #[test]
    fn pending_import_epoch_rejects_publication_even_if_loaded_still_looks_old() {
        let state = AppState::default();
        let expected_path = PathBuf::from("old-loaded.sqlite3");
        *state.loaded.lock().unwrap() = Some(AppStateInner {
            db_path: expected_path.clone(),
            columns: Vec::new(),
            generation: 4,
        });
        // Reproduce the old increment-before-loaded-lock window directly: the new import epoch is
        // visible while `loaded` still names the prior generation.
        state.next_generation.store(5, Ordering::SeqCst);
        let action_called = std::cell::Cell::new(false);

        let error = with_current_loaded_generation(&state, &expected_path, 4, || {
            action_called.set(true);
            Ok(())
        })
        .unwrap_err();

        assert!(error.to_string().contains("loaded file or sheet changed"));
        assert!(!action_called.get());
        assert!(!loaded_generation_is_current(&state, &expected_path, 4).unwrap());
    }

    #[test]
    fn publication_action_holds_loaded_lock_through_the_check_window() {
        let state = AppState::default();
        let expected_path = PathBuf::from("publication-window.sqlite3");
        *state.loaded.lock().unwrap() = Some(AppStateInner {
            db_path: expected_path.clone(),
            columns: Vec::new(),
            generation: 9,
        });
        state.next_generation.store(9, Ordering::SeqCst);

        with_current_loaded_generation(&state, &expected_path, 9, || {
            assert!(matches!(
                state.loaded.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ));
            assert_eq!(state.next_generation.load(Ordering::SeqCst), 9);
            Ok(())
        })
        .unwrap();

        let cancellation = Arc::new(AtomicBool::new(false));
        *state.semantic_cancel.lock().unwrap() = Some(Arc::clone(&cancellation));
        assert_eq!(advance_generation_and_clear_loaded(&state).unwrap(), 10);
        assert_eq!(state.next_generation.load(Ordering::SeqCst), 10);
        assert!(state.loaded.lock().unwrap().is_none());
        assert!(state.semantic_cancel.lock().unwrap().is_none());
        assert!(cancellation.load(Ordering::SeqCst));
    }

    #[test]
    fn report_export_guard_rejects_overlap_and_releases_on_drop() {
        let busy = Arc::new(AtomicBool::new(false));
        let first = ReportExportGuard::acquire(&busy).unwrap();
        let error = ReportExportGuard::acquire(&busy).unwrap_err();
        assert!(error.contains("already running"));

        drop(first);
        let second = ReportExportGuard::acquire(&busy).unwrap();
        assert!(busy.load(Ordering::SeqCst));
        drop(second);
        assert!(!busy.load(Ordering::SeqCst));

        let busy_during_panic = Arc::clone(&busy);
        let panicked = std::panic::catch_unwind(move || {
            let _guard = ReportExportGuard::acquire(&busy_during_panic).unwrap();
            panic!("simulated report worker panic");
        });
        assert!(panicked.is_err());
        assert!(!busy.load(Ordering::SeqCst));
        drop(ReportExportGuard::acquire(&busy).unwrap());
    }

    #[test]
    fn best_effort_semantic_archival_never_relabels_acceptance() {
        let accepted = keep_primary_result_after_best_effort(Ok::<_, String>("accepted"), || {
            anyhow::bail!("simulated snapshot progress failure")
        })
        .unwrap();
        assert_eq!(accepted, "accepted");

        let archive_called = std::cell::Cell::new(false);
        let rejection = keep_primary_result_after_best_effort::<()>(
            Err("audit token mismatch".to_string()),
            || {
                archive_called.set(true);
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(rejection, "audit token mismatch");
        assert!(!archive_called.get());
    }

    #[test]
    fn stale_report_publication_guard_preserves_existing_destination() {
        let state = AppState::default();
        let expected_db = PathBuf::from("expected-report.sqlite3");
        *state.loaded.lock().unwrap() = Some(AppStateInner {
            db_path: expected_db.clone(),
            columns: Vec::new(),
            generation: 12,
        });
        state.next_generation.store(12, Ordering::SeqCst);
        let directory = import_cache_test_path("stale-report-publish").with_extension("dir");
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let temporary = directory.join("pending.xlsx");
        let destination = directory.join("report.xlsx");
        std::fs::write(&temporary, b"new report").unwrap();
        std::fs::write(&destination, b"existing report").unwrap();

        let error =
            publish_export_for_state_if_current(&state, &expected_db, 11, &temporary, &destination)
                .unwrap_err();
        assert!(error.to_string().contains("loaded file or sheet changed"));
        assert_eq!(std::fs::read(&destination).unwrap(), b"existing report");
        assert_eq!(std::fs::read(&temporary).unwrap(), b"new report");

        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn cross_search_and_ioc_overlap_across_multiple_databases() {
        tauri::async_runtime::block_on(async {
        let db1_path = import_cache_test_path("cross1");
        let db2_path = import_cache_test_path("cross2");

        let cols1 = vec![
            ColumnMeta {
                sql_name: "ip".to_string(),
                original_name: "ClientIP".to_string(),
                col_index: 0,
                inferred_type: "text".to_string(),
            },
            ColumnMeta {
                sql_name: "user".to_string(),
                original_name: "UserName".to_string(),
                col_index: 1,
                inferred_type: "text".to_string(),
            },
        ];

        let cols2 = vec![
            ColumnMeta {
                sql_name: "src_ip".to_string(),
                original_name: "SourceIP".to_string(),
                col_index: 0,
                inferred_type: "text".to_string(),
            },
            ColumnMeta {
                sql_name: "msg".to_string(),
                original_name: "Message".to_string(),
                col_index: 1,
                inferred_type: "text".to_string(),
            },
        ];

        // Setup DB 1
        {
            let conn1 = Connection::open(&db1_path).unwrap();
            db::create_schema(&conn1, &cols1).unwrap();
            conn1.execute(
                "INSERT INTO rows (row_num, ip, user) VALUES (1, '198.51.100.45', 'alice')",
                [],
            ).unwrap();
            conn1.execute(
                "INSERT INTO rows (row_num, ip, user) VALUES (2, '203.0.113.10', 'charlie')",
                [],
            ).unwrap();
            db::populate_fts(&conn1, &cols1).unwrap();
        }

        // Setup DB 2
        {
            let conn2 = Connection::open(&db2_path).unwrap();
            db::create_schema(&conn2, &cols2).unwrap();
            conn2.execute(
                "INSERT INTO rows (row_num, src_ip, msg) VALUES (1, '198.51.100.45', 'Connection accepted from 198.51.100.45')",
                [],
            ).unwrap();
            conn2.execute(
                "INSERT INTO rows (row_num, src_ip, msg) VALUES (2, '192.0.2.1', 'Local traffic from bob')",
                [],
            ).unwrap();
            db::populate_fts(&conn2, &cols2).unwrap();
        }

        let files = vec![
            FileTarget {
                path: "test1.csv".to_string(),
                sheet: None,
                cache_db_path: Some(db1_path.to_string_lossy().to_string()),
            },
            FileTarget {
                path: "test2.csv".to_string(),
                sheet: None,
                cache_db_path: Some(db2_path.to_string_lossy().to_string()),
            },
        ];

        // 1. Cross Search for IP 198.51.100.45
        let results_ip = cross_search_files(files.clone(), "198.51.100.45".to_string())
            .await
            .unwrap();
        assert_eq!(results_ip.len(), 2);
        assert_eq!(results_ip[0].match_count, 1);
        assert_eq!(results_ip[1].match_count, 1);
        assert!(!results_ip[0].snippets.is_empty());
        assert!(!results_ip[1].snippets.is_empty());

        // 2. Cross Search for user alice (only in DB1)
        let results_alice = cross_search_files(files.clone(), "alice".to_string())
            .await
            .unwrap();
        assert_eq!(results_alice.len(), 2);
        assert_eq!(results_alice[0].match_count, 1);
        assert_eq!(results_alice[1].match_count, 0);

        // 3. Cross IOC Overlap
        let ioc_summary = cross_ioc_overlap_with_app(None, files).await.unwrap();
        assert_eq!(ioc_summary.files_scanned, 2);
        assert!(ioc_summary.overlapping_count >= 1);
        let shared_ip = ioc_summary
            .items
            .iter()
            .find(|item| item.value == "198.51.100.45");
        assert!(shared_ip.is_some());
        let shared = shared_ip.unwrap();
        assert_eq!(shared.file_count, 2);
        assert_eq!(shared.total_count, 3);

        let _ = std::fs::remove_file(&db1_path);
        let _ = std::fs::remove_file(&db2_path);
        });
    }

    #[test]
    fn scan_all_files_intel_matches_across_multiple_databases() {
        let db1_path = import_cache_test_path("multi_intel1");
        let db2_path = import_cache_test_path("multi_intel2");

        let cols1 = vec![
            ColumnMeta {
                sql_name: "commandline".to_string(),
                original_name: "CommandLine".to_string(),
                col_index: 0,
                inferred_type: "text".to_string(),
            },
            ColumnMeta {
                sql_name: "user".to_string(),
                original_name: "UserName".to_string(),
                col_index: 1,
                inferred_type: "text".to_string(),
            },
        ];

        let cols2 = vec![
            ColumnMeta {
                sql_name: "cmd".to_string(),
                original_name: "CommandLine".to_string(),
                col_index: 0,
                inferred_type: "text".to_string(),
            },
            ColumnMeta {
                sql_name: "user".to_string(),
                original_name: "User".to_string(),
                col_index: 1,
                inferred_type: "text".to_string(),
            },
        ];

        // DB 1: PowerShell suspicious command
        {
            let conn1 = Connection::open(&db1_path).unwrap();
            db::create_schema(&conn1, &cols1).unwrap();
            conn1.execute(
                "INSERT INTO rows (row_num, commandline, user) VALUES (1, 'powershell -nop -enc JAB', 'alice')",
                [],
            ).unwrap();
            conn1.execute(
                "INSERT INTO rows (row_num, commandline, user) VALUES (2, 'notepad.exe readme.txt', 'alice')",
                [],
            ).unwrap();
        }

        // DB 2: Shadow copy deletion
        {
            let conn2 = Connection::open(&db2_path).unwrap();
            db::create_schema(&conn2, &cols2).unwrap();
            conn2.execute(
                "INSERT INTO rows (row_num, cmd, user) VALUES (1, 'vssadmin delete shadows /all /quiet', 'bob')",
                [],
            ).unwrap();
        }

        let files = vec![
            FileTarget {
                path: "host_a_logs.csv".to_string(),
                sheet: None,
                cache_db_path: Some(db1_path.to_string_lossy().to_string()),
            },
            FileTarget {
                path: "host_b_logs.csv".to_string(),
                sheet: None,
                cache_db_path: Some(db2_path.to_string_lossy().to_string()),
            },
        ];

        let summary = scan_all_files_intel_matches_internal(files, Some(true), |_| {})
            .expect("multi file scan should succeed");

        assert_eq!(summary.total_files_scanned, 2);
        assert_eq!(summary.file_breakdowns.len(), 2);
        assert!(summary.total_match_count >= 2);
        assert!(summary.total_matched_rows >= 2);
        assert!(summary.correlated_events.len() >= 2);

        let files_in_events: std::collections::HashSet<String> = summary
            .correlated_events
            .iter()
            .map(|e| e.file_name.clone())
            .collect();
        assert!(files_in_events.contains("host_a_logs.csv"));
        assert!(files_in_events.contains("host_b_logs.csv"));

        let _ = std::fs::remove_file(&db1_path);
        let _ = std::fs::remove_file(&db2_path);
    }

    #[test]
    fn test_export_batch_iocs_file_round_trips() {
        tauri::async_runtime::block_on(async {
            let temp_dir = std::env::temp_dir().join(format!("batch_ioc_test_{}", std::process::id()));
            let _ = std::fs::create_dir_all(&temp_dir);

            let results = vec![
                BatchIndicatorResult {
                    indicator: "198.51.100.45".to_string(),
                    indicator_type: "ip".to_string(),
                    total_matches: 12,
                    file_hits: vec![
                        BatchFileHit {
                            file_name: "firewall.log".to_string(),
                            sheet: String::new(),
                            path: "C:/logs/firewall.log".to_string(),
                            match_count: 10,
                            sample_row_nums: vec![1, 2],
                        },
                        BatchFileHit {
                            file_name: "auth.log".to_string(),
                            sheet: String::new(),
                            path: "C:/logs/auth.log".to_string(),
                            match_count: 2,
                            sample_row_nums: vec![5],
                        },
                    ],
                },
                BatchIndicatorResult {
                    indicator: "attacker.com".to_string(),
                    indicator_type: "domain".to_string(),
                    total_matches: 0,
                    file_hits: vec![],
                },
            ];

            let csv_path = temp_dir.join("test_iocs.csv");
            let count_csv = export_batch_iocs_file(csv_path.to_string_lossy().to_string(), results.clone())
                .await
                .expect("csv export succeeds");
            assert_eq!(count_csv, 2);
            let csv_text = std::fs::read_to_string(&csv_path).expect("read csv");
            assert!(csv_text.contains("198.51.100.45"));
            assert!(csv_text.contains("attacker.com"));
            assert!(csv_text.contains("Hit across 2 file(s)"));
            assert!(csv_text.contains("No Matches Found"));

            let xlsx_path = temp_dir.join("test_iocs.xlsx");
            let count_xlsx = export_batch_iocs_file(xlsx_path.to_string_lossy().to_string(), results)
                .await
                .expect("xlsx export succeeds");
            assert_eq!(count_xlsx, 2);
            assert!(xlsx_path.exists());

            let _ = std::fs::remove_dir_all(&temp_dir);
        });
    }

    #[test]
    fn multi_file_tactic_pivot_and_cross_file_chains_are_not_starved_by_noisy_tactics() {
        let temp_dir = std::env::temp_dir().join(format!("lp_chain_pivot_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let db1_path = temp_dir.join("recmd.sqlite");
        let db2_path = temp_dir.join("evtx.sqlite");
        let db3_path = temp_dir.join("exfil.sqlite");
        let _ = std::fs::remove_file(&db1_path);
        let _ = std::fs::remove_file(&db2_path);
        let _ = std::fs::remove_file(&db3_path);

        let cols = vec![
            db::ColumnMeta {
                sql_name: "ts".to_string(),
                original_name: "Timestamp".to_string(),
                col_index: 0,
                inferred_type: "text".to_string(),
            },
            db::ColumnMeta {
                sql_name: "msg".to_string(),
                original_name: "Message".to_string(),
                col_index: 1,
                inferred_type: "text".to_string(),
            },
        ];

        // File 1: 40 noisy Command and Control rows + 4 Persistence rows (2016 Registry LastWrite)
        {
            let conn = Connection::open(&db1_path).unwrap();
            db::create_schema(&conn, &cols).unwrap();
            db::create_intel_schema(&conn).unwrap();
            db::create_row_time_table(&conn).unwrap();
            conn.execute(
                "INSERT INTO _intel_scan_info (library_hash, role_hash, completed_at) VALUES ('h1', 'r1', '2026-12-03T00:00:00Z')",
                [],
            ).unwrap();
            for i in 1_i64..=40 {
                conn.execute("INSERT INTO rows (row_num, ts, msg) VALUES (?1, '2026-11-26T10:00:00Z', 'c2 beacon')", [i]).unwrap();
                conn.execute("INSERT INTO _row_time (row_num, epoch_ms, utc_text, source_text, parse_status) VALUES (?1, 1795687200000, '2026-11-26T10:00:00Z', '2026-11-26T10:00:00Z', 'parsed')", [i]).unwrap();
                conn.execute(
                    "INSERT INTO _intel_match (row_num, tactic_id, tactic_name, technique_id, technique_name, pattern_id, keyword, column_name, score)
                     VALUES (?1, 'TA0011', 'Command and Control', 'T1071.001', 'Web Protocols', 'p1', 'http', 'msg', 50)",
                    [i],
                ).unwrap();
            }
            for i in 41_i64..=44 {
                conn.execute("INSERT INTO rows (row_num, ts, msg) VALUES (?1, '2016-09-12T11:33:33Z', 'reg persistence')", [i]).unwrap();
                conn.execute("INSERT INTO _row_time (row_num, epoch_ms, utc_text, source_text, parse_status) VALUES (?1, 1473680013000, '2016-09-12T11:33:33Z', '2016-09-12T11:33:33Z', 'parsed')", [i]).unwrap();
                conn.execute(
                    "INSERT INTO _intel_match (row_num, tactic_id, tactic_name, technique_id, technique_name, pattern_id, keyword, column_name, score)
                     VALUES (?1, 'TA0003', 'Persistence', 'T1098.005', 'Device Registration', 'p2', 'reg', 'msg', 75)",
                    [i],
                ).unwrap();
            }
        }

        // File 2: 20 Persistence rows on 2026-11-26
        {
            let conn = Connection::open(&db2_path).unwrap();
            db::create_schema(&conn, &cols).unwrap();
            db::create_intel_schema(&conn).unwrap();
            db::create_row_time_table(&conn).unwrap();
            conn.execute(
                "INSERT INTO _intel_scan_info (library_hash, role_hash, completed_at) VALUES ('h1', 'r1', '2026-12-03T00:00:00Z')",
                [],
            ).unwrap();
            for i in 1_i64..=20 {
                conn.execute("INSERT INTO rows (row_num, ts, msg) VALUES (?1, '2026-11-26T10:30:00Z', 'device reg')", [i]).unwrap();
                conn.execute("INSERT INTO _row_time (row_num, epoch_ms, utc_text, source_text, parse_status) VALUES (?1, 1795689000000, '2026-11-26T10:30:00Z', '2026-11-26T10:30:00Z', 'parsed')", [i]).unwrap();
                conn.execute(
                    "INSERT INTO _intel_match (row_num, tactic_id, tactic_name, technique_id, technique_name, pattern_id, keyword, column_name, score)
                     VALUES (?1, 'TA0003', 'Persistence', 'T1098.005', 'Device Registration', 'p2', 'device', 'msg', 80)",
                    [i],
                ).unwrap();
            }
        }

        // File 3: Collection + Exfiltration rows on 2026-11-26 (completes 4-tactic cross-file chain)
        {
            let conn = Connection::open(&db3_path).unwrap();
            db::create_schema(&conn, &cols).unwrap();
            db::create_intel_schema(&conn).unwrap();
            db::create_row_time_table(&conn).unwrap();
            conn.execute(
                "INSERT INTO _intel_scan_info (library_hash, role_hash, completed_at) VALUES ('h1', 'r1', '2026-12-03T00:00:00Z')",
                [],
            ).unwrap();
            conn.execute("INSERT INTO rows (row_num, ts, msg) VALUES (1, '2026-11-26T11:00:00Z', 'email collect')", []).unwrap();
            conn.execute("INSERT INTO _row_time (row_num, epoch_ms, utc_text, source_text, parse_status) VALUES (1, 1795690800000, '2026-11-26T11:00:00Z', '2026-11-26T11:00:00Z', 'parsed')", []).unwrap();
            conn.execute(
                "INSERT INTO _intel_match (row_num, tactic_id, tactic_name, technique_id, technique_name, pattern_id, keyword, column_name, score)
                 VALUES (1, 'TA0009', 'Collection', 'T1114.001', 'Local Email Collection', 'p3', 'pst', 'msg', 85)",
                [],
            ).unwrap();
            conn.execute("INSERT INTO rows (row_num, ts, msg) VALUES (2, '2026-11-26T11:15:00Z', 'archive upload')", []).unwrap();
            conn.execute("INSERT INTO _row_time (row_num, epoch_ms, utc_text, source_text, parse_status) VALUES (2, 1795691700000, '2026-11-26T11:15:00Z', '2026-11-26T11:15:00Z', 'parsed')", []).unwrap();
            conn.execute(
                "INSERT INTO _intel_match (row_num, tactic_id, tactic_name, technique_id, technique_name, pattern_id, keyword, column_name, score)
                 VALUES (2, 'TA0010', 'Exfiltration', 'T1041', 'Exfiltration Over C2', 'p4', 'upload', 'msg', 90)",
                [],
            ).unwrap();
        }

        let files = vec![
            FileTarget { path: "recmd.csv".to_string(), sheet: None, cache_db_path: Some(db1_path.to_string_lossy().to_string()) },
            FileTarget { path: "evtx.csv".to_string(), sheet: None, cache_db_path: Some(db2_path.to_string_lossy().to_string()) },
            FileTarget { path: "exfil.csv".to_string(), sheet: None, cache_db_path: Some(db3_path.to_string_lossy().to_string()) },
        ];

        // 1. Direct tactic pivot for Persistence returns ALL 24 rows across BOTH recmd.csv and evtx.csv
        let persistence_batch = get_intel_events_across_files_internal(&files, "tactic", "Persistence", None)
            .expect("tactic pivot should succeed");
        assert_eq!(persistence_batch.total_matched, 24, "must return all 4 + 20 Persistence rows across files");
        assert_eq!(persistence_batch.events.len(), 24);
        assert_eq!(persistence_batch.scanned_files, 2);

        // 2. Cached multi-file restore detects cross-file attack chain across the 3 artifacts
        let cached = load_cached_intel_matches_internal(files.clone())
            .expect("cached restore succeeds")
            .expect("cached summary present");
        assert!(!cached.chains.is_empty(), "cross-file attack chain must be detected across 3+ tactics");
        let chain = &cached.chains[0];
        assert!(chain.tactic_count >= 3, "chain must span >= 3 tactics");
        assert!(!chain.sample_file_rows.is_empty(), "cross-file chain must carry sample_file_rows");

        // 3. Loading chain events across files returns rows from multiple participating files
        let chain_events = get_intel_chain_events_internal(&files, &chain.sample_file_rows)
            .expect("get_intel_chain_events should succeed");
        let distinct_chain_files: std::collections::HashSet<String> =
            chain_events.iter().map(|e| e.file_name.clone()).collect();
        assert!(distinct_chain_files.len() >= 2, "chain events must span >= 2 files");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
