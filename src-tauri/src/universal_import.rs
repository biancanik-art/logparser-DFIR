use crate::db::{self, ColumnMeta};
use crate::header_utils::sanitize_headers;
use anyhow::{bail, Context, Result};
use bzip2::read::MultiBzDecoder;
use chrono::{DateTime, Datelike, FixedOffset, NaiveDateTime, TimeZone, Utc};
use evtx::EvtxParser;
use flate2::read::MultiGzDecoder;
use lzma_rust2::XzReader;
use rusqlite::Connection;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

#[path = "linux_artifacts.rs"]
mod linux_artifacts;

const BATCH_SIZE: usize = 5000;
const INITIAL_SCHEMA_SAMPLE_SIZE: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionKind {
    None,
    Gzip,
    Xz,
    Bzip2,
    Zip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UniversalFormat {
    Csv,
    Tsv,
    CompressedCsv,
    CompressedTsv,
    Json,
    CompressedJson,
    JsonLines,
    CompressedJsonLines,
    Evtx,
    Syslog,
    CompressedSyslog,
    Xml,
    Excel,
    BinaryStrings,
    LinuxLogin,
    LinuxLastlog,
    SystemdJournal,
    SqliteArtifact,
}

pub struct UniversalImportResult {
    pub columns: Vec<ColumnMeta>,
    pub row_count: i64,
    pub failure_count: i64,
    pub warning: Option<String>,
}

pub fn compression_and_inner_name(path: &Path) -> (CompressionKind, String) {
    let file_name = path
        .file_name()
        .and_then(|f| f.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if let Some(stem) = file_name.strip_suffix(".gz") {
        (CompressionKind::Gzip, stem.to_string())
    } else if let Some(stem) = file_name.strip_suffix(".xz") {
        (CompressionKind::Xz, stem.to_string())
    } else if let Some(stem) = file_name.strip_suffix(".bz2") {
        (CompressionKind::Bzip2, stem.to_string())
    } else if let Some(stem) = file_name.strip_suffix(".zip") {
        (CompressionKind::Zip, stem.to_string())
    } else {
        // Office spreadsheets are ZIP containers, but have their own parser.
        if [".xlsx", ".xlsm", ".xlsb", ".ods"].iter().any(|e| file_name.ends_with(*e)) {
            return (CompressionKind::None, file_name);
        }
        let mut bytes = [0u8; 8];
        let count = File::open(path).and_then(|mut file| file.read(&mut bytes)).unwrap_or(0);
        let b = &bytes[..count];
        let kind = if b.starts_with(&[0x1f, 0x8b]) { CompressionKind::Gzip }
            else if b.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) { CompressionKind::Xz }
            else if b.starts_with(b"BZh") { CompressionKind::Bzip2 }
            else if b.starts_with(b"PK\x03\x04") || b.starts_with(b"PK\x05\x06") || b.starts_with(b"PK\x07\x08") { CompressionKind::Zip }
            else { CompressionKind::None };
        (kind, file_name)
    }
}

fn is_tar_container(path: &Path) -> bool {
    let (kind, inner) = compression_and_inner_name(path);
    if kind == CompressionKind::Zip { return false; }
    if inner.ends_with(".tar") || inner.ends_with(".tgz") || inner.ends_with(".tbz2") || inner.ends_with(".txz") { return true; }
    let Ok(mut r) = open_path_decompressed_reader(path) else { return false; };
    let mut header = [0u8; 512];
    r.read_exact(&mut header).is_ok() && &header[257..262] == b"ustar"
}

struct ZipStreamingReader {
    rx: std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    current: Vec<u8>,
    pos: usize,
}

impl ZipStreamingReader {
    fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("opening zip {}", path.display()))?;
        let mut archive =
            zip::ZipArchive::new(file).with_context(|| format!("reading zip {}", path.display()))?;
        let (tx, rx) = std::sync::mpsc::sync_channel::<std::io::Result<Vec<u8>>>(16);
        std::thread::spawn(move || {
            let mut emitted_any = false;
            for idx in 0..archive.len() {
                let mut entry = match archive.by_index(idx) {
                    Ok(e) => e,
                    Err(e) => {
                        let _ = tx.send(Err(std::io::Error::other(e.to_string())));
                        break;
                    }
                };
                if entry.is_dir() {
                    continue;
                }
                let lower = entry.name().to_ascii_lowercase();
                if lower.ends_with(".png")
                    || lower.ends_with(".jpg")
                    || lower.ends_with(".jpeg")
                    || lower.ends_with(".gif")
                    || lower.ends_with(".ico")
                    || lower.ends_with(".exe")
                    || lower.ends_with(".dll")
                    || lower.ends_with(".so")
                    || lower.ends_with(".sqlite3")
                    || lower.ends_with(".db")
                {
                    continue;
                }
                if emitted_any && tx.send(Ok(b"\n".to_vec())).is_err() {
                    return;
                }
                emitted_any = true;
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match entry.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if tx.send(Ok(buf[..n].to_vec())).is_err() {
                                return;
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            return;
                        }
                    }
                }
            }
        });
        Ok(Self {
            rx,
            current: Vec::new(),
            pos: 0,
        })
    }
}

impl Read for ZipStreamingReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.current.len() {
            match self.rx.recv() {
                Ok(Ok(chunk)) => {
                    self.current = chunk;
                    self.pos = 0;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(0),
            }
        }
        let avail = &self.current[self.pos..];
        let take = avail.len().min(out.len());
        out[..take].copy_from_slice(&avail[..take]);
        self.pos += take;
        Ok(take)
    }
}

pub fn open_path_decompressed_reader(path: &Path) -> Result<Box<dyn Read>> {
    let (kind, _) = compression_and_inner_name(path);
    match kind {
        CompressionKind::None => Ok(Box::new(File::open(path)?)),
        CompressionKind::Gzip => Ok(Box::new(MultiGzDecoder::new(File::open(path)?))),
        CompressionKind::Xz => Ok(Box::new(XzReader::new(File::open(path)?, true))),
        CompressionKind::Bzip2 => Ok(Box::new(MultiBzDecoder::new(File::open(path)?))),
        CompressionKind::Zip => Ok(Box::new(ZipStreamingReader::open(path)?)),
    }
}

fn is_known_text_log_name(lower_name: &str) -> bool {
    lower_name == "syslog"
        || lower_name == "messages"
        || lower_name == "secure"
        || lower_name == "auth.log"
        || lower_name == "cron"
        || lower_name == "maillog"
        || lower_name == "dmesg"
        || lower_name == "boot.log"
        || lower_name == "minion"
        || lower_name == "bash_history"
        || lower_name == ".bash_history"
        || lower_name == ".zsh_history"
        || lower_name.ends_with(".bash_history")
        || lower_name.ends_with(".zsh_history")
        || lower_name.starts_with("messages-")
        || lower_name.starts_with("secure-")
        || lower_name.starts_with("cron-")
        || lower_name.starts_with("maillog-")
        || lower_name.starts_with("minion-")
        || lower_name.starts_with("audit.log")
        || lower_name.starts_with("access.log")
        || lower_name.starts_with("error.log")
        || lower_name.starts_with("mysqld.log")
        || lower_name.starts_with("amazon-ssm-agent.log")
        || lower_name.contains(".log-")
}

/// Bounded probe for arbitrary textual triage artifacts. Do not treat unknown
/// binary files as syslog. Non-UTF8 legacy text remains eligible.
pub fn looks_like_text_file(path: &Path) -> bool {
    let Ok(file) = File::open(path) else { return false; };
    let mut sample = Vec::new();
    if file.take(8192).read_to_end(&mut sample).is_err() {
        return false;
    }
    looks_like_text_sample(&sample)
}

fn looks_like_text_sample(sample: &[u8]) -> bool {
    if sample.contains(&0) { return false; }
    let controls = sample.iter().filter(|&&b| b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t' | 0x0c | 0x1b)).count();
    controls.saturating_mul(20) <= sample.len()
}

pub fn detect_format(path: &Path) -> Result<UniversalFormat> {
    let (compression, inner_name) = compression_and_inner_name(path);

    if compression == CompressionKind::Zip || is_tar_container(path) {
        return Ok(UniversalFormat::CompressedSyslog);
    }
    let mut signature = [0u8; 16];
    if let Ok(mut reader) = open_path_decompressed_reader(path) {
        let n = reader.read(&mut signature).unwrap_or(0);
        if signature[..n].starts_with(b"LPKSHHRH") { return Ok(UniversalFormat::SystemdJournal); }
        if signature[..n].starts_with(b"SQLite format 3\0") { return Ok(UniversalFormat::SqliteArtifact); }
    }
    let artifact_name = inner_name.strip_prefix("evidence_").unwrap_or(&inner_name);
    let is_rotated = |stem: &str| artifact_name == stem || artifact_name.strip_prefix(stem)
        .is_some_and(|s| s.starts_with('.') || s.starts_with('-'));
    if is_rotated("wtmp") || is_rotated("btmp") || is_rotated("utmp") {
        return Ok(UniversalFormat::LinuxLogin);
    }
    if is_rotated("lastlog") { return Ok(UniversalFormat::LinuxLastlog); }
    if compression != CompressionKind::None {
        if inner_name.ends_with(".json") {
            return Ok(UniversalFormat::CompressedJson);
        }
        if inner_name.ends_with(".jsonl") || inner_name.ends_with(".ndjson") {
            return Ok(UniversalFormat::CompressedJsonLines);
        }
        if inner_name.ends_with(".csv") {
            return Ok(UniversalFormat::CompressedCsv);
        }
        if inner_name.ends_with(".tsv") || inner_name.ends_with(".tab") {
            return Ok(UniversalFormat::CompressedTsv);
        }
        // `.jsonl.gz`, `.log.xz`, `messages-20261201.xz`, `audit.log.2.bz2`, triage `.zip`, ...
        let mut reader = BufReader::new(open_path_decompressed_reader(path)?);
        if !looks_like_text_sample(reader.fill_buf()?) {
            return Ok(UniversalFormat::BinaryStrings);
        }
        let looks_json = first_line_looks_like_json(reader);
        return Ok(if looks_json {
            UniversalFormat::CompressedJsonLines
        } else {
            UniversalFormat::CompressedSyslog
        });
    }

    if is_known_text_log_name(&inner_name) {
        return Ok(if looks_like_text_file(path) { sniff_text_log_format(path) } else { UniversalFormat::BinaryStrings });
    }

    let ext = path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase());
    match ext.as_deref() {
        Some("csv") => Ok(UniversalFormat::Csv),
        Some("tsv" | "tab") => Ok(UniversalFormat::Tsv),
        Some("json") => Ok(UniversalFormat::Json),
        Some("jsonl" | "ndjson") => Ok(UniversalFormat::JsonLines),
        Some("evtx") => Ok(UniversalFormat::Evtx),
        Some("xml") => Ok(UniversalFormat::Xml),
        Some("xls" | "xlsx" | "xlsm" | "xlsb" | "ods") => Ok(UniversalFormat::Excel),
        // Plain-text logs. Many cloud/app exports are JSON-lines saved as `.log`/`.txt`, so
        // sniff the first record. Also covers rotated logs (`auth.log.1`) and extensionless
        // syslog files (`messages`, `syslog`) that the folder scanner picks up.
        Some("log" | "syslog" | "txt") if looks_like_text_file(path) => Ok(sniff_text_log_format(path)),
        _ if looks_like_text_file(path) => Ok(sniff_text_log_format(path)),
        _ => Ok(UniversalFormat::BinaryStrings),
    }
}

fn sniff_text_log_format(path: &Path) -> UniversalFormat {
    let looks_json = File::open(path)
        .ok()
        .map(|f| first_line_looks_like_json(BufReader::new(f)))
        .unwrap_or(false);
    if looks_json {
        UniversalFormat::JsonLines
    } else {
        UniversalFormat::Syslog
    }
}

/// Returns true when the first non-empty line (within the first 64 lines) is a JSON object.
fn first_line_looks_like_json<R: BufRead>(mut reader: R) -> bool {
    let mut buf = Vec::new();
    for _ in 0..64 {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }
        let line = String::from_utf8_lossy(&buf);
        let line = line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() {
            continue;
        }
        return line.starts_with('{') && serde_json::from_str::<Value>(line).is_ok();
    }
    false
}

/// Skips a UTF-8 byte-order mark so serde_json / line parsers don't choke on it.
fn skip_utf8_bom<R: BufRead>(reader: &mut R) {
    if let Ok(buf) = reader.fill_buf() {
        if buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
            reader.consume(3);
        }
    }
}

pub fn create_audit_tables_if_needed(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _parse_failures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_path TEXT NOT NULL,
            record_num INTEGER NOT NULL,
            raw_payload TEXT,
            error_message TEXT NOT NULL,
            occurred_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS _ingest_audit (
            source_path TEXT PRIMARY KEY,
            total_records INTEGER NOT NULL,
            parse_failures INTEGER NOT NULL,
            columns_count INTEGER NOT NULL,
            format TEXT NOT NULL,
            imported_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS _universal_iocs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ioc_type TEXT NOT NULL,
            value TEXT NOT NULL UNIQUE,
            description TEXT,
            enabled INTEGER NOT NULL DEFAULT 1,
            is_exclusion INTEGER NOT NULL DEFAULT 0,
            added_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS _ioc_matches (
            match_id INTEGER PRIMARY KEY AUTOINCREMENT,
            row_num INTEGER NOT NULL,
            ioc_id INTEGER,
            ioc_type TEXT NOT NULL,
            ioc_value TEXT NOT NULL,
            matched_field TEXT NOT NULL,
            matched_value TEXT NOT NULL,
            match_kind TEXT NOT NULL,
            is_suppressed INTEGER NOT NULL DEFAULT 0,
            timestamp_utc TEXT,
            source_file TEXT NOT NULL,
            event_summary TEXT,
            raw_evidence TEXT,
            created_at TEXT NOT NULL
        );",
    )?;
    Ok(())
}

fn record_failure(
    conn: &Connection,
    source_path: &str,
    record_num: i64,
    raw_payload: &str,
    error_message: &str,
) -> Result<()> {
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO _parse_failures (source_path, record_num, raw_payload, error_message, occurred_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![source_path, record_num, raw_payload, error_message, now],
    )?;
    Ok(())
}

pub fn flatten_json_value(prefix: &str, value: &Value, out: &mut HashMap<String, String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_json_value(&key, v, out);
            }
        }
        Value::Array(arr) => {
            if !prefix.is_empty() {
                out.insert(prefix.to_string(), serde_json::to_string(arr).unwrap_or_default());
            }
            // For compact arrays (<= 5 elements), also allow leaf indexing
            if arr.len() <= 5 {
                for (idx, item) in arr.iter().enumerate() {
                    let key = format!("{prefix}[{idx}]");
                    flatten_json_value(&key, item, out);
                }
            }
        }
        Value::String(s) => {
            out.insert(prefix.to_string(), s.clone());
        }
        Value::Number(n) => {
            out.insert(prefix.to_string(), n.to_string());
        }
        Value::Bool(b) => {
            out.insert(prefix.to_string(), b.to_string());
        }
        Value::Null => {
            out.insert(prefix.to_string(), String::new());
        }
    }
}

pub fn extract_normalized_fields(
    raw_fields: &HashMap<String, String>,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let mut norm_time = None;
    let mut norm_ip = None;
    let mut norm_user = None;
    let mut norm_host = None;
    let mut norm_process = None;
    let mut norm_req_id = None;

    // Only canonical/recognized absolute event timestamps are normalized at
    // ingestion. Naive and ambiguous DST fields remain untouched for examiner/source rules.
    if !raw_fields.get("stamp_status").is_some_and(|s| {
        s.starts_with("unresolved")
            || s == "continuation_undated"
            || s == "ambiguous_dst"
            || s == "nonexistent_dst"
    }) {
        let policy = crate::intel::time::HuntTimePolicy::new(&crate::intel::time::HuntTimeRule::default()).expect("empty time policy");
        let preferred = ["timestamp", "norm_time", "timegenerated", "eventtime", "event_time", "event_timestamp", "@timestamp", "datetime", "date_time_utc_24hr", "time"];
        for wanted in preferred {
            let mut candidates: Vec<_> = raw_fields.iter().filter(|(k,_)| k.eq_ignore_ascii_case(wanted)).collect();
            candidates.sort_by(|a,b| a.0.cmp(b.0));
            for (_, value) in candidates {
                if let Some(stamp) = policy.resolve(value, 0, wanted == "date_time_utc_24hr", false) {
                    norm_time = Some(stamp.utc_text);
                    break;
                }
            }
            if norm_time.is_some() { break; }
        }
    }
    for (k, v) in raw_fields {
        let lk = k.to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }

        if norm_ip.is_none()
            && (lk == "ip"
                || lk.ends_with(".ip")
                || lk.ends_with("_ip")
                || lk.contains("clientip")
                || lk.contains("sourceip")
                || lk.contains("remoteip")
                || lk.contains("src_ip")
                || lk.contains("dst_ip")
                || lk.contains("destinationip")
                || lk.contains("ipaddress")
                || lk.contains("callerip")
                || lk.contains("ip_address"))
        {
            norm_ip = Some(val.to_string());
        }

        if norm_user.is_none()
            && (lk.contains("userprincipalname")
                || lk.contains("targetusername")
                || lk.contains("subjectusername")
                || lk.contains("accountname")
                || lk == "user"
                || lk == "username"
                || lk.ends_with(".user")
                || lk.ends_with(".username")
                || lk.contains("account")
                || (lk.contains("actor") && (lk.ends_with(".name") || lk.ends_with("_name") || lk == "actor"))
                || lk.contains("principalid")
                || lk.contains("aadprincipalid"))
        {
            norm_user = Some(val.to_string());
        }

        if norm_host.is_none()
            && (lk.contains("computer")
                || lk.contains("hostname")
                || lk == "host"
                || lk.ends_with(".host")
                || lk.ends_with("_host")
                || lk.contains("devicename")
                || lk.contains("workstation")
                || lk.contains("resourcename")
                || lk.contains("databasename")
                || lk.contains("collectionname"))
        {
            norm_host = Some(val.to_string());
        }

        if norm_process.is_none()
            && (lk.contains("commandline")
                || lk.contains("processname")
                || lk.contains("newprocessname")
                || lk.contains("image")
                || lk == "process"
                || lk.ends_with(".command")
                || lk.ends_with("_command")
                || lk.contains("operationname")
                || lk == "operation")
        {
            norm_process = Some(val.to_string());
        }

        if norm_req_id.is_none()
            && (lk.contains("correlationid")
                || lk.contains("activityid")
                || lk.contains("requestid")
                || lk.contains("sessionid")
                || lk.contains("requestresourceid"))
        {
            norm_req_id = Some(val.to_string());
        }
    }

    (
        norm_time,
        norm_ip,
        norm_user,
        norm_host,
        norm_process,
        norm_req_id,
    )
}

pub fn import_stream_into_db(
    source_path: &Path,
    db_path: &Path,
    format: UniversalFormat,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<UniversalImportResult> {
    let source_str = source_path.to_string_lossy().to_string();

    let (mut discovered_columns, _sample_rows) = sample_records(source_path, format)?;

    if discovered_columns.is_empty() {
        discovered_columns.push("message".to_string());
    }

    let canonical_cols = [
        ("norm_time", "Event Time (UTC)"),
        ("norm_ip", "IP Address"),
        ("norm_user", "User / Identity"),
        ("norm_host", "Host / Device"),
        ("norm_process", "Process / Command"),
        ("norm_req_id", "Request / Correlation ID"),
        ("command", "Command"),
        ("norm_platform", "Platform"),
        ("norm_log_source", "Log Source"),
        ("norm_noise", "Noise Classification"),
        ("raw_evidence", "Original Evidence"),
        ("original_stamp", "Original Timestamp"),
        ("stamp_status", "Timestamp Status"),
        ("year_hint", "Filename Year Hint"),
        ("previous_stamp_hint", "Previous Timestamp Hint"),
        ("archive_member", "Archive Member"),
        ("source_record_num", "Original Record Number"),
        ("byte_offset", "Decoded Stream Byte Offset"),
        ("artifact_kind", "Artifact Kind"),
        ("string_encoding", "String Encoding"),
        ("sqlite_table", "SQLite Table"),
        ("layout_status", "Binary Layout Status"),
    ];

    let mut all_headers = Vec::new();
    for (sql, _) in &canonical_cols {
        all_headers.push(sql.to_string());
    }
    for col in &discovered_columns {
        if !all_headers.contains(col) {
            all_headers.push(col.clone());
        }
    }

    // Safety: Cap SQL table columns to prevent SQLite column overflow (SQLITE_MAX_COLUMN)
    const MAX_TABLE_COLUMNS: usize = 350;
    let mut capped_columns = 0usize;
    if all_headers.len() > MAX_TABLE_COLUMNS {
        capped_columns = all_headers.len() - MAX_TABLE_COLUMNS;
        all_headers.truncate(MAX_TABLE_COLUMNS);
    }

    let columns = sanitize_headers(&all_headers);

    // Map every SQL column back to the *original* record key it is filled from. Column
    // sanitization rewrites keys (`properties.userAgent` -> `properties_useragent`,
    // `@timestamp` -> `timestamp`), so values must be looked up by the source key, never by
    // the sanitized SQL name — otherwise nested/punctuated fields silently import as NULL.
    let column_sources: Vec<ColumnSource> = columns
        .iter()
        .zip(all_headers.iter())
        .enumerate()
        .map(|(idx, (col, key))| {
            if idx < canonical_cols.len() {
                ColumnSource::Canonical(col.sql_name.clone())
            } else {
                ColumnSource::Field(key.clone())
            }
        })
        .collect();
    // Keys seen during sampling (before the column cap) — used to detect fields that only
    // show up later in the stream, so the analyst is told instead of silently losing a column.
    let schema_keys: HashSet<String> = discovered_columns.iter().cloned().collect();
    let mut unmapped_keys: HashSet<String> = HashSet::new();
    const MAX_TRACKED_UNMAPPED: usize = 10_000;

    let mut conn = db::open(db_path)?;
    db::set_import_pragmas(&conn)?;
    db::create_schema(&conn, &columns)?;
    create_audit_tables_if_needed(&conn)?;

    let col_idents: Vec<String> = columns
        .iter()
        .map(|c| db::quote_ident(&c.sql_name))
        .collect();
    let placeholders: Vec<String> = (1..=columns.len() + 1).map(|i| format!("?{i}")).collect();
    let insert_sql = format!(
        "INSERT INTO rows (row_num, {}) VALUES ({})",
        col_idents.join(", "),
        placeholders.join(", ")
    );

    let mut row_count: i64 = 0;
    let mut failure_count: i64 = 0;

    let mut stream_reader = open_record_stream(source_path, format)?;
    let mut batch: Vec<(i64, HashMap<String, String>, String)> = Vec::with_capacity(BATCH_SIZE);
    let mut current_record_num: i64 = 0;

    while let Some(record_res) = stream_reader.next_record() {
        current_record_num += 1;
        match record_res {
            Ok((parsed_fields, raw_str)) => {
                row_count += 1;
                if unmapped_keys.len() < MAX_TRACKED_UNMAPPED {
                    for k in parsed_fields.keys() {
                        if !schema_keys.contains(k) {
                            unmapped_keys.insert(k.clone());
                        }
                    }
                }
                batch.push((row_count, parsed_fields, raw_str));
                if batch.len() >= BATCH_SIZE {
                    insert_batch(
                        &mut conn,
                        &insert_sql,
                        &column_sources,
                        &batch,
                        source_path,
                        format,
                    )?;
                    batch.clear();
                    on_progress(row_count as u64, 0);
                }
            }
            Err((err_msg, raw_payload)) => {
                failure_count += 1;
                record_failure(
                    &conn,
                    &source_str,
                    current_record_num,
                    &raw_payload,
                    &err_msg,
                )?;
            }
        }
    }

    if !batch.is_empty() {
        insert_batch(
            &mut conn,
            &insert_sql,
            &column_sources,
            &batch,
            source_path,
            format,
        )?;
        batch.clear();
    }
    on_progress(row_count as u64, row_count as u64);

    // `rows_fts` is an external-content FTS5 table: without this step quick search / IOC
    // text search finds nothing in JSON, EVTX, syslog and .gz evidence.
    db::populate_fts(&conn, &columns)?;

    let now = Utc::now().to_rfc3339();
    let format_name = format!("{format:?}");
    let _ = conn.execute(
        "INSERT OR REPLACE INTO _ingest_audit (source_path, total_records, parse_failures, columns_count, format, imported_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![source_str, row_count, failure_count, columns.len(), format_name, now],
    );

    db::restore_normal_pragmas(&conn)?;

    let mut notes = Vec::new();
    if failure_count > 0 {
        notes.push(format!(
            "{failure_count} records could not be parsed and were logged to the _parse_failures audit table (0 discarded)."
        ));
    }
    if capped_columns > 0 {
        notes.push(format!(
            "{capped_columns} fields exceeded the {MAX_TABLE_COLUMNS}-column limit; their values remain searchable in the Original Evidence column."
        ));
    }
    if !unmapped_keys.is_empty() {
        let mut sample: Vec<&String> = unmapped_keys.iter().collect();
        sample.sort();
        let preview: Vec<&str> = sample.iter().take(5).map(|s| s.as_str()).collect();
        notes.push(format!(
            "{} fields first appeared after schema sampling (e.g. {}); their values are preserved in the Original Evidence column.",
            unmapped_keys.len(),
            preview.join(", ")
        ));
    }
    let warning = if notes.is_empty() {
        None
    } else {
        Some(notes.join(" "))
    };

    Ok(UniversalImportResult {
        columns,
        row_count,
        failure_count,
        warning,
    })
}

/// Where a SQL column's value comes from: one of the synthetic normalized columns, or an
/// original record key (pre-sanitization).
enum ColumnSource {
    Canonical(String),
    Field(String),
}

fn infer_platform_and_source(
    fields: &HashMap<String, String>,
    source_path: &Path,
    format: UniversalFormat,
) -> (String, String) {
    if let (Some(p), Some(s)) = (fields.get("norm_platform"), fields.get("norm_log_source")) {
        if !p.is_empty() && !s.is_empty() {
            return (p.clone(), s.clone());
        }
    }

    if format == UniversalFormat::Evtx {
        return ("Windows".to_string(), "evtx".to_string());
    }

    let lower_path = source_path.to_string_lossy().to_ascii_lowercase();
    if fields.contains_key("eventSource")
        || fields.contains_key("awsRegion")
        || fields.contains_key("userIdentity.arn")
    {
        return ("AWS".to_string(), "cloudtrail".to_string());
    }
    if fields.contains_key("userPrincipalName")
        || fields.contains_key("aadTenantId")
        || fields.contains_key("Workload")
    {
        return ("Azure/M365".to_string(), "entra-m365".to_string());
    }
    if lower_path.contains("salt") || lower_path.contains("minion") {
        return ("Linux".to_string(), "salt-minion".to_string());
    }
    if lower_path.contains("audit.log") {
        return ("Linux".to_string(), "auditd".to_string());
    }
    if lower_path.contains("bash_history") || lower_path.contains("zsh_history") {
        return ("Linux".to_string(), "bash_history".to_string());
    }
    if lower_path.contains("nginx")
        || lower_path.contains("apache")
        || lower_path.contains("httpd")
        || lower_path.contains("access.log")
    {
        return ("Web".to_string(), "web-access".to_string());
    }
    if lower_path.contains("cloud-init") {
        return ("Linux".to_string(), "cloud-init".to_string());
    }
    if lower_path.contains("amazon-ssm-agent") {
        return ("Linux".to_string(), "ssm-agent".to_string());
    }
    if lower_path.contains("mysqld") {
        return ("Linux".to_string(), "mysqld".to_string());
    }
    if lower_path.contains("messages")
        || lower_path.contains("syslog")
        || lower_path.contains("secure")
        || lower_path.contains("auth.log")
        || lower_path.contains("cron")
        || lower_path.contains("maillog")
    {
        return ("Linux".to_string(), "syslog".to_string());
    }
    ("Unknown".to_string(), "log".to_string())
}

fn insert_batch(
    conn: &mut Connection,
    insert_sql: &str,
    column_sources: &[ColumnSource],
    batch: &[(i64, HashMap<String, String>, String)],
    source_path: &Path,
    format: UniversalFormat,
) -> Result<()> {
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(insert_sql)?;
        for (row_num, fields, raw_str) in batch {
            let (norm_time, norm_ip, norm_user, norm_host, norm_process, norm_req_id) =
                extract_normalized_fields(fields);
            let command_val = fields
                .get("command")
                .cloned()
                .or_else(|| fields.get("cmd").cloned());
            let (default_platform, default_source) =
                infer_platform_and_source(fields, source_path, format);
            let norm_platform = fields
                .get("norm_platform")
                .cloned()
                .unwrap_or(default_platform);
            let norm_log_source = fields
                .get("norm_log_source")
                .cloned()
                .unwrap_or(default_source);
            let norm_noise = fields
                .get("norm_noise")
                .cloned()
                .or_else(|| classify_benign_noise(raw_str));

            let mut values: Vec<Option<String>> = Vec::with_capacity(column_sources.len() + 1);
            values.push(Some(row_num.to_string()));

            for source in column_sources {
                match source {
                    ColumnSource::Canonical(name) => match name.as_str() {
                        "norm_time" => values.push(norm_time.clone()),
                        "norm_ip" => values.push(norm_ip.clone()),
                        "norm_user" => values.push(norm_user.clone()),
                        "norm_host" => values.push(norm_host.clone()),
                        "norm_process" => values.push(norm_process.clone()),
                        "norm_req_id" => values.push(norm_req_id.clone()),
                        "command" => values.push(command_val.clone()),
                        "norm_platform" => values.push(Some(norm_platform.clone())),
                        "norm_log_source" => values.push(Some(norm_log_source.clone())),
                        "norm_noise" => values.push(norm_noise.clone()),
                        "raw_evidence" => values.push(Some(raw_str.clone())),
                        "original_stamp" | "stamp_status" | "year_hint" | "previous_stamp_hint" |
                        "archive_member" | "source_record_num" | "byte_offset" | "artifact_kind" | "string_encoding" |
                        "sqlite_table" | "layout_status" => values.push(fields.get(name).cloned()),
                        _ => values.push(None),
                    },
                    ColumnSource::Field(key) => values.push(fields.get(key).cloned()),
                }
            }

            let params = rusqlite::params_from_iter(values.iter().map(|v| match v {
                Some(s) => rusqlite::types::Value::Text(s.clone()),
                None => rusqlite::types::Value::Null,
            }));
            stmt.execute(params)?;
        }
    }
    tx.commit()?;
    Ok(())
}

type RecordResult = Result<(HashMap<String, String>, String), (String, String)>;

trait RecordStream {
    fn next_record(&mut self) -> Option<RecordResult>;
}

struct LineRecordStream<R: Read> {
    reader: BufReader<R>,
    format: UniversalFormat,
    ctx: LogStreamContext,
    line_buf: Vec<u8>,
    finished: bool,
    physical_line: u64,
    stream_offset: u64,
}

impl<R: Read> LineRecordStream<R> {
    fn new(reader: R, format: UniversalFormat, source_path: &Path) -> Self {
        let mut reader = BufReader::with_capacity(256 * 1024, reader);
        skip_utf8_bom(&mut reader);
        Self {
            reader,
            format,
            ctx: LogStreamContext::for_path(source_path),
            line_buf: Vec::new(),
            finished: false,
            physical_line: 0,
            stream_offset: 0,
        }
    }
}

impl<R: Read> RecordStream for LineRecordStream<R> {
    fn next_record(&mut self) -> Option<RecordResult> {
        // Loop (not recurse) over blank lines and `.bash_history` `#<epoch>` metadata lines.
        loop {
            if self.finished {
                return None;
            }
            self.line_buf.clear();
            match self.reader.read_until(b'\n', &mut self.line_buf) {
                Ok(0) => return None,
                Ok(n) => {
                    self.physical_line += 1;
                    self.stream_offset += n as u64;
                }
                // A corrupt/truncated compressed member or disk error: report once and stop rather
                // than spinning on the same error forever.
                Err(e) => {
                    let payload = String::from_utf8_lossy(&self.line_buf).into_owned();
                    self.finished = true;
                    return Some(Err((format!("I/O read error after line {} (stream truncated): {e}", self.physical_line), payload)));
                }
            }
            // Lossy decode: Windows-1252 / Latin-1 bytes in logs must not drop the record.
            let decoded = String::from_utf8_lossy(&self.line_buf);
            let original = decoded.trim_end_matches(['\r','\n']);
            let raw = original.trim();
            let line_number = self.physical_line.to_string();
            let byte_offset = (self.stream_offset - self.line_buf.len() as u64).to_string();
            if raw.is_empty() {
                continue;
            }

            match self.format {
                UniversalFormat::JsonLines | UniversalFormat::CompressedJsonLines => {
                    return match serde_json::from_str::<Value>(raw) {
                        Ok(val) => {
                            let mut fields = HashMap::new();
                            flatten_json_value("", &val, &mut fields);
                            fields.insert("source_record_num".into(), line_number);
                            fields.insert("byte_offset".into(), byte_offset);
                            Some(Ok((fields, original.to_string())))
                        }
                        Err(e) => Some(Err((format!("JSONL parse error on line {line_number}: {e}"), original.to_string()))),
                    };
                }
                UniversalFormat::Syslog | UniversalFormat::CompressedSyslog => {
                    let mut fields = HashMap::new();
                    if !parse_syslog_line_with_ctx(raw, &mut self.ctx, &mut fields) {
                        continue;
                    }
                    fields.insert("source_record_num".into(), line_number);
                    fields.insert("byte_offset".into(), byte_offset);
                    return Some(Ok((fields, original.to_string())));
                }
                _ => {
                    let mut fields = HashMap::new();
                    fields.insert("message".to_string(), raw.to_string());
                    fields.insert("source_record_num".into(), line_number);
                    fields.insert("byte_offset".into(), byte_offset);
                    return Some(Ok((fields, original.to_string())));
                }
            }
        }
    }
}

/// Streams EVTX records from a worker thread through a bounded channel. Previously the whole
/// file was materialized in memory — and twice, because schema sampling re-parsed it — which
/// made large Security.evtx files slow or crash with OOM.
struct EvtxRecordStream {
    rx: std::sync::mpsc::Receiver<RecordResult>,
}

impl EvtxRecordStream {
    fn new(path: &Path) -> Result<Self> {
        let mut parser = EvtxParser::from_path(path).context("opening EVTX file")?;
        let (tx, rx) = std::sync::mpsc::sync_channel::<RecordResult>(2048);
        std::thread::spawn(move || {
            for record_res in parser.records_json_value() {
                let item = match record_res {
                    Ok(rec) => {
                        let mut fields = HashMap::new();
                        fields.insert("event_record_id".to_string(), rec.event_record_id.to_string());
                        fields.insert("timestamp".to_string(), rec.timestamp.to_rfc3339());
                        flatten_json_value("", &rec.data, &mut fields);
                        let raw = rec.data.to_string();
                        Ok((fields, raw))
                    }
                    Err(e) => Err((format!("EVTX parse error: {e}"), String::new())),
                };
                // Receiver dropped (e.g. schema sampling finished early) -> stop parsing.
                if tx.send(item).is_err() {
                    break;
                }
            }
        });
        Ok(Self { rx })
    }
}

impl RecordStream for EvtxRecordStream {
    fn next_record(&mut self) -> Option<RecordResult> {
        self.rx.recv().ok()
    }
}

struct JsonArrayRecordStream {
    elements: Box<dyn Iterator<Item = Value> + Send>,
}

impl RecordStream for JsonArrayRecordStream {
    fn next_record(&mut self) -> Option<Result<(HashMap<String, String>, String), (String, String)>> {
        match self.elements.next() {
            Some(val) => {
                let raw = val.to_string();
                let mut fields = HashMap::new();
                flatten_json_value("", &val, &mut fields);
                Some(Ok((fields, raw)))
            }
            None => None,
        }
    }
}


/// Bounded binary fallback: ASCII and ASCII-range UTF-16LE/BE printable runs.
/// These are strings, not parsed system events. Offsets refer to decoded bytes.
struct BinaryStringStream {
    rx: std::sync::mpsc::Receiver<RecordResult>,
}
impl RecordStream for BinaryStringStream {
    fn next_record(&mut self) -> Option<RecordResult> { self.rx.recv().ok() }
}
struct StringRun {
    data: Vec<u8>,
    start: u64,
    encoding: &'static str,
}
impl StringRun {
    fn new(encoding: &'static str) -> Self { Self { data: Vec::new(), start: 0, encoding } }
    fn emit(&mut self, tx: &std::sync::mpsc::SyncSender<RecordResult>) -> bool {
        let lead = self.data.iter().take_while(|&&b| b == b' ').count();
        let tail = self.data.iter().rev().take_while(|&&b| b == b' ').count();
        if lead + tail >= self.data.len() {
            self.data.clear();
            return true;
        }
        let slice = &self.data[lead..self.data.len() - tail];
        if slice.len() < 6 {
            self.data.clear();
            return true;
        }
        let raw = String::from_utf8_lossy(slice).into_owned();
        if !is_meaningful_binary_string(&raw) {
            self.data.clear();
            return true;
        }
        let stride: u64 = if self.encoding == "ASCII" { 1 } else { 2 };
        let offset = self.start + (lead as u64) * stride;
        let fields = HashMap::from([
            ("message".into(), raw.clone()),
            ("artifact_kind".into(), "extracted_binary_string".into()),
            ("norm_log_source".into(), "binary_strings".into()),
            ("string_encoding".into(), self.encoding.into()),
            ("byte_offset".into(), offset.to_string()),
            ("stamp_status".into(), "unresolved_binary_string".into()),
        ]);
        self.data.clear();
        tx.send(Ok((fields, raw))).is_ok()
    }
    fn push(&mut self, c: Option<u8>, offset: u64, tx: &std::sync::mpsc::SyncSender<RecordResult>) -> bool {
        const MAX_RUN: usize = 65536;
        if let Some(b) = c {
            if self.data.is_empty() { self.start = offset; }
            self.data.push(b);
            if self.data.len() >= MAX_RUN {
                // Report long-string segmentation and retain overlap for ordinary IOC lengths.
                let overlap = self.data[MAX_RUN-1024..].to_vec();
                if !self.emit(tx) { return false; }
                let stride = if self.encoding == "ASCII" { 1 } else { 2 };
                self.start = offset - (overlap.len() as u64 - 1) * stride;
                self.data = overlap;
            }
            true
        } else { self.emit(tx) }
    }
}
fn printable(b: u8) -> Option<u8> { (b >= 0x20 && b <= 0x7e).then_some(b) }

fn contains_ipv4_quad(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_digit()) {
            let mut j = i;
            let mut octets = 0usize;
            loop {
                let start = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() && j - start < 3 {
                    j += 1;
                }
                if j == start {
                    break;
                }
                let Ok(num) = std::str::from_utf8(&bytes[start..j]).unwrap_or("").parse::<u16>() else {
                    break;
                };
                if num > 255 {
                    break;
                }
                octets += 1;
                if octets == 4 {
                    if j == bytes.len() || !bytes[j].is_ascii_digit() {
                        return true;
                    }
                    break;
                }
                if j < bytes.len() && bytes[j] == b'.' {
                    j += 1;
                } else {
                    break;
                }
            }
        }
        i += 1;
    }
    false
}

fn has_valid_printf_percent(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"%") {
        return false;
    }
    let mut matched = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if b != b'%' {
            continue;
        }
        if idx == 0 || !matches!(bytes[idx - 1], b'_' | b'=' | b'/' | b':' | b'-') {
            return false;
        }
        let rest = &bytes[idx + 1..];
        let mut pos = 0;
        while pos < rest.len() && (rest[pos].is_ascii_digit() || rest[pos] == b'.') {
            pos += 1;
        }
        let ok = if rest[pos..].starts_with(b"ll") || rest[pos..].starts_with(b"zu") {
            let k = pos + 2;
            k <= rest.len()
                && if rest[pos..].starts_with(b"zu") {
                    true
                } else {
                    k < rest.len() && matches!(rest[k], b'd' | b'u' | b'x' | b'X')
                }
        } else if pos < rest.len() && rest[pos] == b'l' {
            pos + 1 < rest.len() && matches!(rest[pos + 1], b'd' | b'u' | b'x' | b'X')
        } else {
            pos < rest.len() && matches!(rest[pos], b'd' | b's' | b'u' | b'x' | b'X' | b'o' | b'f' | b'c')
        };
        if !ok {
            return false;
        }
        matched = true;
    }
    matched
}

/// Filter high-entropy random compressed/opcode byte collisions out of extracted binary strings
/// while preserving meaningful ELF symbols, paths, URLs, IPs, GPG UIDs, and embedded IOCs.
pub(crate) fn is_meaningful_binary_string(raw: &str) -> bool {
    let s = raw.trim();
    let bytes = s.as_bytes();
    let len = bytes.len();
    if len < 6 {
        return false;
    }

    let mut seen = [0u64; 2];
    for &b in bytes {
        let idx = (b as usize).min(127);
        seen[idx / 64] |= 1u64 << (idx % 64);
    }
    if seen[0].count_ones() + seen[1].count_ones() < 3 {
        return false;
    }

    if len >= 10 && s.contains("://") {
        let bad = bytes.iter().any(|&b| b < 0x20 || b >= 0x7f || b"^`{}|\\\"<>".contains(&b));
        if !bad {
            return true;
        }
    }
    if contains_ipv4_quad(bytes) {
        let weird = bytes.iter().any(|b| b"!#$%&'()*+;<=>?[\\]^`{|}~".contains(b));
        if !weird {
            return true;
        }
    }

    if !bytes.contains(&b' ') {
        for &b in bytes {
            if !(b.is_ascii_alphanumeric() || b"_.-/:=@,%".contains(&b)) {
                return false;
            }
        }
        if let Some(at) = bytes.iter().position(|&b| b == b'@') {
            if at == 0 || at + 1 >= len || bytes[at + 1..].contains(&b'@') {
                return false;
            }
            let domain = &bytes[at + 1..];
            if !domain.contains(&b'.') || domain.iter().filter(|b| b.is_ascii_alphanumeric()).count() < 3 {
                return false;
            }
        }
        if bytes.contains(&b'%') && !has_valid_printf_percent(bytes) {
            return false;
        }
        if bytes.contains(&b',') {
            if len < 12 {
                return false;
            }
            for (i, &b) in bytes.iter().enumerate() {
                if b == b',' && (i == 0 || i + 1 == len || !bytes[i - 1].is_ascii_alphanumeric() || !bytes[i + 1].is_ascii_alphanumeric()) {
                    return false;
                }
            }
        }
        if let Some(eq) = bytes.iter().position(|&b| b == b'=') {
            if eq == 0 {
                return false;
            }
            let left = &bytes[..eq];
            let right = &bytes[eq + 1..];
            if right.is_empty() {
                if !(left.len() >= 4 && left.iter().all(|&b| b.is_ascii_uppercase() || b == b'_')) {
                    return false;
                }
            } else if len < 10 && (left.len() < 3 || right.len() < 2 || left[0].is_ascii_digit() || right[0] == b'_') {
                return false;
            }
        }
        if bytes.contains(&b':') && !bytes.starts_with(b"/") && !s.contains("://") && len < 10 {
            return false;
        }

        let slash_count = bytes.iter().filter(|&&b| b == b'/').count();
        let is_abs_path = bytes.starts_with(b"/") && len >= 6 && bytes[1].is_ascii_lowercase() && (slash_count >= 2 || len >= 10);
        let is_dot_section = bytes.starts_with(b".")
            && len >= 5
            && bytes[1].is_ascii_lowercase()
            && bytes[1..].iter().all(|&b| b.is_ascii_lowercase() || b"0123456789._-".contains(&b));

        if len < 10 && !is_abs_path && !is_dot_section {
            if matches!(bytes[len - 1], b'-' | b'.') {
                return false;
            }
            let mut prev_cls = 0u8;
            let mut trans = 0usize;
            let mut has_lower = false;
            let mut has_upper = false;
            let mut has_digit = false;
            let mut seen_digit = false;
            let mut alpha_after_digit = false;
            for &b in bytes {
                let cls = if b.is_ascii_uppercase() {
                    has_upper = true;
                    if seen_digit {
                        alpha_after_digit = true;
                    }
                    1
                } else if b.is_ascii_lowercase() {
                    has_lower = true;
                    if seen_digit {
                        alpha_after_digit = true;
                    }
                    2
                } else if b.is_ascii_digit() {
                    has_digit = true;
                    seen_digit = true;
                    3
                } else {
                    0
                };
                if cls != 0 {
                    if prev_cls != 0 && cls != prev_cls {
                        trans += 1;
                    }
                    prev_cls = cls;
                }
            }
            if prev_cls == 0 || trans > 2 {
                return false;
            }
            if has_lower && has_upper && has_digit {
                return false;
            }
            if has_lower && has_upper {
                let mut trimmed = bytes;
                while trimmed.starts_with(b"_") {
                    trimmed = &trimmed[1..];
                }
                if !(trimmed.len() >= 4
                    && trimmed[0].is_ascii_uppercase()
                    && trimmed[1..].iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
                {
                    return false;
                }
            }
            if has_digit && (has_lower || has_upper) && !bytes.contains(&b'_') {
                if alpha_after_digit || bytes.contains(&b'-') || bytes.contains(&b'/') {
                    return false;
                }
            }
            if let Some(dot) = bytes.iter().position(|&b| b == b'.') {
                let base = &bytes[..dot];
                let ext = &bytes[dot + 1..];
                if ext.len() == 1 && !base.iter().any(|&b| b"aeiouyAEIOUY".contains(&b)) {
                    return false;
                }
            }
        }

        if matches!(bytes[0], b'-' | b'/') && !is_abs_path && !bytes.starts_with(b"--") && len < 12 {
            return false;
        }

        let ident_like = bytes.iter().filter(|&&b| b.is_ascii_alphanumeric() || b == b'_').count();
        let min_pct = if is_abs_path || bytes.starts_with(b"./") { 50 } else { 60 };
        ident_like * 100 >= len * min_pct
    } else {
        let tokens: Vec<&[u8]> = bytes.split(|&b| b == b' ').filter(|t| !t.is_empty()).collect();
        if tokens.len() < 2 {
            return false;
        }
        let non_space_len: usize = tokens.iter().map(|t| t.len()).sum();
        let compact_len = non_space_len + tokens.len() - 1;
        if compact_len < 8 {
            return false;
        }
        let weird_count: usize = tokens
            .iter()
            .flat_map(|t| t.iter())
            .filter(|b| b"#$&'*+;?@\\^`{|}~".contains(b))
            .count();
        if weird_count > 1 || weird_count * 10 > compact_len {
            return false;
        }
        let mut has_clean_word = false;
        let mut word_like_tokens = 0usize;
        for t in &tokens {
            let mut lower_run = 0usize;
            let mut upper_run = 0usize;
            let mut clean_chars = 0usize;
            for &b in *t {
                if b.is_ascii_lowercase() {
                    lower_run += 1;
                    upper_run = 0;
                    if lower_run >= 3 {
                        has_clean_word = true;
                    }
                } else if b.is_ascii_uppercase() {
                    upper_run += 1;
                    lower_run = 0;
                    if upper_run >= 4 {
                        has_clean_word = true;
                    }
                } else {
                    lower_run = 0;
                    upper_run = 0;
                }
                if b.is_ascii_alphanumeric() || b"_./:-".contains(&b) {
                    clean_chars += 1;
                }
            }
            if clean_chars >= 2 {
                word_like_tokens += 1;
            }
        }
        if !has_clean_word || word_like_tokens < 2 {
            return false;
        }
        let ident_like: usize = tokens
            .iter()
            .flat_map(|t| t.iter())
            .filter(|&&b| b.is_ascii_alphanumeric() || b == b'_')
            .count();
        ident_like * 100 >= non_space_len * 60
    }
}
impl BinaryStringStream {
    fn new(path: &Path) -> Result<Self> {
        // The reader is created inside the worker, so Box<dyn Read> need not be Send.
        let path = path.to_path_buf();
        let (tx, rx) = std::sync::mpsc::sync_channel(256);
        std::thread::spawn(move || {
            let mut reader = match open_path_decompressed_reader(&path) {
                Ok(r) => r,
                Err(e) => { let _ = tx.send(Err((format!("Binary read: {e}"), String::new()))); return; }
            };
            let mut runs = [StringRun::new("ASCII"), StringRun::new("UTF-16LE"), StringRun::new("UTF-16BE"), StringRun::new("UTF-16LE"), StringRun::new("UTF-16BE")];
            let mut prev = None;
            let mut pos = 0u64;
            let mut buf = [0u8; 65536];
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) => { let _ = tx.send(Err((format!("Binary read at {pos}: {e}"), String::new()))); break; }
                };
                for &b in &buf[..n] {
                    if !runs[0].push(printable(b), pos, &tx) { return; }
                    if let Some(a) = prev {
                        let j = if (pos-1) % 2 == 0 { 1 } else { 3 };
                        if !runs[j].push(if b == 0 { printable(a) } else { None }, pos-1, &tx) { return; }
                        if !runs[j+1].push(if a == 0 { printable(b) } else { None }, pos-1, &tx) { return; }
                    }
                    prev = Some(b);
                    pos += 1;
                }
            }
            for run in &mut runs { if !run.emit(&tx) { return; } }
        });
        Ok(Self { rx })
    }
}

/// Archive members are individually staged under an examiner-owned temporary
/// directory, never extracted using archive paths. Every member has independent
/// parser state and a unique index/path locator. Resource limits are explicit.
struct ArchiveRecordStream {
    rx: std::sync::mpsc::Receiver<RecordResult>,
}
impl RecordStream for ArchiveRecordStream {
    fn next_record(&mut self) -> Option<RecordResult> { self.rx.recv().ok() }
}
const MAX_ARCHIVE_DEPTH: usize = 4;
const MAX_ARCHIVE_MEMBERS: usize = 100_000;
const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024 * 1024;

fn archive_member_records(
    reader: &mut impl Read, member: &str, basename: &str, depth: usize,
    remaining: &mut u64, tx: &std::sync::mpsc::SyncSender<RecordResult>,
) -> Result<bool> {
    let dir = tempfile::tempdir()?;
    // Only the sanitized basename is used on disk; full original member path
    // is preserved in the record and never interpreted as an extraction path.
    let safe: String = basename.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c,'.'|'_'|'-') { c } else { '_' }).take(180).collect();
    let safe = if safe.is_empty() || safe == "." || safe == ".." { "member".to_string() } else { format!("evidence_{safe}") };
    let path = dir.path().join(safe);
    let mut out = File::create(&path)?;
    let bytes = std::io::copy(&mut reader.take(remaining.saturating_add(1)), &mut out)?;
    drop(out);
    anyhow::ensure!(bytes <= *remaining, "archive decompressed byte budget exceeded");
    *remaining -= bytes;
    let mut format = detect_format(&path)?;
    if format == UniversalFormat::Excel { format = UniversalFormat::BinaryStrings; }
    let mut stream = open_record_stream_depth(&path, format, depth + 1)?;
    let mut record = 0u64;
    while let Some(item) = stream.next_record() {
        record += 1;
        let item = match item {
            Ok((mut fields, raw)) => {
                let locator = match fields.remove("archive_member") {
                    Some(inner) => format!("{member}!{inner}"),
                    None => member.to_string(),
                };
                fields.insert("archive_member".into(), locator);
                fields.entry("source_record_num".into()).or_insert_with(|| record.to_string());
                Ok((fields, raw))
            }
            Err((error, raw)) => Err((format!("Archive member {member}, record {record}: {error}"), raw)),
        };
        if tx.send(item).is_err() { return Ok(false); }
    }
    Ok(true)
}

impl ArchiveRecordStream {
    fn new(path: &Path, depth: usize) -> Result<Self> {
        anyhow::ensure!(depth < MAX_ARCHIVE_DEPTH, "nested archive depth limit reached");
        let path = path.to_path_buf();
        let (tx, rx) = std::sync::mpsc::sync_channel(256);
        std::thread::spawn(move || {
            let result = (|| -> Result<()> {
                let mut remaining = MAX_ARCHIVE_BYTES;
                if compression_and_inner_name(&path).0 == CompressionKind::Zip {
                    let mut archive = zip::ZipArchive::new(File::open(&path)?)?;
                    for i in 0..archive.len() {
                        anyhow::ensure!(i < MAX_ARCHIVE_MEMBERS, "ZIP member count limit reached");
                        let mut entry = archive.by_index(i)?;
                        if entry.is_dir() { continue; }
                        let name = entry.name().to_string();
                        let member = format!("[{i}]{name}");
                        if entry.unix_mode().is_some_and(|mode| mode & 0o170000 == 0o120000) {
                            if tx.send(Err((format!("Archive member {member}: symlink not followed"), String::new()))).is_err() { return Ok(()); }
                            continue;
                        }
                        let base = name.rsplit(['/', '\\']).next().unwrap_or("member");
                        match archive_member_records(&mut entry, &member, base, depth, &mut remaining, &tx) {
                            Ok(true) => {}, Ok(false) => return Ok(()),
                            Err(e) => if tx.send(Err((format!("Archive member {member}: {e:#}"), String::new()))).is_err() { return Ok(()); },
                        }
                    }
                } else {
                    let reader = open_path_decompressed_reader(&path)?;
                    let mut archive = tar::Archive::new(reader);
                    for (i, item) in archive.entries()?.enumerate() {
                        anyhow::ensure!(i < MAX_ARCHIVE_MEMBERS, "TAR member count limit reached");
                        let mut entry = item?;
                        let name = entry.path()?.to_string_lossy().into_owned();
                        let member = format!("[{i}]{name}");
                        if entry.header().entry_type().is_dir() { continue; }
                        if !entry.header().entry_type().is_file() {
                            if tx.send(Err((format!("Archive member {member}: non-regular entry not followed"), String::new()))).is_err() { return Ok(()); }
                            continue;
                        }
                        let base = name.rsplit(['/', '\\']).next().unwrap_or("member");
                        match archive_member_records(&mut entry, &member, base, depth, &mut remaining, &tx) {
                            Ok(true) => {}, Ok(false) => return Ok(()),
                            Err(e) => if tx.send(Err((format!("Archive member {member}: {e:#}"), String::new()))).is_err() { return Ok(()); },
                        }
                    }
                }
                Ok(())
            })();
            if let Err(e) = result { let _ = tx.send(Err((format!("Archive coverage incomplete: {e:#}"), String::new()))); }
        });
        Ok(Self { rx })
    }
}

fn open_record_stream(
    source_path: &Path,
    format: UniversalFormat,
) -> Result<Box<dyn RecordStream>> {
    open_record_stream_depth(source_path, format, 0)
}

fn open_record_stream_depth(source_path: &Path, format: UniversalFormat, depth: usize) -> Result<Box<dyn RecordStream>> {
    if format != UniversalFormat::Excel && (compression_and_inner_name(source_path).0 == CompressionKind::Zip || is_tar_container(source_path)) {
        return Ok(Box::new(ArchiveRecordStream::new(source_path, depth)?));
    }
    if format == UniversalFormat::BinaryStrings {
        return Ok(Box::new(BinaryStringStream::new(source_path)?));
    }
    if matches!(format, UniversalFormat::LinuxLogin | UniversalFormat::LinuxLastlog | UniversalFormat::SystemdJournal | UniversalFormat::SqliteArtifact) {
        return Ok(Box::new(linux_artifacts::ArtifactStream::new(source_path, format)?));
    }
    // Archive member CSV/TSV retains original text/record provenance. Top-level
    // tabular imports continue using the structured CSV/Excel importers.
    if matches!(format, UniversalFormat::CompressedCsv | UniversalFormat::CompressedTsv) {
        return Ok(Box::new(LineRecordStream::new(open_path_decompressed_reader(source_path)?, format, source_path)));
    }
    match format {
        UniversalFormat::CompressedJsonLines | UniversalFormat::CompressedSyslog => {
            let reader = open_path_decompressed_reader(source_path)?;
            Ok(Box::new(LineRecordStream::new(reader, format, source_path)))
        }
        UniversalFormat::JsonLines | UniversalFormat::Syslog => {
            let file = File::open(source_path)?;
            Ok(Box::new(LineRecordStream::new(file, format, source_path)))
        }
        UniversalFormat::Evtx => Ok(Box::new(EvtxRecordStream::new(source_path)?)),
        UniversalFormat::Json | UniversalFormat::CompressedJson => {
            let compressed = format == UniversalFormat::CompressedJson;
            let open_reader = || -> Result<Box<dyn Read>> {
                if compressed {
                    open_path_decompressed_reader(source_path)
                } else {
                    Ok(Box::new(File::open(source_path)?))
                }
            };
            let mut reader = BufReader::with_capacity(256 * 1024, open_reader()?);
            skip_utf8_bom(&mut reader);
            let root_val: Value = match serde_json::from_reader(reader) {
                Ok(val) => val,
                Err(_) => {
                    // Very common in practice: a `.json` export that is really JSON-lines
                    // (one object per line). Fall back instead of failing the whole import;
                    // genuinely malformed lines are still recorded in `_parse_failures`.
                    let line_format = if compressed {
                        UniversalFormat::CompressedJsonLines
                    } else {
                        UniversalFormat::JsonLines
                    };
                    return Ok(Box::new(LineRecordStream::new(
                        open_reader()?,
                        line_format,
                        source_path,
                    )));
                }
            };
            let items: Vec<Value> = match root_val {
                Value::Array(arr) => arr,
                Value::Object(mut map) => {
                    let candidate_keys = [
                        "value", "records", "events", "data", "items", "logs",
                        "logentries", "entries", "rows", "results", "hits", "messages",
                    ];
                    let mut found_key: Option<(String, Option<String>)> = None;
                    for (k, v) in &map {
                        let lk = k.to_ascii_lowercase();
                        if candidate_keys.contains(&lk.as_str()) {
                            if v.is_array() {
                                found_key = Some((k.clone(), None));
                                break;
                            } else if let Value::Object(submap) = v {
                                if let Some((sk, _)) = submap.iter().find(|(_, sv)| sv.is_array()) {
                                    found_key = Some((k.clone(), Some(sk.clone())));
                                    break;
                                }
                            }
                        }
                    }

                    if found_key.is_none() {
                        found_key = map
                            .iter()
                            .find(|(_, v)| {
                                v.as_array()
                                    .is_some_and(|arr| arr.iter().any(|item| item.is_object()))
                            })
                            .map(|(k, _)| (k.clone(), None));
                    }

                    // Move (not clone) the record array out of the document: these exports
                    // can be hundreds of MB.
                    let taken = match found_key {
                        Some((k, None)) => map.remove(&k),
                        Some((k, Some(sk))) => map
                            .get_mut(&k)
                            .and_then(|v| v.as_object_mut())
                            .and_then(|sub| sub.remove(&sk)),
                        None => None,
                    };
                    match taken {
                        Some(Value::Array(arr)) => arr,
                        _ => vec![Value::Object(map)],
                    }
                }
                other => vec![other],
            };
            Ok(Box::new(JsonArrayRecordStream {
                elements: Box::new(items.into_iter()),
            }))
        }
        _ => {
            let file = File::open(source_path)?;
            Ok(Box::new(LineRecordStream::new(file, format, source_path)))
        }
    }
}

fn sample_records(
    source_path: &Path,
    format: UniversalFormat,
) -> Result<(Vec<String>, Vec<HashMap<String, String>>)> {
    let mut columns_set = HashSet::new();
    // Rows are not retained (callers only need the column set); keeping 10k flattened
    // records alive here would just waste memory during import.
    let sample_rows = Vec::new();
    let mut stream = open_record_stream(source_path, format)?;

    let mut count = 0;
    while let Some(res) = stream.next_record() {
        if let Ok((fields, _)) = res {
            for k in fields.keys() {
                if !columns_set.contains(k) {
                    columns_set.insert(k.clone());
                }
            }
            count += 1;
            if count >= INITIAL_SCHEMA_SAMPLE_SIZE {
                break;
            }
        }
    }

    let mut sorted_cols: Vec<String> = columns_set.into_iter().collect();
    sorted_cols.sort();
    Ok((sorted_cols, sample_rows))
}

#[derive(Debug, Clone)]
struct LogStreamContext {
    source_name: String,
    source_path_lower: String,
    default_offset_secs: Option<i32>,
    host_timezone: Option<chrono_tz::Tz>,
    pending_bash_epoch: Option<i64>,
    last_seen_timestamp: Option<String>,
    fallback_year: i32,
}

impl LogStreamContext {
    fn for_path(path: &Path) -> Self {
        let (_, inner_name) = compression_and_inner_name(path);
        let source_path_lower = path.to_string_lossy().to_ascii_lowercase();
        let fallback_year = infer_fallback_year(path, &inner_name);
        let host_timezone = infer_host_timezone(path);
        let default_offset_secs = None;
        Self {
            source_name: inner_name,
            source_path_lower,
            default_offset_secs,
            host_timezone,
            pending_bash_epoch: None,
            last_seen_timestamp: None,
            fallback_year,
        }
    }
}

fn infer_fallback_year(_path: &Path, inner_name: &str) -> i32 {
    // A rotated filename is contextual evidence, not proof of the event year.
    // Never use the acquisition/host clock or copied file modification time.
    for seg in inner_name.split(|c: char| !c.is_ascii_digit()) {
        if seg.len() == 8 {
            if let Ok(date) = chrono::NaiveDate::parse_from_str(seg, "%Y%m%d") {
                return date.year();
            }
        }
    }
    0
}

fn infer_host_timezone(source_path: &Path) -> Option<chrono_tz::Tz> {
    // Restrict inference to the host's nearest identifiable var/log tree, never
    // use the examiner's /etc/localtime when analyzing detached evidence.
    for dir in source_path.ancestors().skip(1) {
        if dir.file_name().and_then(|n| n.to_str()) != Some("log") { continue; }
        let Some(var) = dir.parent() else { continue; };
        if var.file_name().and_then(|n| n.to_str()) != Some("var") { continue; }
        let Some(root) = var.parent() else { continue; };
        if root.parent().is_none() { return None; }
        let etc = root.join("etc");
        let localtime = etc.join("localtime");
        if let Ok(target) = std::fs::read_link(&localtime) {
            let tstr = target.to_string_lossy();
            if let Some((_, name)) = tstr.split_once("zoneinfo/") {
                if let Ok(tz) = name.parse::<chrono_tz::Tz>() { return Some(tz); }
            }
        }
        for name in ["timezone", "sysconfig/clock"] {
            let path = etc.join(name);
            if let Ok(meta) = std::fs::symlink_metadata(&path) {
                if !meta.file_type().is_file() || meta.len() > 16384 { continue; }
                if let Ok(contents) = std::fs::read_to_string(&path) {
                    for line in contents.lines() {
                        let value = line.trim();
                        let value = value.strip_prefix("TIMEZONE=").unwrap_or(value).trim_matches('"').trim_matches('\'');
                        if let Ok(tz) = value.parse::<chrono_tz::Tz>() { return Some(tz); }
                    }
                }
            }
        }
        return None;
    }
    None
}

enum LocalStampOutcome {
    Resolved { utc: String, status: &'static str },
    AmbiguousDst([String; 2]),
    NonexistentDst,
    UnresolvedLocal,
}

fn resolve_local_stamp_detailed(
    naive: NaiveDateTime,
    ctx: &LogStreamContext,
    explicit_offset: Option<i32>,
) -> LocalStampOutcome {
    if let Some(secs) = explicit_offset {
        return match FixedOffset::east_opt(secs).and_then(|o| o.from_local_datetime(&naive).single()) {
            Some(dt) => LocalStampOutcome::Resolved {
                utc: dt.with_timezone(&Utc).to_rfc3339(),
                status: "explicit_offset",
            },
            None => LocalStampOutcome::UnresolvedLocal,
        };
    }
    if let Some(tz) = ctx.host_timezone {
        return match tz.from_local_datetime(&naive) {
            chrono::LocalResult::Single(dt) => LocalStampOutcome::Resolved {
                utc: dt.with_timezone(&Utc).to_rfc3339(),
                status: "host_zone_resolved",
            },
            chrono::LocalResult::Ambiguous(a, b) => LocalStampOutcome::AmbiguousDst([
                a.with_timezone(&Utc).to_rfc3339(),
                b.with_timezone(&Utc).to_rfc3339(),
            ]),
            chrono::LocalResult::None => LocalStampOutcome::NonexistentDst,
        };
    }
    if let Some(secs) = ctx.default_offset_secs {
        return match FixedOffset::east_opt(secs).and_then(|o| o.from_local_datetime(&naive).single()) {
            Some(dt) => LocalStampOutcome::Resolved {
                utc: dt.with_timezone(&Utc).to_rfc3339(),
                status: "host_zone_resolved",
            },
            None => LocalStampOutcome::UnresolvedLocal,
        };
    }
    LocalStampOutcome::UnresolvedLocal
}

fn apply_local_stamp_fields(
    fields: &mut HashMap<String, String>,
    outcome: LocalStampOutcome,
) {
    match outcome {
        LocalStampOutcome::Resolved { utc, status } => {
            fields.insert("timestamp".into(), utc);
            fields.insert("stamp_status".into(), status.into());
        }
        LocalStampOutcome::AmbiguousDst(cands) => {
            fields.insert("stamp_status".into(), "ambiguous_dst".into());
            if let Ok(json) = serde_json::to_string(&cands) {
                fields.insert("ambiguous_utc_candidates".into(), json);
            }
        }
        LocalStampOutcome::NonexistentDst => {
            fields.insert("stamp_status".into(), "nonexistent_dst".into());
        }
        LocalStampOutcome::UnresolvedLocal => {
            fields.insert("stamp_status".into(), "unresolved_local".into());
        }
    }
}

fn decode_hex_proctitle(hex: &str) -> Option<String> {
    let clean = hex.trim().trim_matches('"');
    if clean.len() < 4 || clean.len() % 2 != 0 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[i..i + 2], 16).ok()?;
        out.push(if byte == 0 { b' ' } else { byte });
    }
    let decoded = String::from_utf8_lossy(&out).trim().to_string();
    if decoded.chars().all(|c| !c.is_control() || c == ' ') && !decoded.is_empty() {
        Some(decoded)
    } else {
        None
    }
}

fn parse_auditd_line(line: &str, fields: &mut HashMap<String, String>) -> bool {
    let Some(audit_pos) = line.find("msg=audit(") else {
        return false;
    };
    let after = &line[audit_pos + "msg=audit(".len()..];
    let Some(close_pos) = after.find(')') else {
        return false;
    };
    let inside = &after[..close_pos];
    let epoch_part = inside.split(':').next().unwrap_or("");
    let (secs, millis) = if let Some((s, ms)) = epoch_part.split_once('.') {
        let s_val = s.parse::<i64>().unwrap_or(0);
        let ms_str = &ms[..ms.len().min(3)];
        let ms_val = match ms_str.len() {
            0 => 0,
            1 => ms_str.parse::<i64>().unwrap_or(0) * 100,
            2 => ms_str.parse::<i64>().unwrap_or(0) * 10,
            _ => ms_str.parse::<i64>().unwrap_or(0),
        };
        (s_val, ms_val)
    } else {
        (epoch_part.parse::<i64>().unwrap_or(0), 0)
    };
    if secs > 0 {
        if let Some(dt) = Utc.timestamp_millis_opt(secs * 1000 + millis).single() {
            fields.insert("timestamp".to_string(), dt.to_rfc3339());
        }
    }
    if let Some(audit_id) = inside.split(':').nth(1) {
        fields.insert("audit_id".to_string(), audit_id.to_string());
    }

    let mut acct = None;
    let mut auid = None;
    let mut uid = None;
    let mut comm = None;
    let mut exe = None;
    let mut cmd_val = None;
    let mut proctitle = None;

    for tok in line.split_whitespace() {
        let Some((k, raw_v)) = tok.split_once('=') else {
            continue;
        };
        let v = raw_v.trim_matches('"').trim_matches('\'');
        if v.is_empty() || v == "?" || v == "(null)" {
            continue;
        }
        match k {
            "type" => {
                fields.insert("audit_type".to_string(), v.to_string());
            }
            "acct" => acct = Some(v.to_string()),
            "auid" => auid = Some(v.to_string()),
            "uid" => uid = Some(v.to_string()),
            "comm" => comm = Some(v.to_string()),
            "exe" => exe = Some(v.to_string()),
            "cmd" => cmd_val = Some(v.to_string()),
            "proctitle" => {
                proctitle = decode_hex_proctitle(v).or_else(|| Some(v.to_string()));
            }
            "addr" => {
                if v.parse::<std::net::IpAddr>().is_ok() {
                    fields.insert("ip".to_string(), v.to_string());
                }
            }
            "hostname" => {
                if v != "?" {
                    fields.insert("hostname".to_string(), v.to_string());
                }
            }
            "res" => {
                fields.insert("result".to_string(), v.to_string());
            }
            _ => {}
        }
    }

    if let Some(u) = acct.or(auid).or(uid) {
        fields.insert("user".to_string(), u);
    }
    if let Some(p) = comm.or_else(|| exe.clone()) {
        fields.insert("process".to_string(), p);
    }
    if let Some(c) = proctitle.or(cmd_val).or(exe) {
        fields.insert("command".to_string(), c);
    }
    fields.insert("message".to_string(), line.to_string());
    fields.insert("norm_platform".to_string(), "Linux".to_string());
    fields.insert("norm_log_source".to_string(), "auditd".to_string());
    true
}

fn parse_salt_minion_line(
    line: &str,
    ctx: &LogStreamContext,
    fields: &mut HashMap<String, String>,
) -> bool {
    // Format: `2026-11-30 14:22:01,123 [salt.minion][INFO    ][1234] Executing command ...`
    if line.len() < 24 {
        return false;
    }
    let bytes = line.as_bytes();
    if !(bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b' '
        && bytes[13] == b':'
        && bytes[16] == b':'
        && (bytes[19] == b',' || bytes[19] == b'.'))
    {
        return false;
    }
    let ts_end = line[19..]
        .find(' ')
        .map(|i| 19 + i)
        .unwrap_or(line.len());
    let rest = line[ts_end..].trim_start();
    if !rest.starts_with('[') {
        return false;
    }
    let ts_norm = line[..ts_end].replace(',', ".");
    let Ok(naive) = NaiveDateTime::parse_from_str(&ts_norm, "%Y-%m-%d %H:%M:%S%.f") else {
        return false;
    };
    fields.insert("original_stamp".into(), ts_norm);
    let outcome = resolve_local_stamp_detailed(naive, ctx, None);
    apply_local_stamp_fields(fields, outcome);

    let mut remainder = rest;
    let mut brackets = Vec::new();
    for _ in 0..3 {
        if let Some(r) = remainder.strip_prefix('[') {
            if let Some((inner, after)) = r.split_once(']') {
                brackets.push(inner.trim().to_string());
                remainder = after.trim_start();
                continue;
            }
        }
        break;
    }
    if let Some(module) = brackets.first() {
        fields.insert("process".to_string(), module.clone());
    }
    if let Some(level) = brackets.get(1) {
        fields.insert("level".to_string(), level.clone());
    }
    if let Some(pid) = brackets.get(2) {
        fields.insert("pid".to_string(), pid.clone());
    }
    fields.insert("message".to_string(), remainder.to_string());
    if remainder.contains("Executing command")
        || remainder.contains("cmd.run")
        || remainder.contains("cmd.script")
    {
        fields.insert("command".to_string(), remainder.to_string());
    }
    fields.insert("norm_platform".to_string(), "Linux".to_string());
    fields.insert("norm_log_source".to_string(), "salt-minion".to_string());
    true
}

fn parse_web_access_line(line: &str, fields: &mut HashMap<String, String>) -> bool {
    // Common/Combined: `<ip> <ident> <user> [30/Nov/2026:14:22:01 +0100] "GET /path HTTP/1.1" 200 1234 "..." "UA"`
    let Some((before_bracket, after_bracket)) = line.split_once('[') else {
        return false;
    };
    let Some((ts_inner, after_ts)) = after_bracket.split_once(']') else {
        return false;
    };
    let Ok(dt) = DateTime::parse_from_str(ts_inner.trim(), "%d/%b/%Y:%H:%M:%S %z") else {
        return false;
    };
    let prefix_parts: Vec<&str> = before_bracket.split_whitespace().collect();
    if prefix_parts.is_empty() {
        return false;
    }
    if prefix_parts[0].parse::<std::net::IpAddr>().is_ok() {
        fields.insert("ip".to_string(), prefix_parts[0].to_string());
    }
    if let Some(u) = prefix_parts.get(2) {
        if *u != "-" {
            fields.insert("user".to_string(), (*u).to_string());
        }
    }
    fields.insert("original_stamp".into(), ts_inner.trim().to_string());
    fields.insert("timestamp".to_string(), dt.with_timezone(&Utc).to_rfc3339());
    fields.insert("stamp_status".into(), "explicit_offset".into());

    let after_ts = after_ts.trim_start();
    if let Some(rest_quote) = after_ts.strip_prefix('"') {
        if let Some((req_line, tail)) = rest_quote.split_once('"') {
            let req_parts: Vec<&str> = req_line.split_whitespace().collect();
            if let Some(method) = req_parts.first() {
                fields.insert("method".to_string(), (*method).to_string());
            }
            if let Some(uri) = req_parts.get(1) {
                fields.insert("uri".to_string(), (*uri).to_string());
                fields.insert(
                    "command".to_string(),
                    format!("{} {}", req_parts.first().copied().unwrap_or(""), uri).trim().to_string(),
                );
            }
            if let Some(status) = tail.split_whitespace().next() {
                if status.bytes().all(|b| b.is_ascii_digit()) {
                    fields.insert("status".to_string(), status.to_string());
                }
            }
            // Extract final quoted string as User-Agent if present
            if let Some(last_end) = tail.rfind('"') {
                if let Some(prev_start) = tail[..last_end].rfind('"') {
                    let ua = &tail[prev_start + 1..last_end];
                    if !ua.is_empty() && ua != "-" {
                        fields.insert("user_agent".to_string(), ua.to_string());
                    }
                }
            }
        }
    }
    fields.insert("message".to_string(), line.to_string());
    fields.insert("norm_platform".to_string(), "Web".to_string());
    fields.insert("norm_log_source".to_string(), "web-access".to_string());
    true
}

fn try_parse_leading_iso_or_split_timestamp<'a>(
    line: &'a str,
    ctx: &LogStreamContext,
) -> Option<(Option<String>, String, Option<i32>, &'a str)> {
    // Matches `YYYY-MM-DD[T ]HH:MM:SS(.fff)?(Z|[+-]HH:?MM| UTC| GMT)?` and `YYYY/MM/DD ...`
    // before splitting on whitespace, preventing `HH:MM:SS` from leaking into hostname/user columns.
    let bytes = line.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let sep_ok = (bytes[4] == b'-' && bytes[7] == b'-') || (bytes[4] == b'/' && bytes[7] == b'/');
    let is_date = bytes[0..4].iter().all(|b| b.is_ascii_digit())
        && sep_ok
        && bytes[5..7].iter().all(|b| b.is_ascii_digit())
        && bytes[8..10].iter().all(|b| b.is_ascii_digit())
        && (bytes[10] == b'T' || bytes[10] == b' ')
        && bytes[11..13].iter().all(|b| b.is_ascii_digit())
        && bytes[13] == b':'
        && bytes[14..16].iter().all(|b| b.is_ascii_digit())
        && bytes[16] == b':'
        && bytes[17..19].iter().all(|b| b.is_ascii_digit());
    if !is_date {
        return None;
    }

    let mut ts_end = 19;
    // Optional fractional seconds (`.` or `,`)
    if ts_end < bytes.len() && (bytes[ts_end] == b'.' || bytes[ts_end] == b',') {
        let frac_start = ts_end + 1;
        let mut f_end = frac_start;
        while f_end < bytes.len() && bytes[f_end].is_ascii_digit() {
            f_end += 1;
        }
        if f_end > frac_start {
            ts_end = f_end;
        }
    }
    let mut token_end = ts_end;
    // Optional `Z`, `[+-]HH:MM`, `[+-]HHMM`, or trailing ` UTC` / ` GMT` (e.g. PostgreSQL logs)
    let mut explicit_offset = None;
    let mut rfc_end = ts_end;
    if token_end < bytes.len() && (bytes[token_end] == b'Z' || bytes[token_end] == b'z') {
        token_end += 1;
        rfc_end = token_end;
        explicit_offset = Some(0);
    } else if token_end + 5 <= bytes.len() && (bytes[token_end] == b'+' || bytes[token_end] == b'-') {
        let sign = if bytes[token_end] == b'+' { 1 } else { -1 };
        let oh = std::str::from_utf8(&bytes[token_end + 1..token_end + 3])
            .ok()
            .and_then(|s| s.parse::<i32>().ok());
        let (om, adv) = if token_end + 6 <= bytes.len() && bytes[token_end + 3] == b':' {
            (
                std::str::from_utf8(&bytes[token_end + 4..token_end + 6])
                    .ok()
                    .and_then(|s| s.parse::<i32>().ok()),
                6,
            )
        } else {
            (
                std::str::from_utf8(&bytes[token_end + 3..token_end + 5])
                    .ok()
                    .and_then(|s| s.parse::<i32>().ok()),
                5,
            )
        };
        if let (Some(h), Some(m)) = (oh, om) {
            if h <= 23 && m <= 59 {
                explicit_offset = Some(sign * (h * 3600 + m * 60));
                token_end += adv;
                rfc_end = token_end;
            }
        }
    } else if token_end < bytes.len() && bytes[token_end] == b' ' {
        let rem = &line[token_end..];
        let trimmed_rem = rem.trim_start_matches(' ');
        if trimmed_rem.len() >= 3 {
            let zone_tok = &trimmed_rem[..3];
            if zone_tok.eq_ignore_ascii_case("UTC") || zone_tok.eq_ignore_ascii_case("GMT") {
                let after_zone = trimmed_rem.as_bytes().get(3).copied();
                if after_zone.is_none()
                    || after_zone.is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'[' | b',' | b';'))
                {
                    explicit_offset = Some(0);
                    token_end = line.len() - trimmed_rem.len() + 3;
                }
            }
        }
    }

    let original = line[..token_end].to_string();
    let rest = line[token_end..].trim_start();
    if rfc_end > ts_end || bytes[4] == b'-' {
        let rfc_raw = line[..rfc_end].replace(',', ".");
        let normalized_rfc = if rfc_raw.len() >= 11 && rfc_raw.as_bytes()[10] == b' ' {
            let mut s = rfc_raw;
            s.replace_range(10..11, "T");
            s
        } else {
            rfc_raw
        };
        if let Ok(dt) = DateTime::parse_from_rfc3339(&normalized_rfc) {
            return Some((
                Some(dt.with_timezone(&Utc).to_rfc3339()),
                original,
                Some(dt.offset().local_minus_utc()),
                rest,
            ));
        }
    }

    let mut ts_norm = line[..ts_end].replace(',', ".");
    if ts_norm.as_bytes()[4] == b'/' {
        ts_norm.replace_range(4..5, "-");
        ts_norm.replace_range(7..8, "-");
    }
    if ts_norm.len() >= 11 && ts_norm.as_bytes()[10] == b' ' {
        ts_norm.replace_range(10..11, "T");
    }
    let naive_str = &ts_norm[..ts_norm.len().min(29)];
    let naive = NaiveDateTime::parse_from_str(naive_str, "%Y-%m-%dT%H:%M:%S%.f")
        .or_else(|_| NaiveDateTime::parse_from_str(naive_str, "%Y-%m-%dT%H:%M:%S"))
        .ok()?;
    let outcome = resolve_local_stamp_detailed(naive, ctx, explicit_offset);
    let utc = match &outcome {
        LocalStampOutcome::Resolved { utc, .. } => Some(utc.clone()),
        _ => None,
    };
    let _ = outcome;
    Some((utc, original, explicit_offset, rest))
}

fn try_parse_leading_iso_or_split_outcome<'a>(
    line: &'a str,
    ctx: &LogStreamContext,
) -> Option<(LocalStampOutcome, String, &'a str)> {
    let (_, original, explicit_offset, rest) = try_parse_leading_iso_or_split_timestamp(line, ctx)?;
    if let Some(secs) = explicit_offset {
        if let Some(dt_utc) = parse_iso_explicit_with_offset(line, secs) {
            return Some((
                LocalStampOutcome::Resolved {
                    utc: dt_utc,
                    status: "explicit_offset",
                },
                original,
                rest,
            ));
        }
    }
    let ts_part = original
        .trim_end_matches(|c: char| !c.is_ascii_digit())
        .replace(',', ".");
    let mut ts_norm = ts_part;
    if ts_norm.len() >= 10 && ts_norm.as_bytes()[4] == b'/' {
        ts_norm.replace_range(4..5, "-");
        ts_norm.replace_range(7..8, "-");
    }
    if ts_norm.len() >= 11 && ts_norm.as_bytes()[10] == b' ' {
        ts_norm.replace_range(10..11, "T");
    }
    let naive_str = &ts_norm[..ts_norm.len().min(29)];
    let naive = NaiveDateTime::parse_from_str(naive_str, "%Y-%m-%dT%H:%M:%S%.f")
        .or_else(|_| NaiveDateTime::parse_from_str(naive_str, "%Y-%m-%dT%H:%M:%S"))
        .ok()?;
    Some((resolve_local_stamp_detailed(naive, ctx, explicit_offset), original, rest))
}

fn parse_iso_explicit_with_offset(line: &str, _secs: i32) -> Option<String> {
    let end = line.find(|c: char| c.is_ascii_whitespace() && c != ' ').unwrap_or(line.len());
    let candidate = &line[..end];
    if let Ok(dt) = DateTime::parse_from_rfc3339(&candidate.replace(',', ".")) {
        return Some(dt.with_timezone(&Utc).to_rfc3339());
    }
    None
}

fn parse_redis_line(
    line: &str,
    ctx: &LogStreamContext,
    fields: &mut HashMap<String, String>,
) -> bool {
    let Some((pid_str, after_colon)) = line.split_once(':') else {
        return false;
    };
    if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Some(after_sig) = after_colon.strip_prefix("signal-handler (") {
        if let Some((epoch_str, msg)) = after_sig.split_once(')') {
            if let Ok(sec) = epoch_str.trim().parse::<i64>() {
                if let Some(dt) = Utc.timestamp_opt(sec, 0).single() {
                    fields.insert("pid".into(), pid_str.into());
                    fields.insert("process".into(), "redis-server".into());
                    fields.insert("original_stamp".into(), epoch_str.trim().into());
                    fields.insert("timestamp".into(), dt.to_rfc3339());
                    fields.insert("stamp_status".into(), "recorded_epoch".into());
                    fields.insert("message".into(), msg.trim_start().into());
                    fields.insert("norm_platform".into(), "Linux".into());
                    fields.insert("norm_log_source".into(), "redis".into());
                    return true;
                }
            }
        }
        return false;
    }
    let mut parts = after_colon.split_whitespace();
    let Some(role) = parts.next() else { return false; };
    if !matches!(role, "M" | "S" | "C" | "X") {
        return false;
    }
    let (Some(day), Some(mon), Some(year), Some(hms)) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let stamp_text = format!("{day} {mon} {year} {hms}");
    let Ok(naive) = NaiveDateTime::parse_from_str(&stamp_text, "%d %b %Y %H:%M:%S%.f")
        .or_else(|_| NaiveDateTime::parse_from_str(&stamp_text, "%d %b %Y %H:%M:%S")) else {
        return false;
    };
    fields.insert("pid".into(), pid_str.into());
    fields.insert("process".into(), "redis-server".into());
    fields.insert("original_stamp".into(), stamp_text);
    let outcome = resolve_local_stamp_detailed(naive, ctx, None);
    apply_local_stamp_fields(fields, outcome);
    let msg: Vec<&str> = parts.collect();
    fields.insert("message".into(), msg.join(" "));
    fields.insert("norm_platform".into(), "Linux".into());
    fields.insert("norm_log_source".into(), "redis".into());
    true
}

fn is_log_level_token(tok: &str) -> bool {
    let clean = tok.trim_matches(|c| c == '[' || c == ']' || c == ':');
    matches!(
        clean.to_ascii_uppercase().as_str(),
        "INFO" | "WARN" | "WARNING" | "ERROR" | "ERR" | "DEBUG" | "TRACE" | "NOTE" | "FATAL" | "CRITICAL"
    )
}

fn extract_embedded_cloud_init_timestamp(line: &str) -> Option<String> {
    if let Some(pos) = line.find(" at ") {
        let candidate = line[pos + 4..].trim().trim_end_matches('.');
        if let Ok(dt) = DateTime::parse_from_rfc2822(candidate) {
            return Some(dt.with_timezone(&Utc).to_rfc3339());
        }
    }
    None
}

fn classify_benign_noise(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    // High-signal safety allowlist: never hide security-relevant lines.
    if lower.contains("sshd")
        || lower.contains("su: ")
        || lower.contains("useradd")
        || lower.contains("adduser")
        || lower.contains("usermod")
        || lower.contains("passwd")
        || lower.contains("crontab")
        || lower.contains("salt-minion")
        || lower.contains("salt-call")
        || lower.contains("sentinelctl")
        || lower.contains("netfilter_cfg")
        || lower.contains("add_user")
        || lower.contains("user_login")
        || lower.contains("error")
        || lower.contains("failed")
        || lower.contains("fatal")
        || lower.contains("panic")
        || lower.contains("unauthorized")
        || lower.contains("segfault")
    {
        return None;
    }

    // `sudo` / `dzdo` is always kept UNLESS it is the automated `sudo: suprvisr` heartbeat.
    let is_suprvisr_sudo = lower.contains("sudo:") && lower.contains("suprvisr");
    if (lower.contains("sudo") || lower.contains("dzdo")) && !is_suprvisr_sudo {
        return None;
    }

    if lower.contains("completed ") && lower.contains(" remaining") {
        return Some("progress:aws-s3-cp".to_string());
    }
    if is_suprvisr_sudo || lower.contains("supervisord") || lower.contains("sqswatcher") {
        return Some("heartbeat:supervisord".to_string());
    }
    if (lower.contains("systemd:") || lower.contains("systemd-logind"))
        && (lower.contains("started session ")
            || lower.contains("created slice ")
            || lower.contains("removed slice ")
            || lower.contains("starting session ")
            || lower.contains("stopping session ")
            || lower.contains("starting user slice")
            || lower.contains("session-c"))
    {
        return Some("session:systemd".to_string());
    }
    if (lower.contains("cron[") || lower.contains("crond["))
        && (lower.contains("(root) cmd")
            || lower.contains(") cmd (")
            || lower.contains("pam_unix(cron:session)"))
    {
        return Some("heartbeat:cron".to_string());
    }
    None
}

fn parse_syslog_line_with_ctx(
    line: &str,
    ctx: &mut LogStreamContext,
    fields: &mut HashMap<String, String>,
) -> bool {
    fields.insert("raw_line".to_string(), line.to_string());

    // 1. `.bash_history` `#<epoch>` and `.zsh_history` `: <epoch>:<elapsed>;<cmd>`
    if ctx.source_name.contains("bash_history") || ctx.source_name.contains("zsh_history") {
        let is_zsh = ctx.source_name.contains("zsh_history");
        if is_zsh {
            if let Some(after_colon) = line.strip_prefix(':') {
                if let Some((meta, cmd)) = after_colon.split_once(';') {
                    if let Some((ep_raw, _elapsed)) = meta.trim().split_once(':') {
                        let ep_str = ep_raw.trim();
                        if (9..=13).contains(&ep_str.len()) && ep_str.bytes().all(|b| b.is_ascii_digit()) {
                            if let Ok(val) = ep_str.parse::<i64>() {
                                let ep = if ep_str.len() == 13 { val / 1000 } else { val };
                                if let Some(dt) = Utc.timestamp_opt(ep, 0).single() {
                                    let ts = dt.to_rfc3339();
                                    fields.insert("original_stamp".into(), ep_str.to_string());
                                    fields.insert("timestamp".into(), ts.clone());
                                    fields.insert("stamp_status".into(), "recorded_epoch".into());
                                    ctx.last_seen_timestamp = Some(ts);
                                }
                                fields.insert("command".into(), cmd.to_string());
                                fields.insert("message".into(), cmd.to_string());
                                if let Some(first_tok) = cmd.split_whitespace().next() {
                                    fields.insert("process".into(), first_tok.to_string());
                                }
                                if ctx.source_path_lower.contains("/root/") || ctx.source_path_lower.contains("\\root\\") {
                                    fields.insert("user".into(), "root".to_string());
                                }
                                fields.insert("norm_platform".into(), "Linux".into());
                                fields.insert("norm_log_source".into(), "zsh_history".into());
                                return true;
                            }
                        }
                    }
                }
            }
        }
        if let Some(after_hash) = line.strip_prefix('#') {
            let trimmed_digits = after_hash.trim();
            if (9..=13).contains(&trimmed_digits.len())
                && trimmed_digits.bytes().all(|b| b.is_ascii_digit())
            {
                if let Ok(val) = trimmed_digits.parse::<i64>() {
                    ctx.pending_bash_epoch = Some(if trimmed_digits.len() == 13 {
                        val / 1000
                    } else {
                        val
                    });
                    return false;
                }
            }
        }
        if let Some(ep) = ctx.pending_bash_epoch.take() {
            if let Some(dt) = Utc.timestamp_opt(ep, 0).single() {
                let ts = dt.to_rfc3339();
                fields.insert("original_stamp".to_string(), ep.to_string());
                fields.insert("timestamp".to_string(), ts.clone());
                fields.insert("stamp_status".to_string(), "recorded_epoch".to_string());
                ctx.last_seen_timestamp = Some(ts);
            }
        }
        fields.insert("command".to_string(), line.to_string());
        fields.insert("message".to_string(), line.to_string());
        if let Some(first_tok) = line.split_whitespace().next() {
            fields.insert("process".to_string(), first_tok.to_string());
        }
        if ctx.source_path_lower.contains("/root/") || ctx.source_path_lower.contains("\\root\\") {
            fields.insert("user".to_string(), "root".to_string());
        }
        fields.insert("norm_platform".to_string(), "Linux".to_string());
        fields.insert("norm_log_source".to_string(), if is_zsh { "zsh_history" } else { "bash_history" }.to_string());
        return true;
    }

    // 2. auditd (`msg=audit(<epoch>.<ms>:<id>)`)
    if line.contains("msg=audit(") && parse_auditd_line(line, fields) {
        if let Some(ts) = fields.get("timestamp") {
            ctx.last_seen_timestamp = Some(ts.clone());
        }
        return true;
    }

    // 3. Salt minion (`YYYY-MM-DD HH:MM:SS,ms [module][LEVEL][PID] msg`)
    if parse_salt_minion_line(line, ctx, fields) {
        if let Some(ts) = fields.get("timestamp") {
            ctx.last_seen_timestamp = Some(ts.clone());
        }
        return true;
    }

    // A leading bracketed timestamp can belong to a non-HTTP log (e.g. ModSecurity or Apache error.log).
    // Its explicit offset or local timestamp is independent of request or client-IP parsing.
    if let Some((original, rest)) = line.trim_start().strip_prefix('[')
        .and_then(|value| value.split_once(']'))
    {
        let inner = original.trim();
        if let Ok(dt) = DateTime::parse_from_str(inner, "%d/%b/%Y:%H:%M:%S %z")
            .or_else(|_| DateTime::parse_from_str(inner, "%d/%b/%Y:%H:%M:%S%.f %z"))
        {
            let utc = dt.with_timezone(&Utc).to_rfc3339();
            fields.insert("original_stamp".into(), inner.to_string());
            fields.insert("timestamp".into(), utc.clone());
            fields.insert("stamp_status".into(), "explicit_offset".into());
            fields.insert("message".into(), line.to_string());
            ctx.last_seen_timestamp = Some(utc);
            return true;
        }
        if let Ok(naive) = NaiveDateTime::parse_from_str(inner, "%a %b %e %H:%M:%S%.f %Y")
            .or_else(|_| NaiveDateTime::parse_from_str(inner, "%a %b %e %H:%M:%S %Y"))
        {
            fields.insert("original_stamp".into(), inner.to_string());
            let outcome = resolve_local_stamp_detailed(naive, ctx, None);
            apply_local_stamp_fields(fields, outcome);
            if let Some(ts) = fields.get("timestamp") {
                ctx.last_seen_timestamp = Some(ts.clone());
            }
            fields.insert("message".into(), rest.trim_start().to_string());
            fields.insert("norm_platform".into(), "Linux".into());
            return true;
        }
    }

    // 4. Web server access logs (nginx / apache / tomcat)
    if parse_web_access_line(line, fields) {
        if let Some(ts) = fields.get("timestamp") {
            ctx.last_seen_timestamp = Some(ts.clone());
        }
        return true;
    }

    // 4b. Redis logs (`<pid>:<M|S|C|X> DD Mon YYYY HH:MM:SS.mmm ...` or `signal-handler (<epoch>)`)
    if parse_redis_line(line, ctx, fields) {
        if let Some(ts) = fields.get("timestamp") {
            ctx.last_seen_timestamp = Some(ts.clone());
        }
        return true;
    }

    // 5. ISO-8601 or split `YYYY-MM-DD HH:MM:SS` (`messages`, `amazon-ssm-agent`, `mysqld`, `errors.log`)
    if let Some((outcome, original, rest)) = try_parse_leading_iso_or_split_outcome(line, ctx) {
        fields.insert("original_stamp".into(), original);
        apply_local_stamp_fields(fields, outcome);
        if let Some(ts) = fields.get("timestamp") {
            ctx.last_seen_timestamp = Some(ts.clone());
        }

        // Zabbix application logs do not have a syslog host/process prefix.
        // "check 'vfs.file.contents[...]' is not supported" is the message.
        if ctx.source_name.to_ascii_lowercase().contains("zabbix") {
            fields.insert("message".into(), rest.to_string());
            fields.insert("norm_log_source".into(), "zabbix".into());
            return true;
        }

        let mut tokens = rest.split_whitespace();
        let first = tokens.next();
        if let Some(tok) = first {
            if is_log_level_token(tok) {
                fields.insert("level".to_string(), tok.to_string());
                fields.insert("message".to_string(), rest.to_string());
            } else if tok.bytes().all(|b| b.is_ascii_digit()) {
                // e.g. mysqld thread id followed by [Note]
                fields.insert("pid".to_string(), tok.to_string());
                fields.insert("message".to_string(), rest.to_string());
            } else {
                let remainder: Vec<&str> = tokens.collect();
                if remainder.is_empty() {
                    fields.insert("message".to_string(), rest.to_string());
                } else {
                    // Only treat `tok` as hostname for syslog-style `host proc: msg` lines
                    let proc_cand = remainder[0];
                    if proc_cand.ends_with(':') || proc_cand.contains('[') {
                        fields.insert("hostname".to_string(), tok.to_string());
                        fields.insert(
                            "process".to_string(),
                            proc_cand
                                .trim_end_matches(':')
                                .split('[')
                                .next()
                                .unwrap_or(proc_cand)
                                .to_string(),
                        );
                        fields.insert("message".to_string(), remainder[1..].join(" "));
                    } else {
                        fields.insert("message".to_string(), rest.to_string());
                    }
                }
            }
        } else {
            fields.insert("message".to_string(), rest.to_string());
        }
        return true;
    }

    // 6. RFC3164 Syslog (`Mon DD HH:MM:SS host proc[pid]: msg`)
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() >= 4 {
        let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        if months.contains(&parts[0]) && parts[2].contains(':') {
            fields.insert("original_stamp".into(), format!("{} {} {}", parts[0], parts[1], parts[2]));
            // RFC3164 lacks a year. A rotated filename only suggests a year;
            // it can span a year boundary. Preserve the hint without asserting UTC.
            if ctx.fallback_year != 0 {
                fields.insert("year_hint".into(), ctx.fallback_year.to_string());
            }
            fields.insert("stamp_status".into(), "unresolved_year".into());
            fields.insert("hostname".to_string(), parts[3].to_string());
            if let Some(proc_tok) = parts.get(4) {
                fields.insert(
                    "process".to_string(),
                    proc_tok
                        .trim_end_matches(':')
                        .split('[')
                        .next()
                        .unwrap_or(proc_tok)
                        .to_string(),
                );
                let msg = parts[5..].join(" ");
                fields.insert("message".to_string(), msg);
            } else {
                fields.insert("message".to_string(), parts[4..].join(" "));
            }
            return true;
        }
    }

    // 7. Untimestamped lines (e.g. `cloud-init-output.log`): carry forward last seen date header.
    if let Some(embedded_ts) = extract_embedded_cloud_init_timestamp(line) {
        ctx.last_seen_timestamp = Some(embedded_ts.clone());
        fields.insert("timestamp".to_string(), embedded_ts);
    } else if ctx.source_name.contains("cloud-init") {
        if let Some(ref carried) = ctx.last_seen_timestamp {
            fields.insert("previous_stamp_hint".into(), carried.clone());
            fields.insert("stamp_status".into(), "continuation_undated".into());
        }
    }
    fields.insert("message".to_string(), line.to_string());
    true
}

#[allow(dead_code)]
fn parse_syslog_line(line: &str, fields: &mut HashMap<String, String>) {
    let mut ctx = LogStreamContext {
        source_name: String::new(),
        source_path_lower: String::new(),
        default_offset_secs: None,
        host_timezone: None,
        pending_bash_epoch: None,
        last_seen_timestamp: None,
        fallback_year: Utc::now().year(),
    };
    let _ = parse_syslog_line_with_ctx(line, &mut ctx, fields);
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LogAnalyticsSummary {
    pub total_records: i64,
    pub parse_failures: i64,
    pub min_time: Option<String>,
    pub max_time: Option<String>,
    pub total_request_charge_ru: Option<f64>,
    pub max_request_charge_ru: Option<f64>,
    pub total_duration_ms: Option<f64>,
    pub max_duration_ms: Option<f64>,
    pub top_ips: Vec<(String, i64)>,
    pub top_operations: Vec<(String, i64)>,
    pub status_codes: Vec<(String, i64)>,
    pub hourly_distribution: Vec<(String, i64)>,
    pub top_users: Vec<(String, i64)>,
}

pub fn compute_log_analytics_summary(conn: &Connection) -> Result<LogAnalyticsSummary> {
    let total_records: i64 = conn
        .query_row("SELECT COUNT(*) FROM rows", [], |r| r.get(0))
        .unwrap_or(0);

    let parse_failures: i64 = conn
        .query_row("SELECT COUNT(*) FROM _parse_failures", [], |r| r.get(0))
        .unwrap_or(0);

    let (min_time, max_time) = conn
        .query_row(
            "SELECT MIN(norm_time), MAX(norm_time) FROM rows WHERE norm_time IS NOT NULL AND norm_time != ''",
            [],
            |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?)),
        )
        .unwrap_or((None, None));

    let mut table_cols: Vec<String> = Vec::new();
    let mut pragma_stmt = conn.prepare("PRAGMA table_info(rows)")?;
    let rows = pragma_stmt.query_map([], |r| r.get::<_, String>(1))?;
    for c in rows.flatten() {
        table_cols.push(c.to_ascii_lowercase());
    }

    let mut total_ru = None;
    let mut max_ru = None;
    for col in &table_cols {
        if col.contains("requestcharge") || col == "ru" {
            let sql = format!("SELECT SUM(CAST(\"{col}\" AS REAL)), MAX(CAST(\"{col}\" AS REAL)) FROM rows WHERE \"{col}\" IS NOT NULL");
            if let Ok(res) = conn.query_row(&sql, [], |r| Ok((r.get::<_, Option<f64>>(0)?, r.get::<_, Option<f64>>(1)?))) {
                total_ru = res.0;
                max_ru = res.1;
                break;
            }
        }
    }

    let mut total_duration = None;
    let mut max_duration = None;
    for col in &table_cols {
        if col == "duration" || col.ends_with("_duration") {
            let sql = format!("SELECT SUM(CAST(\"{col}\" AS REAL)), MAX(CAST(\"{col}\" AS REAL)) FROM rows WHERE \"{col}\" IS NOT NULL");
            if let Ok(res) = conn.query_row(&sql, [], |r| Ok((r.get::<_, Option<f64>>(0)?, r.get::<_, Option<f64>>(1)?))) {
                total_duration = res.0;
                max_duration = res.1;
                break;
            }
        }
    }

    let mut top_ips = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT norm_ip, COUNT(*) FROM rows WHERE norm_ip IS NOT NULL AND norm_ip != '' GROUP BY norm_ip ORDER BY COUNT(*) DESC, norm_ip ASC LIMIT 20",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))) {
            for item in rows.flatten() {
                top_ips.push(item);
            }
        }
    }

    let mut top_operations = Vec::new();
    let op_col = table_cols.iter().find(|c| c.contains("operationname") || *c == "operation").cloned();
    let op_sql = if let Some(ref col) = op_col {
        format!("SELECT \"{col}\", COUNT(*) FROM rows WHERE \"{col}\" IS NOT NULL AND \"{col}\" != '' GROUP BY \"{col}\" ORDER BY COUNT(*) DESC LIMIT 20")
    } else {
        "SELECT norm_process, COUNT(*) FROM rows WHERE norm_process IS NOT NULL AND norm_process != '' GROUP BY norm_process ORDER BY COUNT(*) DESC LIMIT 20".to_string()
    };
    if let Ok(mut stmt) = conn.prepare(&op_sql) {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))) {
            for item in rows.flatten() {
                top_operations.push(item);
            }
        }
    }

    let mut status_codes = Vec::new();
    if let Some(sc_col) = table_cols.iter().find(|c| c.contains("statuscode") || *c == "status").cloned() {
        let sc_sql = format!("SELECT \"{sc_col}\", COUNT(*) FROM rows WHERE \"{sc_col}\" IS NOT NULL AND \"{sc_col}\" != '' GROUP BY \"{sc_col}\" ORDER BY COUNT(*) DESC LIMIT 20");
        if let Ok(mut stmt) = conn.prepare(&sc_sql) {
            if let Ok(rows) = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))) {
                for item in rows.flatten() {
                    status_codes.push(item);
                }
            }
        }
    }

    let mut hourly_distribution = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT substr(norm_time, 1, 13) AS hr, COUNT(*) FROM rows WHERE norm_time IS NOT NULL AND length(norm_time) >= 13 GROUP BY hr ORDER BY hr ASC LIMIT 100",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))) {
            for item in rows.flatten() {
                hourly_distribution.push(item);
            }
        }
    }

    let mut top_users = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT norm_user, COUNT(*) FROM rows WHERE norm_user IS NOT NULL AND norm_user != '' GROUP BY norm_user ORDER BY COUNT(*) DESC LIMIT 20",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))) {
            for item in rows.flatten() {
                top_users.push(item);
            }
        }
    }

    Ok(LogAnalyticsSummary {
        total_records,
        parse_failures,
        min_time,
        max_time,
        total_request_charge_ru: total_ru,
        max_request_charge_ru: max_ru,
        total_duration_ms: total_duration,
        max_duration_ms: max_duration,
        top_ips,
        top_operations,
        status_codes,
        hourly_distribution,
        top_users,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn parses_auditd_salt_bash_web_split_timestamp_and_noise() {
        // 1. auditd
        let mut ctx = LogStreamContext {
            source_name: "audit.log-20261201.xz".into(),
            source_path_lower: "/var/log/audit/audit.log-20261201.xz".into(),
            default_offset_secs: Some(3600),
            host_timezone: None,
            pending_bash_epoch: None,
            last_seen_timestamp: None,
            fallback_year: 2026,
        };
        let mut f = HashMap::new();
        assert!(parse_syslog_line_with_ctx(
            "type=NETFILTER_CFG msg=audit(1796077670.819:401): table=filter family=2 entries=1 op=register",
            &mut ctx,
            &mut f,
        ));
        assert_eq!(f.get("norm_log_source").map(String::as_str), Some("auditd"));
        assert_eq!(f.get("norm_platform").map(String::as_str), Some("Linux"));
        assert!(f.get("timestamp").unwrap().starts_with("2026-11-30T22:27:50.819"));

        // 2. salt-minion with +01:00 host timezone -> UTC
        let mut f_salt = HashMap::new();
        ctx.source_name = "minion-20261201.xz".into();
        assert!(parse_syslog_line_with_ctx(
            "2026-11-30 14:22:01,123 [salt.minion][INFO    ][1234] Executing command 'cmd.run'",
            &mut ctx,
            &mut f_salt,
        ));
        assert_eq!(f_salt.get("timestamp").map(String::as_str), Some("2026-11-30T13:22:01.123+00:00"));
        assert_eq!(f_salt.get("norm_log_source").map(String::as_str), Some("salt-minion"));
        assert!(f_salt.contains_key("command"));

        // 3. .bash_history #<epoch> pairing
        ctx.source_name = ".bash_history".into();
        ctx.source_path_lower = "/root/.bash_history".into();
        let mut f_ep = HashMap::new();
        assert!(!parse_syslog_line_with_ctx("#1796077670", &mut ctx, &mut f_ep));
        let mut f_cmd = HashMap::new();
        assert!(parse_syslog_line_with_ctx("useradd -m backdoor", &mut ctx, &mut f_cmd));
        assert_eq!(f_cmd.get("user").map(String::as_str), Some("root"));
        assert_eq!(f_cmd.get("command").map(String::as_str), Some("useradd -m backdoor"));
        assert_eq!(f_cmd.get("norm_log_source").map(String::as_str), Some("bash_history"));
        assert!(f_cmd.get("timestamp").unwrap().starts_with("2026-11-30T22:27:50"));

        // 4. Web access log
        ctx.source_name = "access.log".into();
        let mut f_web = HashMap::new();
        assert!(parse_syslog_line_with_ctx(
            "203.0.113.5 - - [30/Nov/2026:14:22:01 +0100] \"GET /../../etc/passwd HTTP/1.1\" 200 512 \"-\" \"curl/8.0\"",
            &mut ctx,
            &mut f_web,
        ));
        assert_eq!(f_web.get("ip").map(String::as_str), Some("203.0.113.5"));
        assert_eq!(f_web.get("timestamp").map(String::as_str), Some("2026-11-30T13:22:01+00:00"));
        assert_eq!(f_web.get("norm_platform").map(String::as_str), Some("Web"));

        // 5. Split timestamp (`amazon-ssm-agent` / `mysqld`) must NOT leak HH:MM:SS into hostname
        ctx.source_name = "amazon-ssm-agent.log".into();
        let mut f_ssm = HashMap::new();
        assert!(parse_syslog_line_with_ctx(
            "2026-11-30 14:22:01 INFO [ssm-agent-worker] Starting plugin",
            &mut ctx,
            &mut f_ssm,
        ));
        assert_eq!(f_ssm.get("timestamp").map(String::as_str), Some("2026-11-30T13:22:01+00:00"));
        assert!(!f_ssm.contains_key("hostname"), "HH:MM:SS or INFO must not become hostname");

        // 6. Benign noise vs security signal
        assert_eq!(
            classify_benign_noise("Dec  1 00:00:01 host sudo:   suprvisr : TTY=unknown ; PWD=/ ; USER=root ; COMMAND=/bin/true"),
            Some("heartbeat:supervisord".to_string())
        );
        assert_eq!(
            classify_benign_noise("Dec  1 00:00:02 host CRON[123]: (root) CMD (/usr/bin/check)"),
            Some("heartbeat:cron".to_string())
        );
        assert_eq!(
            classify_benign_noise("Completed 1.0 MiB/10.0 MiB (500 KiB/s) with 1 file(s) remaining"),
            Some("progress:aws-s3-cp".to_string())
        );
        assert_eq!(
            classify_benign_noise("Dec  1 00:00:03 host sshd[456]: Accepted publickey for root from 1.2.3.4"),
            None
        );
        assert_eq!(
            classify_benign_noise("Dec  1 00:00:04 host sudo:   alice : TTY=pts/0 ; COMMAND=/bin/bash"),
            None
        );
        assert_eq!(
            classify_benign_noise("Dec  1 00:00:05 host CRON[789]: ERROR failed to open"),
            None
        );
    }

    #[test]
    fn streams_bz2_gz_and_zip_logs_on_the_fly() {
        let tmp = std::env::temp_dir().join("log_parser_compression_test");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let sample = "2026-11-30T13:00:00Z web1 sshd[10]: Accepted publickey for root\n";

        // .gz
        let gz_path = tmp.join("messages-20261201.gz");
        {
            let mut enc = flate2::write::GzEncoder::new(
                File::create(&gz_path).unwrap(),
                flate2::Compression::fast(),
            );
            enc.write_all(sample.as_bytes()).unwrap();
            enc.finish().unwrap();
        }
        assert_eq!(detect_format(&gz_path).unwrap(), UniversalFormat::CompressedSyslog);
        let mut s_gz = String::new();
        open_path_decompressed_reader(&gz_path)
            .unwrap()
            .read_to_string(&mut s_gz)
            .unwrap();
        assert_eq!(s_gz, sample);

        // .bz2
        let bz_path = tmp.join("audit.log.2.bz2");
        {
            let mut enc = bzip2::write::BzEncoder::new(
                File::create(&bz_path).unwrap(),
                bzip2::Compression::fast(),
            );
            enc.write_all(sample.as_bytes()).unwrap();
            enc.finish().unwrap();
        }
        assert_eq!(detect_format(&bz_path).unwrap(), UniversalFormat::CompressedSyslog);
        let mut s_bz = String::new();
        open_path_decompressed_reader(&bz_path)
            .unwrap()
            .read_to_string(&mut s_bz)
            .unwrap();
        assert_eq!(s_bz, sample);

        // .zip
        let zip_path = tmp.join("triage.zip");
        {
            let mut zw = zip::ZipWriter::new(File::create(&zip_path).unwrap());
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("var/log/messages", opts).unwrap();
            zw.write_all(sample.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        assert_eq!(detect_format(&zip_path).unwrap(), UniversalFormat::CompressedSyslog);
        let mut s_zip = String::new();
        open_path_decompressed_reader(&zip_path)
            .unwrap()
            .read_to_string(&mut s_zip)
            .unwrap();
        assert_eq!(s_zip, sample);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}

#[cfg(test)]
mod linux_stamp_integrity_tests {
    use super::*;
    #[test]
    fn zabbix_check_message_is_not_a_hostname() {
        let mut ctx = LogStreamContext::for_path(Path::new("zabbix_agent2.log"));
        ctx.host_timezone = Some("America/New_York".parse().unwrap());
        let mut fields = HashMap::new();
        let message = "check 'vfs.file.contents[\"/sys/class/net/eth0/speed\"]' is not supported: Cannot read from file";
        let line = format!("2026/11/22 12:15:43.001256 {message}");
        assert!(parse_syslog_line_with_ctx(&line,&mut ctx,&mut fields));
        assert_eq!(fields.get("message").map(String::as_str),Some(message));
        assert!(!fields.contains_key("hostname"));
        assert!(!fields.contains_key("process"));
        assert_eq!(fields.get("norm_log_source").map(String::as_str),Some("zabbix"));
        assert_eq!(fields.get("timestamp").map(String::as_str),Some("2026-11-22T17:15:43.001256+00:00"));
    }
    #[test]
    fn leading_bracket_timestamp_is_not_dependent_on_http_format() {
        let mut ctx = LogStreamContext::for_path(Path::new("events.log"));
        ctx.host_timezone = Some("Europe/Berlin".parse().unwrap());
        let mut fields = HashMap::new();
        let line = "[22/Nov/2026:19:41:25 -0500] 1795394485 203.0.113.42 59520 192.0.2.10 443";
        assert!(parse_syslog_line_with_ctx(line, &mut ctx, &mut fields));
        assert_eq!(fields.get("original_stamp").map(String::as_str), Some("22/Nov/2026:19:41:25 -0500"));
        assert_eq!(fields.get("stamp_status").map(String::as_str), Some("explicit_offset"));
        assert_eq!(fields.get("raw_line").map(String::as_str), Some(line));
        assert_eq!(fields.get("timestamp").map(String::as_str), Some("2026-11-23T00:41:25+00:00"));
        assert_ne!(fields.get("norm_log_source").map(String::as_str), Some("web-access"));
    }
    #[test]
    fn local_times_use_event_date_and_unresolved_times_stay_unresolved() {
        let mut ctx = LogStreamContext::for_path(Path::new("messages"));
        ctx.host_timezone = Some("Europe/Berlin".parse().unwrap());
        ctx.default_offset_secs = None;
        let mut fields = HashMap::new();
        parse_syslog_line_with_ctx("2026-07-01 12:00:00 host sshd: test", &mut ctx, &mut fields);
        assert_eq!(fields.get("timestamp").map(String::as_str), Some("2026-07-01T10:00:00+00:00"));
        fields.clear();
        parse_syslog_line_with_ctx("2026-12-01 12:00:00 host sshd: test", &mut ctx, &mut fields);
        assert_eq!(fields.get("timestamp").map(String::as_str), Some("2026-12-01T11:00:00+00:00"));
        fields.clear();
        parse_syslog_line_with_ctx("2026-10-25 02:30:00 host sshd: test", &mut ctx, &mut fields);
        assert!(!fields.contains_key("timestamp"));
        ctx.host_timezone = None;
        fields.clear();
        parse_syslog_line_with_ctx("2026-07-01 12:00:00 host sshd: test", &mut ctx, &mut fields);
        assert!(!fields.contains_key("timestamp"));
        fields.clear();
        parse_syslog_line_with_ctx("Dec  4 12:00:00 host sshd: test", &mut ctx, &mut fields);
        assert_eq!(fields.get("stamp_status").map(String::as_str), Some("unresolved_year"));
        assert!(!fields.contains_key("timestamp"));
    }
}
