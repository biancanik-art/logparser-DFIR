use crate::db::{self, ColumnMeta};
pub use crate::header_utils::{generate_synthetic_columns, is_likely_header_row, sanitize_headers};
use anyhow::{Context, Result};
use std::io::Read;
use std::path::Path;

pub struct ImportResult {
    pub columns: Vec<ColumnMeta>,
    pub row_count: i64,
    pub warning: Option<String>,
}

const BATCH_SIZE: u64 = 5000;

fn csv_reader_from_read<R: Read>(reader: R, delimiter: u8) -> csv::Reader<R> {
    csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(false)
        .delimiter(delimiter)
        .from_reader(reader)
}

fn open_csv_reader(path: &Path, delimiter: u8) -> Result<csv::Reader<Box<dyn Read>>> {
    let reader = crate::universal_import::open_path_decompressed_reader(path)
        .with_context(|| format!("opening CSV {}", path.display()))?;
    Ok(csv_reader_from_read(reader, delimiter))
}

/// Decodes a CSV field lossily. Exports from Windows tooling are often Windows-1252 encoded;
/// a single stray byte must not abort the whole import (which `StringRecord` would do).
fn field_text(record: &csv::ByteRecord, idx: usize) -> String {
    record
        .get(idx)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default()
}

fn count_csv_rows_and_detect_header(
    source_path: &Path,
    delimiter: u8,
) -> Result<(u64, bool, Vec<String>)> {
    let mut reader = open_csv_reader(source_path, delimiter)?;
    let mut records = reader.byte_records();
    let first = match records.next() {
        Some(Ok(rec)) => rec,
        Some(Err(e)) => return Err(e).context("reading first CSV record"),
        None => return Ok((0, false, Vec::new())),
    };

    let first_row: Vec<String> = (0..first.len())
        .map(|i| field_text(&first, i).trim_start_matches('\u{feff}').to_string())
        .collect();
    let is_header = is_likely_header_row(&first_row);

    let mut count = if is_header { 0u64 } else { 1u64 };
    for record in records {
        record.with_context(|| format!("reading CSV row {}", count + 2))?;
        count += 1;
    }
    Ok((count, is_header, first_row))
}

/// Reads a CSV file and bulk-loads it into a fresh SQLite database at `db_path` using the same
/// cache schema as the Excel importer: all source columns are TEXT, `row_num` is synthetic, and
/// FTS5 is populated after row insertion.
pub fn import_into_db(
    source_path: &Path,
    db_path: &Path,
    on_progress: impl FnMut(u64, u64),
) -> Result<ImportResult> {
    import_delimited_into_db(source_path, db_path, b',', on_progress)
}

/// Same as [`import_into_db`] with an explicit field delimiter (e.g. `b'\t'` for TSV).
pub fn import_delimited_into_db(
    source_path: &Path,
    db_path: &Path,
    delimiter: u8,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<ImportResult> {
    let (total_rows, is_header, first_row) =
        count_csv_rows_and_detect_header(source_path, delimiter)?;

    let (columns, warning) = if first_row.is_empty() {
        (
            generate_synthetic_columns(1),
            Some("CSV file is empty (0 rows).".to_string()),
        )
    } else if is_header {
        (sanitize_headers(&first_row), None)
    } else {
        let cols = if first_row.len() <= 1 {
            generate_synthetic_columns(1)
        } else {
            generate_synthetic_columns(first_row.len())
        };
        (
            cols,
            Some("No CSV header row detected; synthetic headers were assigned and all rows preserved as evidence.".to_string()),
        )
    };

    let mut conn = db::open(db_path)?;
    db::set_import_pragmas(&conn)?;
    db::create_schema(&conn, &columns)?;
    // Positions refer to the decoded CSV stream, not compressed file offsets.
    conn.execute_batch("CREATE TABLE _source_record_locations (
        row_num INTEGER PRIMARY KEY,
        record_num INTEGER NOT NULL,
        line_num INTEGER NOT NULL,
        byte_offset INTEGER NOT NULL
    )")?;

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

    let mut reader = open_csv_reader(source_path, delimiter)?;
    let mut records = reader.byte_records().peekable();
    if is_header {
        // Skip header record so it is not inserted as data
        let _ = records.next();
    }
    let mut row_count: i64 = 0;

    while records.peek().is_some() {
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(&insert_sql)?;
            let mut location = tx.prepare("INSERT INTO _source_record_locations VALUES (?1,?2,?3,?4)")?;
            let mut in_batch = 0u64;
            while in_batch < BATCH_SIZE {
                let Some(record) = records.next() else {
                    break;
                };
                let record =
                    record.with_context(|| format!("reading CSV row {}", row_count + 1))?;
                row_count += 1;
                let row_num = row_count;

                let mut params: Vec<Box<dyn rusqlite::ToSql>> =
                    Vec::with_capacity(columns.len() + 1);
                params.push(Box::new(row_num));
                for col_idx in 0..columns.len() {
                    let value = field_text(&record, col_idx);
                    params.push(Box::new(value));
                }
                let param_refs: Vec<&dyn rusqlite::ToSql> =
                    params.iter().map(|p| p.as_ref()).collect();
                stmt.execute(param_refs.as_slice())?;
                if let Some(pos) = record.position() {
                    location.execute(rusqlite::params![row_num, i64::try_from(pos.record()+1)?, i64::try_from(pos.line())?, i64::try_from(pos.byte())?])?;
                }
                in_batch += 1;
            }
        }
        tx.commit()?;
        on_progress(row_count as u64, total_rows);
    }

    db::populate_fts(&conn, &columns)?;
    db::restore_normal_pragmas(&conn)?;

    Ok(ImportResult {
        columns,
        row_count,
        warning,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "log-parser-csv-import-{name}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn csv_records_preserve_physical_line_and_decoded_offset() {
        let dir = temp_dir("provenance");
        let path = dir.join("evidence.csv");
        let cache = dir.join("cache.db");
        let data = b"Account,Message\nalice,\"first\nsecond\"\nbob,last\n";
        std::fs::write(&path,data).unwrap();
        import_into_db(&path,&cache,|_,_|{}).unwrap();
        let conn = db::open(&cache).unwrap();
        let (record,line,offset):(i64,i64,i64) = conn.query_row("SELECT record_num,line_num,byte_offset FROM _source_record_locations WHERE row_num=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!((record,line,offset),(2,2,16));
        let (record,line,offset):(i64,i64,i64) = conn.query_row("SELECT record_num,line_num,byte_offset FROM _source_record_locations WHERE row_num=2",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!((record,line),(3,4));
        assert!(data[offset as usize..].starts_with(b"bob,last"));
    }

    #[test]
    fn csv_basic_import_populates_rows_and_fts() {
        let dir = temp_dir("basic");
        let csv_path = dir.join("basic.csv");
        let db_path = dir.join("basic.sqlite3");
        std::fs::write(
            &csv_path,
            "TimeGenerated,Account\n2026-01-01T00:00:00Z,alice\n2026-01-02T00:00:00Z,bob\n",
        )
        .unwrap();

        let mut progress = Vec::new();
        let result = import_into_db(&csv_path, &db_path, |done, total| {
            progress.push((done, total));
        })
        .unwrap();

        assert_eq!(result.row_count, 2);
        assert_eq!(result.columns[0].sql_name, "timegenerated");
        assert_eq!(result.columns[1].sql_name, "account");
        assert_eq!(progress, vec![(2, 2)]);

        let conn = db::open(&db_path).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM rows", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 2);

        let first_account: String = conn
            .query_row("SELECT account FROM rows WHERE row_num = 1", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(first_account, "alice");

        let fts_hit: i64 = conn
            .query_row(
                "SELECT rowid FROM rows_fts WHERE rows_fts MATCH ?1",
                rusqlite::params!["alice"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(fts_hit, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn csv_import_sanitizes_duplicate_headers_and_stores_values_as_text() {
        let dir = temp_dir("headers");
        let csv_path = dir.join("headers.csv");
        let db_path = dir.join("headers.sqlite3");
        std::fs::write(&csv_path, "Account,Account,EventID\nalice,duplicate,42\n").unwrap();

        let result = import_into_db(&csv_path, &db_path, |_, _| {}).unwrap();
        let names: Vec<&str> = result.columns.iter().map(|c| c.sql_name.as_str()).collect();
        assert_eq!(names, vec!["account", "account_2", "eventid"]);

        let conn = db::open(&db_path).unwrap();
        let duplicate: String = conn
            .query_row("SELECT account_2 FROM rows WHERE row_num = 1", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(duplicate, "duplicate");

        let (event_id, sqlite_type): (String, String) = conn
            .query_row(
                "SELECT eventid, typeof(eventid) FROM rows WHERE row_num = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(event_id, "42");
        assert_eq!(sqlite_type, "text");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn csv_single_column_raw_log_preserves_first_row_and_assigns_synthetic_header() {
        let dir = temp_dir("single_col");
        let csv_path = dir.join("php-fpm-error.log");
        let db_path = dir.join("php-fpm-error.sqlite3");
        std::fs::write(
            &csv_path,
            "[24-Sep-2026 10:12:01] NOTICE: fpm is running pid 1234\n[24-Sep-2026 10:12:02] NOTICE: ready to handle connections\n",
        )
        .unwrap();

        let result = import_into_db(&csv_path, &db_path, |_, _| {}).unwrap();
        assert_eq!(result.row_count, 2);
        assert_eq!(result.columns.len(), 1);
        assert_eq!(result.columns[0].sql_name, "raw_record");
        assert_eq!(result.columns[0].original_name, "Column 1");
        assert!(result.warning.is_some());

        let conn = db::open(&db_path).unwrap();
        let first_row: String = conn
            .query_row("SELECT raw_record FROM rows WHERE row_num = 1", [], |r| r.get(0))
            .unwrap();
        assert!(first_row.contains("fpm is running"));

        let second_row: String = conn
            .query_row("SELECT raw_record FROM rows WHERE row_num = 2", [], |r| r.get(0))
            .unwrap();
        assert!(second_row.contains("ready to handle connections"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn csv_empty_file_imports_with_zero_rows_and_warning() {
        let dir = temp_dir("empty");
        let csv_path = dir.join("empty.csv");
        let db_path = dir.join("empty.sqlite3");
        std::fs::write(&csv_path, "").unwrap();

        let result = import_into_db(&csv_path, &db_path, |_, _| {}).unwrap();
        assert_eq!(result.row_count, 0);
        assert_eq!(result.columns.len(), 1);
        assert_eq!(result.columns[0].sql_name, "raw_record");
        assert!(result.warning.is_some());

        let conn = db::open(&db_path).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM rows", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn csv_headerless_multi_column_preserves_row_1() {
        let dir = temp_dir("headerless");
        let csv_path = dir.join("firewall.csv");
        let db_path = dir.join("firewall.sqlite3");
        std::fs::write(
            &csv_path,
            "2026-09-24 10:00:00,10.0.0.5,443,ALLOW\n2026-09-24 10:00:01,10.0.0.6,80,DENY\n",
        )
        .unwrap();

        let result = import_into_db(&csv_path, &db_path, |_, _| {}).unwrap();
        assert_eq!(result.row_count, 2);
        assert_eq!(result.columns.len(), 4);
        assert_eq!(result.columns[0].sql_name, "column_0");
        assert_eq!(result.columns[0].original_name, "Column 1");
        assert!(result.warning.is_some());

        let conn = db::open(&db_path).unwrap();
        let col0_r1: String = conn
            .query_row("SELECT column_0 FROM rows WHERE row_num = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(col0_r1, "2026-09-24 10:00:00");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
