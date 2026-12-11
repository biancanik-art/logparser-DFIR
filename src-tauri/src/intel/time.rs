use crate::db::{self, ColumnMeta};
use anyhow::{anyhow, bail, Result};
use chrono::{
    DateTime, FixedOffset, LocalResult, NaiveDate, NaiveDateTime, SecondsFormat, TimeZone, Utc,
};
use chrono_tz::Tz;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const ROW_TIME_BINDING_VERSION: &str = "row-time-v2";
const ROW_TIME_BATCH_ROWS: usize = 512;
static ROW_TIME_BUILD_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum TimestampValueKind {
    ExplicitOffset,
    Naive,
    Epoch,
    Blank,
    Invalid,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimestampAnalysis {
    pub timestamp_column: String,
    pub original_name: String,
    pub total_rows: i64,
    pub explicit_count: i64,
    pub epoch_count: i64,
    pub naive_count: i64,
    pub blank_count: i64,
    pub invalid_count: i64,
    pub needs_timezone: bool,
    pub needs_date_convention: bool,
    pub inferred_date_convention: Option<String>,
    pub sample_naive_values: Vec<String>,
    pub sample_invalid_values: Vec<String>,
    pub sample_ambiguous_date_values: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimestampNormalizationSummary {
    pub timestamp_column: String,
    pub original_name: String,
    pub rows_read: i64,
    pub rows_written: i64,
    pub explicit_count: i64,
    pub epoch_count: i64,
    pub naive_count: i64,
    pub blank_count: i64,
    pub invalid_count: i64,
    pub timezone_applied: Option<String>,
    pub date_convention_applied: Option<String>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DateConvention {
    MonthFirst,
    DayFirst,
}

impl DateConvention {
    fn from_answer(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "month_first" | "monthfirst" | "mdy" | "us" => Ok(Self::MonthFirst),
            "day_first" | "dayfirst" | "dmy" | "eu" => Ok(Self::DayFirst),
            _ => {
                bail!("date convention must be month_first (MM/DD/YYYY) or day_first (DD/MM/YYYY)")
            }
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::MonthFirst => "month_first",
            Self::DayFirst => "day_first",
        }
    }
}

#[derive(Debug, Clone)]
enum ParsedTimestamp {
    Absolute {
        utc: DateTime<Utc>,
        parse_status: &'static str,
    },
    Naive(NaiveDateTime),
    AmbiguousDate,
    Blank,
    Invalid,
}

#[derive(Debug, Clone)]
enum TimezoneResolver {
    Fixed { offset: FixedOffset, label: String },
    Iana { timezone: Tz, label: String },
}

impl TimezoneResolver {
    fn from_answer(answer: &str) -> Result<Self> {
        let trimmed = answer.trim();
        if trimmed.is_empty() {
            bail!("timezone answer cannot be empty");
        }
        if let Some((offset, label)) = parse_supported_timezone_abbreviation(trimmed) {
            return Ok(Self::Fixed {
                offset,
                label: label.to_string(),
            });
        }
        if let Some(offset) = parse_fixed_offset(trimmed) {
            return Ok(Self::Fixed {
                offset,
                label: trimmed.to_string(),
            });
        }
        let timezone = trimmed.parse::<Tz>().map_err(|_| {
            anyhow!(
                "timezone answer must be UTC, PDT (fixed UTC-07:00), a fixed offset like +02:00, or an IANA name like America/Los_Angeles"
            )
        })?;
        Ok(Self::Iana {
            timezone,
            label: trimmed.to_string(),
        })
    }

    fn apply(
        &self,
        naive: NaiveDateTime,
        source_text: &str,
        row_num: i64,
    ) -> Result<DateTime<Utc>> {
        match self {
            Self::Fixed { offset, .. } => local_result_to_utc(
                offset.from_local_datetime(&naive),
                source_text,
                row_num,
                "fixed offset",
            ),
            Self::Iana { timezone, label } => local_result_to_utc(
                timezone.from_local_datetime(&naive),
                source_text,
                row_num,
                label,
            ),
        }
    }

    fn parse_status(&self) -> &'static str {
        match self {
            Self::Fixed { offset, .. } if offset.local_minus_utc() == 0 => "naive_confirmed_utc",
            Self::Fixed { .. } => "naive_with_fixed_offset",
            Self::Iana { .. } => "naive_with_iana_timezone",
        }
    }

    fn label(&self) -> &str {
        match self {
            Self::Fixed { label, .. } | Self::Iana { label, .. } => label,
        }
    }
}

pub fn classify_timestamp_text(value: &str) -> TimestampValueKind {
    match parse_timestamp(value, None) {
        ParsedTimestamp::Absolute {
            parse_status: "epoch",
            ..
        } => TimestampValueKind::Epoch,
        ParsedTimestamp::Absolute { .. } => TimestampValueKind::ExplicitOffset,
        ParsedTimestamp::Naive(_) | ParsedTimestamp::AmbiguousDate => TimestampValueKind::Naive,
        ParsedTimestamp::Blank => TimestampValueKind::Blank,
        ParsedTimestamp::Invalid => TimestampValueKind::Invalid,
    }
}

pub fn analyze_confirmed_timestamp_column(
    conn: &Connection,
    columns: &[ColumnMeta],
) -> Result<TimestampAnalysis> {
    let column = resolved_timestamp_column(conn, columns)?;
    analyze_timestamp_column(conn, &column)
}

pub fn analyze_timestamp_column(
    conn: &Connection,
    column: &ColumnMeta,
) -> Result<TimestampAnalysis> {
    let date_analysis = analyze_date_convention(conn, &column.sql_name)?;
    let mut counts = TimestampCounts::default();

    scan_timestamp_column(
        conn,
        &column.sql_name,
        date_analysis.inferred,
        |_, source_text, parsed| {
            counts.record(&source_text, &parsed);
            Ok(())
        },
    )?;

    let has_utc_in_name = column.sql_name.to_lowercase().contains("utc")
        || column.original_name.to_lowercase().contains("utc");

    Ok(TimestampAnalysis {
        timestamp_column: column.sql_name.clone(),
        original_name: column.original_name.clone(),
        total_rows: counts.total_rows,
        explicit_count: counts.explicit_count,
        epoch_count: counts.epoch_count,
        naive_count: counts.naive_count,
        blank_count: counts.blank_count,
        invalid_count: counts.invalid_count,
        needs_timezone: counts.naive_count > 0 && !has_utc_in_name,
        needs_date_convention: date_analysis.conflicting
            || (!date_analysis.ambiguous_samples.is_empty() && date_analysis.inferred.is_none()),
        inferred_date_convention: date_analysis
            .inferred
            .map(|convention| convention.label().to_string()),
        sample_naive_values: counts.sample_naive_values,
        sample_invalid_values: counts.sample_invalid_values,
        sample_ambiguous_date_values: date_analysis.ambiguous_samples,
    })
}

pub fn normalize_confirmed_timestamp_column(
    conn: &mut Connection,
    columns: &[ColumnMeta],
    naive_timezone: Option<&str>,
) -> Result<TimestampNormalizationSummary> {
    normalize_timestamp_column_with_options(conn, columns, naive_timezone, None)
}

pub fn normalize_timestamp_column_with_options(
    conn: &mut Connection,
    columns: &[ColumnMeta],
    naive_timezone: Option<&str>,
    date_convention: Option<&str>,
) -> Result<TimestampNormalizationSummary> {
    normalize_timestamp_column_with_progress(
        conn,
        columns,
        naive_timezone,
        date_convention,
        |_, _| Ok(()),
    )
}

pub fn normalize_timestamp_column_with_options_guarded(
    conn: &mut Connection,
    columns: &[ColumnMeta],
    naive_timezone: Option<&str>,
    date_convention: Option<&str>,
    is_current: impl FnMut() -> Result<bool>,
) -> Result<TimestampNormalizationSummary> {
    normalize_timestamp_column_with_progress_and_guard(
        conn,
        columns,
        naive_timezone,
        date_convention,
        true,
        |_, _| Ok(()),
        is_current,
    )
}

/// Populates `_row_time` as an unconfirmed fallback for legacy intel/analyst
/// queries without turning an assumed default into an examiner source rule.
pub(crate) fn normalize_timestamp_column_auto_fallback(
    conn: &mut Connection,
    columns: &[ColumnMeta],
    naive_timezone: Option<&str>,
    date_convention: Option<&str>,
) -> Result<TimestampNormalizationSummary> {
    normalize_timestamp_column_with_progress_and_guard(
        conn,
        columns,
        naive_timezone,
        date_convention,
        false,
        |_, _| Ok(()),
        || Ok(true),
    )
}

fn normalize_timestamp_column_with_progress(
    conn: &mut Connection,
    columns: &[ColumnMeta],
    naive_timezone: Option<&str>,
    date_convention: Option<&str>,
    after_batch: impl FnMut(i64, i64) -> Result<()>,
) -> Result<TimestampNormalizationSummary> {
    normalize_timestamp_column_with_progress_and_guard(
        conn,
        columns,
        naive_timezone,
        date_convention,
        true,
        after_batch,
        || Ok(true),
    )
}

fn normalize_timestamp_column_with_progress_and_guard(
    conn: &mut Connection,
    columns: &[ColumnMeta],
    naive_timezone: Option<&str>,
    date_convention: Option<&str>,
    examiner_confirmed: bool,
    mut after_batch: impl FnMut(i64, i64) -> Result<()>,
    mut is_current: impl FnMut() -> Result<bool>,
) -> Result<TimestampNormalizationSummary> {
    require_timestamp_request_current(&mut is_current)?;
    let column = resolved_timestamp_column(conn, columns)?;
    let date_analysis = analyze_date_convention(conn, &column.sql_name)?;
    if date_analysis.conflicting {
        bail!(
            "timestamp column mixes unambiguous MM/DD/YYYY and DD/MM/YYYY values; separate or correct the source data before normalization"
        );
    }
    let supplied_convention = date_convention
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(DateConvention::from_answer)
        .transpose()?;
    if let (Some(supplied), Some(inferred)) = (supplied_convention, date_analysis.inferred) {
        if supplied != inferred {
            bail!(
                "date convention '{}' contradicts unambiguous source values indicating '{}'",
                supplied.label(),
                inferred.label()
            );
        }
    }
    let resolved_date_convention = supplied_convention.or(date_analysis.inferred);
    if !date_analysis.ambiguous_samples.is_empty() && resolved_date_convention.is_none() {
        bail!(
            "timestamp column contains ambiguous slash dates such as '{}'; supply date_convention month_first or day_first in addition to any timezone",
            date_analysis.ambiguous_samples[0]
        );
    }
    let mut resolver = naive_timezone
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(TimezoneResolver::from_answer)
        .transpose()?;
    if resolver.is_none()
        && (column.sql_name.to_lowercase().contains("utc")
            || column.original_name.to_lowercase().contains("utc"))
    {
        resolver = Some(TimezoneResolver::from_answer("UTC")?);
    }

    // Validate every conversion before creating staging state. The source scan is paginated, so
    // it never keeps a read statement open while a semantic/audit writer is trying to commit.
    let mut counts = TimestampCounts::default();
    scan_timestamp_column(
        conn,
        &column.sql_name,
        resolved_date_convention,
        |row_num, source_text, parsed| {
            counts.record(&source_text, &parsed);
            if counts.total_rows % ROW_TIME_BATCH_ROWS as i64 == 0 {
                require_timestamp_request_current(&mut is_current)?;
            }
            match &parsed {
                ParsedTimestamp::Naive(naive) => {
                    if let Some(resolver) = resolver.as_ref() {
                        // Validate DST gaps/overlaps before any staged row is written.
                        resolver.apply(*naive, &source_text, row_num)?;
                    }
                }
                ParsedTimestamp::AmbiguousDate => {
                    bail!("ambiguous slash date escaped date-convention validation")
                }
                ParsedTimestamp::Absolute { .. }
                | ParsedTimestamp::Blank
                | ParsedTimestamp::Invalid => {}
            }
            Ok(())
        },
    )?;
    require_timestamp_request_current(&mut is_current)?;

    if counts.naive_count > 0 && resolver.is_none() {
        bail!(
            "timestamp column contains {} naive timestamp value(s); supply a source UTC offset or IANA timezone before normalization",
            counts.naive_count
        );
    }

    // Operation ordering begins only after the read-only validation pass. From this claim onward,
    // the monotonic database generation defines newer/older publication authority; tests pause an
    // older build after this point so a later claimant must supersede it deterministically.
    let binding = current_binding_values(conn, columns)?;
    let stage_name = unique_row_time_object_name("_row_time_stage");
    let stage_index_name = unique_row_time_object_name("idx_row_time_stage_epoch");
    let claim = db::begin_row_time_operation(conn, &stage_name, &stage_index_name)?;

    let build_result = (|| -> Result<i64> {
        let rows_written = fill_row_time_staging_table(
            conn,
            &claim,
            &column.sql_name,
            resolved_date_convention,
            resolver.as_ref(),
            &mut after_batch,
            &mut is_current,
        )?;
        require_timestamp_operation_current(conn, &claim, &mut is_current)?;
        let backup_name = publish_row_time_staging_table(
            conn,
            columns,
            &binding,
            &claim,
            &column.sql_name,
            resolved_date_convention,
            resolver.as_ref(),
            examiner_confirmed,
        )?;

        // Publication is already durable and active. Reclaim the prior generation in bounded
        // transactions so cleanup cannot monopolize SQLite's single writer slot.
        if discard_row_time_table_batched(conn, &backup_name).is_ok() {
            let _ = db::retire_row_time_operation(conn, &claim);
        }
        Ok(rows_written)
    })();

    let rows_written = match build_result {
        Ok(rows_written) => rows_written,
        Err(error) => {
            // The active generation was never modified if staging or publication failed.
            if discard_row_time_table_batched(conn, claim.stage_name()).is_ok() {
                let _ = db::retire_row_time_operation(conn, &claim);
            }
            return Err(error);
        }
    };

    Ok(TimestampNormalizationSummary {
        timestamp_column: column.sql_name,
        original_name: column.original_name,
        rows_read: counts.total_rows,
        rows_written,
        explicit_count: counts.explicit_count,
        epoch_count: counts.epoch_count,
        naive_count: counts.naive_count,
        blank_count: counts.blank_count,
        invalid_count: counts.invalid_count,
        timezone_applied: resolver.map(|resolver| resolver.label().to_string()),
        date_convention_applied: resolved_date_convention
            .map(|convention| convention.label().to_string()),
    })
}

fn require_timestamp_request_current(is_current: &mut impl FnMut() -> Result<bool>) -> Result<()> {
    if !is_current()? {
        bail!("timestamp normalization was superseded because the loaded file or sheet changed");
    }
    Ok(())
}

fn require_timestamp_operation_current(
    conn: &Connection,
    claim: &db::RowTimeOperationClaim,
    is_current: &mut impl FnMut() -> Result<bool>,
) -> Result<()> {
    require_timestamp_request_current(is_current)?;
    if !db::row_time_operation_is_latest(conn, claim)? {
        bail!("timestamp normalization was superseded by a newer normalization");
    }
    Ok(())
}

fn unique_row_time_object_name(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let counter = ROW_TIME_BUILD_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}_{}_{}_{}", std::process::id(), nanos, counter)
}

fn fill_row_time_staging_table(
    conn: &mut Connection,
    claim: &db::RowTimeOperationClaim,
    source_column: &str,
    date_convention: Option<DateConvention>,
    resolver: Option<&TimezoneResolver>,
    after_batch: &mut impl FnMut(i64, i64) -> Result<()>,
    is_current: &mut impl FnMut() -> Result<bool>,
) -> Result<i64> {
    let stage = db::quote_ident(claim.stage_name());
    let mut cursor = 0_i64;
    let mut rows_read = 0_i64;
    let mut rows_written = 0_i64;

    loop {
        let source_rows = load_timestamp_source_batch(conn, source_column, cursor)?;
        if source_rows.is_empty() {
            return Ok(rows_written);
        }
        cursor = source_rows
            .last()
            .map(|(row_num, _)| *row_num)
            .unwrap_or(cursor);
        rows_read += source_rows.len() as i64;

        let mut records = Vec::with_capacity(source_rows.len());
        for (row_num, source_text) in source_rows {
            match parse_timestamp(&source_text, date_convention) {
                ParsedTimestamp::Absolute { utc, parse_status } => {
                    records.push(row_time_record(row_num, utc, &source_text, parse_status));
                }
                ParsedTimestamp::Naive(naive) => {
                    let resolver = resolver.ok_or_else(|| {
                        anyhow!("timestamp validation changed while building normalized rows")
                    })?;
                    let utc = resolver.apply(naive, &source_text, row_num)?;
                    records.push(row_time_record(
                        row_num,
                        utc,
                        &source_text,
                        resolver.parse_status(),
                    ));
                }
                ParsedTimestamp::AmbiguousDate => {
                    bail!("ambiguous slash date escaped date-convention validation")
                }
                ParsedTimestamp::Blank | ParsedTimestamp::Invalid => {}
            }
        }

        let tx = conn.transaction()?;
        {
            let mut insert = tx.prepare(&format!(
                "INSERT INTO {stage} (row_num, epoch_ms, utc_text, source_text, parse_status)
                 VALUES (?1, ?2, ?3, ?4, ?5)"
            ))?;
            for record in &records {
                insert.execute(rusqlite::params![
                    record.row_num,
                    record.epoch_ms,
                    record.utc_text,
                    record.source_text,
                    record.parse_status
                ])?;
            }
        }
        tx.commit()?;
        rows_written += records.len() as i64;

        // Deliberately outside the transaction. Tests use this boundary to prove an unrelated
        // writer can commit between normalization batches.
        after_batch(rows_read, rows_written)?;
        require_timestamp_operation_current(conn, claim, is_current)?;
    }
}

fn publish_row_time_staging_table(
    conn: &mut Connection,
    columns: &[ColumnMeta],
    expected_binding: &BindingValues,
    claim: &db::RowTimeOperationClaim,
    source_column: &str,
    date_convention: Option<DateConvention>,
    resolver: Option<&TimezoneResolver>,
    examiner_confirmed: bool,
) -> Result<String> {
    let backup_name = unique_row_time_object_name("_row_time_previous");
    let stage = db::quote_ident(claim.stage_name());
    let backup = db::quote_ident(&backup_name);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !db::row_time_operation_is_latest(&tx, claim)? {
        bail!("timestamp normalization was superseded by a newer normalization before publication");
    }
    let current_binding = current_binding_values(&tx, columns)?;
    if &current_binding != expected_binding {
        bail!("source dataset changed while timestamps were being normalized; the previous normalization remains active");
    }
    let current_column = resolved_timestamp_column(&tx, columns)?;
    if current_column.sql_name != source_column {
        bail!(
            "timestamp mapping changed while timestamps were being normalized; the previous normalization remains active"
        );
    }
    if !db::set_row_time_operation_backup(&tx, claim, &backup_name)? {
        bail!("timestamp normalization lost ownership before publication");
    }

    tx.execute_batch(&format!(
        "ALTER TABLE _row_time RENAME TO {backup};
         ALTER TABLE {stage} RENAME TO _row_time;"
    ))?;
    tx.execute("DELETE FROM _row_time_info", [])?;
    let has_examiner_confirmed: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('_row_time_info') WHERE name = 'examiner_confirmed')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !has_examiner_confirmed {
        tx.execute(
            "ALTER TABLE _row_time_info ADD COLUMN examiner_confirmed INTEGER NOT NULL DEFAULT 1",
            [],
        )?;
    }
    tx.execute(
        "INSERT INTO _row_time_info (
            binding_version, source_column, schema_sha256, import_sha256, row_count,
            date_convention, timezone_applied, completed_at, examiner_confirmed
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![
            ROW_TIME_BINDING_VERSION,
            source_column,
            current_binding.schema_sha256,
            current_binding.import_sha256,
            current_binding.row_count,
            date_convention.map(DateConvention::label),
            resolver.map(TimezoneResolver::label),
            chrono::Utc::now().to_rfc3339(),
            if examiner_confirmed { 1i64 } else { 0i64 },
        ],
    )?;
    tx.commit()?;
    Ok(backup_name)
}

fn discard_row_time_table_batched(conn: &mut Connection, table_name: &str) -> Result<()> {
    let table = db::quote_ident(table_name);
    loop {
        let tx = conn.transaction()?;
        let deleted = tx.execute(
            &format!(
                "DELETE FROM {table}
                 WHERE row_num IN (
                    SELECT row_num FROM {table} ORDER BY row_num LIMIT {ROW_TIME_BATCH_ROWS}
                 )"
            ),
            [],
        )?;
        tx.commit()?;
        if deleted == 0 {
            break;
        }
    }
    conn.execute_batch(&format!("DROP TABLE IF EXISTS {table}"))?;
    Ok(())
}

#[derive(Debug, Default)]
struct TimestampCounts {
    total_rows: i64,
    explicit_count: i64,
    epoch_count: i64,
    naive_count: i64,
    blank_count: i64,
    invalid_count: i64,
    sample_naive_values: Vec<String>,
    sample_invalid_values: Vec<String>,
}

impl TimestampCounts {
    fn record(&mut self, source_text: &str, parsed: &ParsedTimestamp) {
        self.total_rows += 1;
        match parsed {
            ParsedTimestamp::Absolute {
                parse_status: "epoch",
                ..
            } => self.epoch_count += 1,
            ParsedTimestamp::Absolute { .. } => self.explicit_count += 1,
            ParsedTimestamp::Naive(_) | ParsedTimestamp::AmbiguousDate => {
                self.naive_count += 1;
                push_sample(&mut self.sample_naive_values, source_text);
            }
            ParsedTimestamp::Blank => self.blank_count += 1,
            ParsedTimestamp::Invalid => {
                self.invalid_count += 1;
                push_sample(&mut self.sample_invalid_values, source_text);
            }
        }
    }
}

#[derive(Debug)]
struct RowTimeRecord {
    row_num: i64,
    epoch_ms: i64,
    utc_text: String,
    source_text: String,
    parse_status: &'static str,
}

fn row_time_record(
    row_num: i64,
    utc: DateTime<Utc>,
    source_text: &str,
    parse_status: &'static str,
) -> RowTimeRecord {
    RowTimeRecord {
        row_num,
        epoch_ms: utc.timestamp_millis(),
        utc_text: utc.to_rfc3339_opts(SecondsFormat::AutoSi, true),
        source_text: source_text.to_string(),
        parse_status,
    }
}

#[derive(Debug, Eq, PartialEq)]
struct BindingValues {
    schema_sha256: String,
    import_sha256: String,
    row_count: i64,
}

#[derive(Debug)]
struct StoredBinding {
    binding_version: String,
    source_column: String,
    schema_sha256: String,
    import_sha256: String,
    row_count: i64,
}

pub fn row_time_is_bound_to(
    conn: &Connection,
    columns: &[ColumnMeta],
    source_column: &str,
) -> Result<bool> {
    let Some(stored) = load_row_time_binding(conn)? else {
        return Ok(false);
    };
    let current = current_binding_values(conn, columns)?;
    Ok(stored.binding_version == ROW_TIME_BINDING_VERSION
        && stored.source_column == source_column
        && stored.schema_sha256 == current.schema_sha256
        && stored.import_sha256 == current.import_sha256
        && stored.row_count == current.row_count)
}

pub fn require_row_time_binding(
    conn: &Connection,
    columns: &[ColumnMeta],
    source_column: &str,
) -> Result<()> {
    let Some(stored) = load_row_time_binding(conn)? else {
        bail!(
            "normalized timeline metadata is missing; normalize timestamp column '{source_column}' for this import"
        );
    };
    if stored.binding_version != ROW_TIME_BINDING_VERSION {
        bail!("timestamp normalization was created by an older unbound format; normalize it again");
    }
    if stored.source_column != source_column {
        bail!(
            "timestamp normalization is bound to column '{}', not '{}'; normalize the selected timeline column",
            stored.source_column,
            source_column
        );
    }
    let current = current_binding_values(conn, columns)?;
    if stored.schema_sha256 != current.schema_sha256
        || stored.import_sha256 != current.import_sha256
        || stored.row_count != current.row_count
    {
        bail!("timestamp normalization is stale for the current import; normalize it again");
    }
    Ok(())
}

fn load_row_time_binding(conn: &Connection) -> Result<Option<StoredBinding>> {
    if !table_exists(conn, "_row_time")? || !table_exists(conn, "_row_time_info")? {
        return Ok(None);
    }
    conn.query_row(
        "SELECT binding_version, source_column, schema_sha256, import_sha256, row_count
         FROM _row_time_info ORDER BY rowid DESC LIMIT 1",
        [],
        |row| {
            Ok(StoredBinding {
                binding_version: row.get(0)?,
                source_column: row.get(1)?,
                schema_sha256: row.get(2)?,
                import_sha256: row.get(3)?,
                row_count: row.get(4)?,
            })
        },
    )
    .optional()
    .map_err(Into::into)
}

fn current_binding_values(conn: &Connection, columns: &[ColumnMeta]) -> Result<BindingValues> {
    let schema_json = serde_json::to_string(columns)?;
    let import_info = db::load_import_info(conn).optional()?;
    let import_json = serde_json::to_string(&import_info)?;
    let row_count = conn.query_row("SELECT COUNT(*) FROM rows", [], |row| row.get(0))?;
    Ok(BindingValues {
        schema_sha256: sha256_text(&schema_json),
        import_sha256: sha256_text(&import_json),
        row_count,
    })
}

fn sha256_text(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Debug, Default)]
struct DateConventionAnalysis {
    inferred: Option<DateConvention>,
    conflicting: bool,
    ambiguous_samples: Vec<String>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum SlashDateEvidence {
    MonthFirst,
    DayFirst,
    Ambiguous,
}

fn analyze_date_convention(conn: &Connection, sql_name: &str) -> Result<DateConventionAnalysis> {
    let mut month_first = false;
    let mut day_first = false;
    let mut ambiguous_samples = Vec::new();
    let mut cursor = 0_i64;
    loop {
        let batch = load_timestamp_source_batch(conn, sql_name, cursor)?;
        if batch.is_empty() {
            break;
        }
        cursor = batch.last().map(|(row_num, _)| *row_num).unwrap_or(cursor);
        for (_, value) in batch {
            match slash_date_evidence(&value) {
                Some(SlashDateEvidence::MonthFirst) => month_first = true,
                Some(SlashDateEvidence::DayFirst) => day_first = true,
                Some(SlashDateEvidence::Ambiguous) => push_sample(&mut ambiguous_samples, &value),
                None => {}
            }
        }
    }
    let conflicting = month_first && day_first;
    let inferred = if conflicting {
        None
    } else if month_first {
        Some(DateConvention::MonthFirst)
    } else if day_first {
        Some(DateConvention::DayFirst)
    } else {
        None
    };
    Ok(DateConventionAnalysis {
        inferred,
        conflicting,
        ambiguous_samples,
    })
}

fn slash_date_evidence(value: &str) -> Option<SlashDateEvidence> {
    let date = value
        .trim()
        .split(|character: char| character.is_whitespace() || character == 'T')
        .next()?;
    let parts = date.split('/').collect::<Vec<_>>();
    if parts.len() != 3 || parts[2].len() != 4 {
        return None;
    }
    let first = parts[0].parse::<u32>().ok()?;
    let second = parts[1].parse::<u32>().ok()?;
    let year = parts[2].parse::<u32>().ok()?;
    if year < 1000 || first == 0 || second == 0 || first > 31 || second > 31 {
        return None;
    }
    match (first <= 12, second <= 12) {
        (true, true) => Some(SlashDateEvidence::Ambiguous),
        (true, false) => Some(SlashDateEvidence::MonthFirst),
        (false, true) => Some(SlashDateEvidence::DayFirst),
        (false, false) => None,
    }
}

/// Resolves the timestamp mapping without forcing an examiner through a blocking role-review
/// workflow. An explicit confirmation always wins. A high-confidence automatic suggestion is
/// safe to use for analysis because normalization still parses every value and refuses naive
/// timestamps until a timezone is supplied. As a final fallback, a single imported column whose
/// inferred type is timestamp-like is unambiguous enough to analyze; multiple candidates require
/// the user to choose in the optional Data mapping panel.
pub(crate) fn resolved_timestamp_column(conn: &Connection, columns: &[ColumnMeta]) -> Result<ColumnMeta> {
    const AUTOMATIC_CONFIDENCE: f64 = 0.75;
    db::create_column_roles_table(conn)?;
    let recorded: Option<(String, String, f64)> = conn
        .query_row(
            "SELECT sql_name, status, confidence FROM _column_roles
             WHERE role = 'timestamp' AND status != 'rejected'
             ORDER BY CASE status WHEN 'confirmed' THEN 0 ELSE 1 END, confidence DESC
             LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;

    let has_recorded = recorded.is_some();
    if let Some((sql_name, status, confidence)) = recorded {
        if status == "confirmed" || confidence >= AUTOMATIC_CONFIDENCE {
            return columns
                .iter()
                .find(|column| column.sql_name == sql_name)
                .cloned()
                .ok_or_else(|| anyhow!("timestamp mapping no longer exists: {sql_name}"));
        }
    }

    let mut inferred = columns
        .iter()
        .filter(|column| column.inferred_type == "timestamp");
    let only = inferred.next().cloned();
    if only.is_some() && inferred.next().is_none() {
        return Ok(only.expect("one inferred timestamp"));
    }

    if !has_recorded {
        const CANONICAL_TIMESTAMPS: &[&str] = &[
            "timegenerated",
            "timestamp",
            "date_time_utc_24hr",
            "createddatetime",
            "creationdate",
            "creationtime",
            "eventtime",
            "activitydatetime",
            "datetime",
            "date_time",
            "event_timestamp",
            "time",
            "date",
        ];
        for canonical in CANONICAL_TIMESTAMPS {
            if let Some(col) = columns.iter().find(|c| {
                let l = c.sql_name.to_lowercase();
                let orig = c.original_name.to_lowercase().replace([' ', '/', '(', ')', '_', '-'], "");
                l == *canonical || orig == canonical.replace('_', "")
            }) {
                return Ok(col.clone());
            }
        }
    }

    bail!(
        "timestamp mapping is ambiguous; choose the event-time column in Data mapping before building a timeline"
    )
}

fn scan_timestamp_column(
    conn: &Connection,
    sql_name: &str,
    date_convention: Option<DateConvention>,
    mut on_row: impl FnMut(i64, String, ParsedTimestamp) -> Result<()>,
) -> Result<()> {
    let mut cursor = 0_i64;
    loop {
        let batch = load_timestamp_source_batch(conn, sql_name, cursor)?;
        if batch.is_empty() {
            return Ok(());
        }
        cursor = batch.last().map(|(row_num, _)| *row_num).unwrap_or(cursor);
        for (row_num, source_text) in batch {
            let parsed = parse_timestamp(&source_text, date_convention);
            on_row(row_num, source_text, parsed)?;
        }
    }
}

fn load_timestamp_source_batch(
    conn: &Connection,
    sql_name: &str,
    after_row_num: i64,
) -> Result<Vec<(i64, String)>> {
    let ident = db::quote_ident(sql_name);
    let sql = format!(
        "SELECT row_num, {ident} FROM rows
         WHERE row_num > ?1 ORDER BY row_num ASC LIMIT {ROW_TIME_BATCH_ROWS}"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([after_row_num])?;
    let mut batch = Vec::with_capacity(ROW_TIME_BATCH_ROWS);
    while let Some(row) = rows.next()? {
        let row_num: i64 = row.get(0)?;
        let source_text: Option<String> = row.get(1)?;
        batch.push((row_num, source_text.unwrap_or_default()));
    }
    Ok(batch)
}

fn parse_two_digits(b: &[u8]) -> Option<u32> {
    let d0 = b[0].wrapping_sub(b'0');
    let d1 = b[1].wrapping_sub(b'0');
    if d0 < 10 && d1 < 10 {
        Some((d0 as u32) * 10 + (d1 as u32))
    } else {
        None
    }
}

fn parse_four_digits(b: &[u8]) -> Option<i32> {
    let hi = parse_two_digits(&b[0..2])? as i32;
    let lo = parse_two_digits(&b[2..4])? as i32;
    Some(hi * 100 + lo)
}

/// Fast ASCII path for standard ISO / KAPE / Zimmerman timestamps (`YYYY-MM-DD[T ]HH:MM:SS[.frac][Z]`),
/// avoiding 20+ sequential chrono format string parses on every cell in multi-million-cell hunts.
fn parse_iso_like_fast(trimmed: &str) -> Option<ParsedTimestamp> {
    let b = trimmed.as_bytes();
    if b.len() < 19 {
        return None;
    }
    if !((b[4] == b'-' && b[7] == b'-') || (b[4] == b'/' && b[7] == b'/')) {
        return None;
    }
    if !(b[10] == b'T' || b[10] == b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year = parse_four_digits(&b[0..4])?;
    let month = parse_two_digits(&b[5..7])?;
    let day = parse_two_digits(&b[8..10])?;
    let hour = parse_two_digits(&b[11..13])?;
    let min = parse_two_digits(&b[14..16])?;
    let sec = parse_two_digits(&b[17..19])?;

    let mut pos = 19usize;
    let mut nano = 0u32;
    if pos < b.len() && b[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        let mut mul = 100_000_000u32;
        while pos < b.len() && b[pos].is_ascii_digit() {
            if mul > 0 {
                nano += ((b[pos] - b'0') as u32) * mul;
                mul /= 10;
            }
            pos += 1;
        }
        if pos == frac_start {
            return None;
        }
    }

    let is_utc_z = if pos < b.len() && (b[pos] == b'Z' || b[pos] == b'z') {
        pos += 1;
        true
    } else {
        false
    };

    if pos != b.len() {
        // Trailing timezone offset (e.g. +02:00) or AM/PM: let full parser handle it.
        return None;
    }

    let naive = NaiveDate::from_ymd_opt(year, month, day)?.and_hms_nano_opt(hour, min, sec, nano)?;
    if is_utc_z {
        Some(ParsedTimestamp::Absolute {
            utc: Utc.from_utc_datetime(&naive),
            parse_status: "explicit_offset",
        })
    } else {
        Some(ParsedTimestamp::Naive(naive))
    }
}

fn parse_timestamp(value: &str, date_convention: Option<DateConvention>) -> ParsedTimestamp {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return ParsedTimestamp::Blank;
    }
    if let Some(fast) = parse_iso_like_fast(trimmed) {
        return fast;
    }
    if let Some(utc) = parse_epoch(trimmed) {
        return ParsedTimestamp::Absolute {
            utc,
            parse_status: "epoch",
        };
    }
    if let Some(utc) = parse_explicit_offset(trimmed) {
        return ParsedTimestamp::Absolute {
            utc,
            parse_status: "explicit_offset",
        };
    }
    if slash_date_evidence(trimmed) == Some(SlashDateEvidence::Ambiguous)
        && date_convention.is_none()
    {
        return ParsedTimestamp::AmbiguousDate;
    }
    if let Some(naive) = parse_naive(trimmed, date_convention) {
        return ParsedTimestamp::Naive(naive);
    }
    ParsedTimestamp::Invalid
}

fn parse_epoch(value: &str) -> Option<DateTime<Utc>> {
    if !value.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    match value.len() {
        10 => {
            let seconds = value.parse::<i64>().ok()?;
            Utc.timestamp_opt(seconds, 0).single()
        }
        13 => {
            let millis = value.parse::<i64>().ok()?;
            Utc.timestamp_millis_opt(millis).single()
        }
        _ => None,
    }
}

fn parse_explicit_offset(value: &str) -> Option<DateTime<Utc>> {
    if let Ok(parsed) = DateTime::parse_from_rfc3339(value) {
        return Some(parsed.with_timezone(&Utc));
    }

    if value.ends_with('Z') || value.ends_with('z') {
        let without_z = &value[..value.len() - 1];
        if let Some(naive) = parse_naive(without_z.trim_end(), None) {
            return Some(Utc.from_utc_datetime(&naive));
        }
    }

    const FORMATS: &[&str] = &[
        "%Y-%m-%d %H:%M:%S%.f %:z",
        "%Y-%m-%d %H:%M:%S%.f%:z",
        "%Y-%m-%dT%H:%M:%S%.f%:z",
        "%Y/%m/%d %H:%M:%S%.f %:z",
        "%Y/%m/%d %H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S%.f %z",
        "%Y-%m-%d %H:%M:%S%.f%z",
        "%Y-%m-%dT%H:%M:%S%.f%z",
        "%Y-%m-%d %I:%M:%S %p %:z",
        "%Y-%m-%d %I:%M:%S %p %z",
        "%m/%d/%Y %I:%M:%S %p %:z",
        "%m/%d/%Y %I:%M:%S %p %z",
        "%d/%m/%Y %I:%M:%S %p %:z",
        "%d/%m/%Y %I:%M:%S %p %z",
        "%d/%b/%Y:%H:%M:%S %z",
        "%d/%b/%Y:%H:%M:%S%.f %z",
    ];
    FORMATS.iter().find_map(|format| {
        DateTime::parse_from_str(value, format)
            .ok()
            .map(|parsed| parsed.with_timezone(&Utc))
    })
}

fn parse_naive(value: &str, date_convention: Option<DateConvention>) -> Option<NaiveDateTime> {
    const DATETIME_FORMATS: &[&str] = &[
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y/%m/%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d %I:%M:%S %p",
        "%-Y-%-m-%-d %-I:%M:%S %p",
        "%Y-%m-%d %I:%M:%S%.f %p",
        "%Y/%m/%d %I:%M:%S %p",
        "%Y/%m/%d %I:%M:%S%.f %p",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M",
        "%Y/%m/%d %H:%M",
        "%Y-%m-%d %I:%M %p",
        "%Y/%m/%d %I:%M %p",
        "%a %b %e %H:%M:%S%.f %Y",
        "%a %b %e %H:%M:%S %Y",
        "%d %b %Y %H:%M:%S%.f",
        "%d %b %Y %H:%M:%S",
    ];
    if let Some(parsed) = DATETIME_FORMATS
        .iter()
        .find_map(|format| NaiveDateTime::parse_from_str(value, format).ok())
    {
        return Some(parsed);
    }

    const DATE_FORMATS: &[&str] = &["%Y-%m-%d", "%Y/%m/%d"];
    if let Some(parsed) = DATE_FORMATS.iter().find_map(|format| {
        NaiveDate::parse_from_str(value, format)
            .ok()
            .and_then(|date| date.and_hms_opt(0, 0, 0))
    }) {
        return Some(parsed);
    }

    let convention = date_convention.or_else(|| match slash_date_evidence(value) {
        Some(SlashDateEvidence::MonthFirst) => Some(DateConvention::MonthFirst),
        Some(SlashDateEvidence::DayFirst) => Some(DateConvention::DayFirst),
        Some(SlashDateEvidence::Ambiguous) | None => None,
    })?;
    let (datetime_formats, date_format): (&[&str], &str) = match convention {
        DateConvention::MonthFirst => (
            &[
                "%m/%d/%Y %I:%M:%S %p",
                "%-m/%-d/%Y %-I:%M:%S %p",
                "%m/%d/%Y %I:%M:%S%.f %p",
                "%-m/%-d/%Y %-I:%M:%S%.f %p",
                "%m/%d/%Y %I:%M %p",
                "%-m/%-d/%Y %-I:%M %p",
                "%m/%d/%Y %r",
                "%-m/%-d/%Y %r",
                "%m/%d/%Y %H:%M:%S%.f",
                "%-m/%-d/%Y %H:%M:%S%.f",
                "%m/%d/%Y %H:%M:%S",
                "%-m/%-d/%Y %H:%M:%S",
                "%m/%d/%Y %H:%M",
                "%-m/%-d/%Y %H:%M",
            ],
            "%m/%d/%Y",
        ),
        DateConvention::DayFirst => (
            &[
                "%d/%m/%Y %I:%M:%S %p",
                "%-d/%-m/%Y %-I:%M:%S %p",
                "%d/%m/%Y %I:%M:%S%.f %p",
                "%-d/%-m/%Y %-I:%M:%S%.f %p",
                "%d/%m/%Y %I:%M %p",
                "%-d/%-m/%Y %-I:%M %p",
                "%d/%m/%Y %r",
                "%-d/%-m/%Y %r",
                "%d/%m/%Y %H:%M:%S%.f",
                "%-d/%-m/%Y %H:%M:%S%.f",
                "%d/%m/%Y %H:%M:%S",
                "%-d/%-m/%Y %H:%M:%S",
                "%d/%m/%Y %H:%M",
                "%-d/%-m/%Y %H:%M",
            ],
            "%d/%m/%Y",
        ),
    };
    datetime_formats
        .iter()
        .find_map(|format| NaiveDateTime::parse_from_str(value, format).ok())
        .or_else(|| {
            NaiveDate::parse_from_str(value, date_format)
                .ok()
                .and_then(|date| date.and_hms_opt(0, 0, 0))
        })
        .or_else(|| {
            NaiveDate::parse_from_str(value, "%-m/%-d/%Y")
                .ok()
                .and_then(|date| date.and_hms_opt(0, 0, 0))
        })
        .or_else(|| {
            NaiveDate::parse_from_str(value, "%-d/%-m/%Y")
                .ok()
                .and_then(|date| date.and_hms_opt(0, 0, 0))
        })
}

/// Robustly parse a timestamp string for unified display and correlation, defaulting to UTC if naive.
/// Examiner-supplied defaults for a hunt; applied only to timestamps lacking
/// an explicit offset/epoch. RFC3164 years are never inferred from acquisition dates.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HuntTimeRule {
    pub timezone: Option<String>,
    pub date_convention: Option<String>,
    pub year: Option<i32>,
}
impl HuntTimeRule {
    pub fn overlay(&self, fallback: &Self) -> Self {
        Self {
            timezone: self.timezone.clone().or_else(|| fallback.timezone.clone()),
            date_convention: self.date_convention.clone().or_else(|| fallback.date_convention.clone()),
            year: self.year.or(fallback.year),
        }
    }
}

pub struct HuntTimePolicy {
    resolver: Option<TimezoneResolver>,
    convention: Option<DateConvention>,
    year: Option<i32>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HuntResolvedStamp {
    pub epoch_ms: i64,
    #[serde(default)]
    pub subsec_nanos: u32,
    pub utc_text: String,
    pub status: String,
    pub timezone: Option<String>,
}

#[derive(Debug, Clone)]
pub enum HuntResolutionOutcome {
    Resolved(HuntResolvedStamp),
    AmbiguousDst {
        candidates: [String; 2],
        timezone: String,
        year_supplied: bool,
    },
    NonexistentDst {
        timezone: String,
        year_supplied: bool,
    },
    UnknownTimezone {
        year_supplied: bool,
    },
    UnknownYear,
    InvalidTimestamp,
    MissingTimestamp,
}

fn is_explicit_utc_literal(value: &str) -> bool {
    let upper = value.trim().to_ascii_uppercase();
    upper.ends_with('Z') || upper.ends_with(" UTC") || upper.ends_with(" GMT")
}

impl TimezoneResolver {
    fn apply_outcome(&self, naive: NaiveDateTime) -> Result<DateTime<Utc>, HuntResolutionOutcome> {
        let local_res: LocalResult<DateTime<Utc>> = match self {
            Self::Fixed { offset, .. } => offset.from_local_datetime(&naive).map(|dt| dt.with_timezone(&Utc)),
            Self::Iana { timezone, .. } => timezone.from_local_datetime(&naive).map(|dt| dt.with_timezone(&Utc)),
        };
        match local_res {
            LocalResult::Single(dt) => Ok(dt),
            LocalResult::Ambiguous(a, b) => Err(HuntResolutionOutcome::AmbiguousDst {
                candidates: [
                    a.to_rfc3339_opts(SecondsFormat::AutoSi, true),
                    b.to_rfc3339_opts(SecondsFormat::AutoSi, true),
                ],
                timezone: self.label().to_string(),
                year_supplied: false,
            }),
            LocalResult::None => Err(HuntResolutionOutcome::NonexistentDst {
                timezone: self.label().to_string(),
                year_supplied: false,
            }),
        }
    }
}

impl HuntTimePolicy {
    pub fn new(rule: &HuntTimeRule) -> Result<Self> {
        if let Some(year) = rule.year {
            if !(1900..=9999).contains(&year) { bail!("RFC3164 year must be between 1900 and 9999"); }
        }
        Ok(Self {
            resolver: rule.timezone.as_deref().map(TimezoneResolver::from_answer).transpose()?,
            convention: rule.date_convention.as_deref().map(DateConvention::from_answer).transpose()?,
            year: rule.year,
        })
    }

    pub fn resolve(&self, value: &str, row_num: i64, declared_utc: bool, yearless: bool) -> Option<HuntResolvedStamp> {
        match self.resolve_detailed(value, row_num, declared_utc, yearless, false) {
            HuntResolutionOutcome::Resolved(stamp) => Some(stamp),
            _ => None,
        }
    }

    pub fn resolve_detailed(
        &self,
        value: &str,
        _row_num: i64,
        declared_utc: bool,
        yearless: bool,
        source_rule_applied: bool,
    ) -> HuntResolutionOutcome {
        if value.trim().is_empty() {
            return HuntResolutionOutcome::MissingTimestamp;
        }
        let parsed = if yearless {
            let Some(year) = self.year else {
                return HuntResolutionOutcome::UnknownYear;
            };
            let expanded = format!("{year} {}", value.trim());
            match NaiveDateTime::parse_from_str(&expanded, "%Y %b %e %H:%M:%S") {
                Ok(naive) => ParsedTimestamp::Naive(naive),
                Err(_) => return HuntResolutionOutcome::InvalidTimestamp,
            }
        } else {
            parse_timestamp(value, self.convention)
        };
        let (utc, status, timezone) = match parsed {
            ParsedTimestamp::Blank => return HuntResolutionOutcome::MissingTimestamp,
            ParsedTimestamp::Invalid | ParsedTimestamp::AmbiguousDate => {
                return HuntResolutionOutcome::InvalidTimestamp
            }
            ParsedTimestamp::Absolute { utc, parse_status } => {
                let detailed_status = if parse_status == "epoch" {
                    "recorded_epoch".to_string()
                } else if is_explicit_utc_literal(value) {
                    "explicit_utc".to_string()
                } else {
                    parse_status.to_string()
                };
                (utc, detailed_status, None)
            }
            ParsedTimestamp::Naive(naive) if declared_utc => (
                DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc),
                "source_column_declared_utc".to_string(),
                Some("UTC".into()),
            ),
            ParsedTimestamp::Naive(naive) => {
                let Some(resolver) = self.resolver.as_ref() else {
                    return HuntResolutionOutcome::UnknownTimezone { year_supplied: yearless };
                };
                match resolver.apply_outcome(naive) {
                    Ok(utc) => {
                        let base_status = if source_rule_applied {
                            "source_timezone_resolution"
                        } else {
                            "examiner_supplied_timezone"
                        };
                        let status = if yearless {
                            format!("examiner_supplied_year;{base_status}")
                        } else {
                            base_status.to_string()
                        };
                        (utc, status, Some(resolver.label().to_string()))
                    }
                    Err(HuntResolutionOutcome::AmbiguousDst { candidates, timezone, .. }) => {
                        return HuntResolutionOutcome::AmbiguousDst {
                            candidates,
                            timezone,
                            year_supplied: yearless,
                        };
                    }
                    Err(HuntResolutionOutcome::NonexistentDst { timezone, .. }) => {
                        return HuntResolutionOutcome::NonexistentDst {
                            timezone,
                            year_supplied: yearless,
                        };
                    }
                    Err(other) => return other,
                }
            }
        };
        HuntResolutionOutcome::Resolved(HuntResolvedStamp {
            epoch_ms: utc.timestamp_millis(),
            subsec_nanos: utc.timestamp_subsec_nanos() % 1_000_000,
            utc_text: utc.to_rfc3339_opts(SecondsFormat::AutoSi, true),
            status,
            timezone,
        })
    }
}

/// Reuse only source rules with a valid import/schema binding. Do not copy
/// arbitrary cached _row_time rows or apply one source's timezone to another.
pub(crate) fn validated_hunt_time_rule(conn: &Connection, columns: &[ColumnMeta]) -> Result<(Option<String>, HuntTimeRule)> {
    let Some(binding) = load_row_time_binding(conn)? else {
        return Ok((None, HuntTimeRule::default()));
    };
    require_row_time_binding(conn, columns, &binding.source_column)?;
    let has_examiner_confirmed: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('_row_time_info') WHERE name = 'examiner_confirmed')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    let (rule, confirmed) = if has_examiner_confirmed {
        conn.query_row(
            "SELECT timezone_applied, date_convention, COALESCE(examiner_confirmed, 1) FROM _row_time_info ORDER BY rowid DESC LIMIT 1",
            [],
            |row| {
                Ok((
                    HuntTimeRule { timezone: row.get(0)?, date_convention: row.get(1)?, year: None },
                    row.get::<_, i64>(2)? != 0,
                ))
            },
        )?
    } else {
        let rule = conn.query_row(
            "SELECT timezone_applied, date_convention FROM _row_time_info ORDER BY rowid DESC LIMIT 1",
            [],
            |row| Ok(HuntTimeRule { timezone: row.get(0)?, date_convention: row.get(1)?, year: None }),
        )?;
        (rule, true)
    };
    if !confirmed {
        return Ok((Some(binding.source_column), HuntTimeRule::default()));
    }
    Ok((Some(binding.source_column), rule))
}

pub fn parse_flexible_timestamp(value: &str, default_to_utc: bool) -> (Option<i64>, Option<String>) {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    match parse_timestamp(trimmed, Some(DateConvention::MonthFirst)) {
        ParsedTimestamp::Absolute { utc, .. } => {
            (
                Some(utc.timestamp_millis()),
                Some(utc.to_rfc3339_opts(SecondsFormat::AutoSi, true)),
            )
        }
        ParsedTimestamp::Naive(naive) if default_to_utc => {
            let utc = DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc);
            (
                Some(utc.timestamp_millis()),
                Some(utc.to_rfc3339_opts(SecondsFormat::AutoSi, true)),
            )
        }
        ParsedTimestamp::AmbiguousDate if default_to_utc => {
            if let Some(naive) = parse_naive(trimmed, Some(DateConvention::MonthFirst)) {
                let utc = DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc);
                (
                    Some(utc.timestamp_millis()),
                    Some(utc.to_rfc3339_opts(SecondsFormat::AutoSi, true)),
                )
            } else {
                (None, Some(trimmed.to_string()))
            }
        }
        _ => (None, Some(trimmed.to_string())),
    }
}

fn parse_fixed_offset(value: &str) -> Option<FixedOffset> {
    let clean = value.trim();
    let upper = clean.to_ascii_uppercase();
    if matches!(upper.as_str(), "UTC" | "Z" | "ETC/UTC" | "GMT") {
        return FixedOffset::east_opt(0);
    }

    let mut raw = upper.as_str();
    for prefix in &["UTC", "GMT", "ETC/GMT", "ETC/UTC"] {
        if let Some(stripped) = raw.strip_prefix(prefix) {
            raw = stripped.trim();
            break;
        }
    }

    // Support compound abbreviation and offset like "PDT -5", "PDT -07:00", or "EST -5"
    if let Some((_abbr, remainder)) = raw.split_once(' ') {
        let rem_trimmed = remainder.trim();
        if rem_trimmed.starts_with('+') || rem_trimmed.starts_with('-') {
            raw = rem_trimmed;
        }
    }

    let sign = match raw.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let rest = raw[1..].trim();
    let (hours, minutes) = if let Some((hours, minutes)) = rest.split_once(':') {
        (hours.trim().parse::<i32>().ok()?, minutes.trim().parse::<i32>().ok()?)
    } else if rest.len() == 1 || rest.len() == 2 {
        // Handles single-digit or double-digit hour offsets like "-5", "-05", "+2", "+03"
        (rest.parse::<i32>().ok()?, 0)
    } else if rest.len() == 3 || rest.len() == 4 {
        // Handles "-500", "-0500"
        let split_pos = if rest.len() == 3 { 1 } else { 2 };
        (
            rest[..split_pos].parse::<i32>().ok()?,
            rest[split_pos..].parse::<i32>().ok()?,
        )
    } else {
        return None;
    };
    if hours > 23 || minutes > 59 {
        return None;
    }
    FixedOffset::east_opt(sign * ((hours * 3600) + (minutes * 60)))
}

fn parse_supported_timezone_abbreviation(value: &str) -> Option<(FixedOffset, &'static str)> {
    match value.trim().to_ascii_uppercase().as_str() {
        // North American timezones
        "PDT" => {
            FixedOffset::west_opt(7 * 3600).map(|offset| (offset, "PDT (UTC-07:00 fixed offset)"))
        }
        "PST" => {
            FixedOffset::west_opt(8 * 3600).map(|offset| (offset, "PST (UTC-08:00 fixed offset)"))
        }
        "MDT" => {
            FixedOffset::west_opt(6 * 3600).map(|offset| (offset, "MDT (UTC-06:00 fixed offset)"))
        }
        "MST" => {
            FixedOffset::west_opt(7 * 3600).map(|offset| (offset, "MST (UTC-07:00 fixed offset)"))
        }
        "CDT" => {
            FixedOffset::west_opt(5 * 3600).map(|offset| (offset, "CDT (UTC-05:00 fixed offset)"))
        }
        "CST" => {
            FixedOffset::west_opt(6 * 3600).map(|offset| (offset, "CST (UTC-06:00 fixed offset)"))
        }
        "EDT" => {
            FixedOffset::west_opt(4 * 3600).map(|offset| (offset, "EDT (UTC-04:00 fixed offset)"))
        }
        "EST" => {
            FixedOffset::west_opt(5 * 3600).map(|offset| (offset, "EST (UTC-05:00 fixed offset)"))
        }
        "AKDT" => {
            FixedOffset::west_opt(8 * 3600).map(|offset| (offset, "AKDT (UTC-08:00 fixed offset)"))
        }
        "AKST" => {
            FixedOffset::west_opt(9 * 3600).map(|offset| (offset, "AKST (UTC-09:00 fixed offset)"))
        }
        "HST" => {
            FixedOffset::west_opt(10 * 3600).map(|offset| (offset, "HST (UTC-10:00 fixed offset)"))
        }
        // European timezones
        "WET" => {
            FixedOffset::east_opt(0).map(|offset| (offset, "WET (UTC+00:00 fixed offset)"))
        }
        "WEST" | "BST" => {
            FixedOffset::east_opt(1 * 3600).map(|offset| (offset, "BST/WEST (UTC+01:00 fixed offset)"))
        }
        "CET" => {
            FixedOffset::east_opt(1 * 3600).map(|offset| (offset, "CET (UTC+01:00 fixed offset)"))
        }
        "CEST" => {
            FixedOffset::east_opt(2 * 3600).map(|offset| (offset, "CEST (UTC+02:00 fixed offset)"))
        }
        "EET" => {
            FixedOffset::east_opt(2 * 3600).map(|offset| (offset, "EET (UTC+02:00 fixed offset)"))
        }
        "EEST" => {
            FixedOffset::east_opt(3 * 3600).map(|offset| (offset, "EEST (UTC+03:00 fixed offset)"))
        }
        // Australian timezones
        "AWST" => {
            FixedOffset::east_opt(8 * 3600).map(|offset| (offset, "AWST (UTC+08:00 fixed offset)"))
        }
        "ACST" => {
            FixedOffset::east_opt(9 * 3600 + 1800).map(|offset| (offset, "ACST (UTC+09:30 fixed offset)"))
        }
        "ACDT" => {
            FixedOffset::east_opt(10 * 3600 + 1800).map(|offset| (offset, "ACDT (UTC+10:30 fixed offset)"))
        }
        "AEST" => {
            FixedOffset::east_opt(10 * 3600).map(|offset| (offset, "AEST (UTC+10:00 fixed offset)"))
        }
        "AEDT" => {
            FixedOffset::east_opt(11 * 3600).map(|offset| (offset, "AEDT (UTC+11:00 fixed offset)"))
        }
        _ => None,
    }
}

fn local_result_to_utc<Tz: TimeZone>(
    result: LocalResult<DateTime<Tz>>,
    source_text: &str,
    row_num: i64,
    zone_label: &str,
) -> Result<DateTime<Utc>> {
    match result {
        LocalResult::Single(value) => Ok(value.with_timezone(&Utc)),
        LocalResult::Ambiguous(_, _) => bail!(
            "row {row_num} timestamp '{source_text}' is ambiguous in {zone_label}; supply a fixed UTC offset"
        ),
        LocalResult::None => bail!(
            "row {row_num} timestamp '{source_text}' does not exist in {zone_label}; supply a fixed UTC offset"
        ),
    }
}

fn push_sample(samples: &mut Vec<String>, value: &str) {
    if samples.len() < 5 {
        samples.push(value.to_string());
    }
}

fn table_exists(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [table],
        |row| row.get::<_, i64>(0),
    )
    .map(|value| value != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    struct TestDbFile(PathBuf);

    impl TestDbFile {
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDbFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            for suffix in ["-journal", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
            }
        }
    }

    pub(super) fn setup_with_timestamp(values: &[&str]) -> (Connection, Vec<ColumnMeta>) {
        let conn = Connection::open_in_memory().unwrap();
        let columns = vec![
            ColumnMeta {
                sql_name: "timegenerated".into(),
                original_name: "TimeGenerated".into(),
                col_index: 0,
                inferred_type: "text".into(),
            },
            ColumnMeta {
                sql_name: "account".into(),
                original_name: "Account".into(),
                col_index: 1,
                inferred_type: "text".into(),
            },
        ];
        db::create_schema(&conn, &columns).unwrap();
        db::create_column_roles_table(&conn).unwrap();
        conn.execute(
            "INSERT INTO _column_roles (role, sql_name, confidence, status, reasons_json)
             VALUES ('timestamp', 'timegenerated', 1.0, 'confirmed', '[]')",
            [],
        )
        .unwrap();
        for (idx, value) in values.iter().enumerate() {
            conn.execute(
                "INSERT INTO rows (row_num, timegenerated, account) VALUES (?1, ?2, 'alice')",
                rusqlite::params![(idx as i64) + 1, value],
            )
            .unwrap();
        }
        (conn, columns)
    }

    fn setup_file_with_naive_timestamps(row_count: i64) -> (TestDbFile, Vec<ColumnMeta>) {
        let unique = ROW_TIME_BUILD_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "log-parser-row-time-{}-{}-{unique}.sqlite3",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mut conn = db::open(&path).unwrap();
        let columns = vec![
            ColumnMeta {
                sql_name: "timegenerated".into(),
                original_name: "TimeGenerated".into(),
                col_index: 0,
                inferred_type: "text".into(),
            },
            ColumnMeta {
                sql_name: "account".into(),
                original_name: "Account".into(),
                col_index: 1,
                inferred_type: "text".into(),
            },
        ];
        db::create_schema(&conn, &columns).unwrap();
        db::create_column_roles_table(&conn).unwrap();
        conn.execute(
            "INSERT INTO _column_roles (role, sql_name, confidence, status, reasons_json)
             VALUES ('timestamp', 'timegenerated', 1.0, 'confirmed', '[]')",
            [],
        )
        .unwrap();
        conn.execute_batch(
            "CREATE TABLE _test_audit (
                id INTEGER PRIMARY KEY,
                action TEXT NOT NULL
             );",
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        {
            let mut insert = tx
                .prepare(
                    "INSERT INTO rows (row_num, timegenerated, account)
                     VALUES (?1, '2026-01-01 02:30:00', 'alice')",
                )
                .unwrap();
            for row_num in 1..=row_count {
                insert.execute([row_num]).unwrap();
            }
        }
        tx.commit().unwrap();
        drop(conn);
        (TestDbFile(path), columns)
    }

    fn inactive_row_time_table_count(conn: &Connection) -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'table'
               AND (name GLOB '_row_time_stage_*'
                    OR name GLOB '_row_time_previous_*')",
            [],
            |row| row.get(0),
        )
        .unwrap()
    }

    #[test]
    fn normalizes_iso8601_offsets_to_utc_epoch_ms() {
        let (mut conn, columns) = setup_with_timestamp(&["2026-01-01T02:30:00+02:00"]);

        let analysis = analyze_confirmed_timestamp_column(&conn, &columns).unwrap();
        assert!(!analysis.needs_timezone);
        assert_eq!(analysis.explicit_count, 1);

        let summary = normalize_confirmed_timestamp_column(&mut conn, &columns, None).unwrap();
        assert_eq!(summary.rows_written, 1);

        let (epoch_ms, utc_text): (i64, String) = conn
            .query_row(
                "SELECT epoch_ms, utc_text FROM _row_time WHERE row_num = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let expected = Utc
            .with_ymd_and_hms(2026, 1, 1, 0, 30, 0)
            .single()
            .unwrap()
            .timestamp_millis();
        assert_eq!(epoch_ms, expected);
        assert_eq!(utc_text, "2026-01-01T00:30:00Z");
    }

    #[test]
    fn high_confidence_automatic_timestamp_mapping_does_not_need_confirmation() {
        let (mut conn, columns) = setup_with_timestamp(&["2026-01-01T02:30:00+02:00"]);
        conn.execute(
            "UPDATE _column_roles
             SET confidence = 0.93, status = 'suggested'
             WHERE role = 'timestamp'",
            [],
        )
        .unwrap();

        let analysis = analyze_confirmed_timestamp_column(&conn, &columns).unwrap();
        assert_eq!(analysis.timestamp_column, "timegenerated");
        assert!(!analysis.needs_timezone);
        let normalized = normalize_confirmed_timestamp_column(&mut conn, &columns, None).unwrap();
        assert_eq!(normalized.rows_written, 1);
    }

    #[test]
    fn weak_automatic_timestamp_mapping_requests_a_data_mapping_choice() {
        let (conn, columns) = setup_with_timestamp(&["2026-01-01T02:30:00+02:00"]);
        conn.execute(
            "UPDATE _column_roles
             SET confidence = 0.40, status = 'suggested'
             WHERE role = 'timestamp'",
            [],
        )
        .unwrap();

        let error = analyze_confirmed_timestamp_column(&conn, &columns).unwrap_err();
        assert!(error.to_string().contains("Data mapping"));
    }

    #[test]
    fn naive_timestamps_are_flagged_ambiguous_without_examiner_timezone() {
        let (mut conn, columns) = setup_with_timestamp(&["2026-01-01 02:30:00"]);

        let analysis = analyze_confirmed_timestamp_column(&conn, &columns).unwrap();
        assert!(analysis.needs_timezone);
        assert_eq!(analysis.naive_count, 1);

        let err = normalize_confirmed_timestamp_column(&mut conn, &columns, None)
            .expect_err("naive timestamps must not be normalized without examiner input");
        assert!(err.to_string().contains("supply a source UTC offset"));
    }

    #[test]
    fn examiner_fixed_offset_normalizes_naive_timestamps() {
        let (mut conn, columns) = setup_with_timestamp(&["2026-01-01 02:30:00"]);

        let summary =
            normalize_confirmed_timestamp_column(&mut conn, &columns, Some("+02:00")).unwrap();
        assert_eq!(summary.rows_written, 1);
        assert_eq!(summary.timezone_applied.as_deref(), Some("+02:00"));

        let epoch_ms: i64 = conn
            .query_row(
                "SELECT epoch_ms FROM _row_time WHERE row_num = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let expected = Utc
            .with_ymd_and_hms(2026, 1, 1, 0, 30, 0)
            .single()
            .unwrap()
            .timestamp_millis();
        assert_eq!(epoch_ms, expected);
    }

    #[test]
    fn examiner_pdt_abbreviation_is_audited_as_fixed_utc_minus_seven() {
        let (mut conn, columns) = setup_with_timestamp(&["2026-10-04 22:12:00"]);

        let summary =
            normalize_confirmed_timestamp_column(&mut conn, &columns, Some("PDT")).unwrap();
        assert_eq!(summary.rows_written, 1);
        assert_eq!(
            summary.timezone_applied.as_deref(),
            Some("PDT (UTC-07:00 fixed offset)")
        );

        let utc_text: String = conn
            .query_row(
                "SELECT utc_text FROM _row_time WHERE row_num = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(utc_text, "2026-10-05T05:12:00Z");
    }

    #[test]
    fn infers_month_first_from_unambiguous_us_values() {
        let (mut conn, columns) = setup_with_timestamp(&["03/14/2026 01:00", "03/04/2026 02:00"]);

        let analysis = analyze_confirmed_timestamp_column(&conn, &columns).unwrap();
        assert_eq!(
            analysis.inferred_date_convention.as_deref(),
            Some("month_first")
        );
        assert!(!analysis.needs_date_convention);
        let summary =
            normalize_timestamp_column_with_options(&mut conn, &columns, Some("UTC"), None)
                .unwrap();
        assert_eq!(
            summary.date_convention_applied.as_deref(),
            Some("month_first")
        );
        let utc_text: String = conn
            .query_row(
                "SELECT utc_text FROM _row_time WHERE row_num = 2",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(utc_text, "2026-03-04T02:00:00Z");
        let stored: String = conn
            .query_row("SELECT date_convention FROM _row_time_info", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(stored, "month_first");
    }

    #[test]
    fn infers_day_first_from_unambiguous_european_values() {
        let (mut conn, columns) = setup_with_timestamp(&["14/03/2026 01:00", "03/04/2026 02:00"]);

        let analysis = analyze_confirmed_timestamp_column(&conn, &columns).unwrap();
        assert_eq!(
            analysis.inferred_date_convention.as_deref(),
            Some("day_first")
        );
        assert!(!analysis.needs_date_convention);
        normalize_timestamp_column_with_options(&mut conn, &columns, Some("UTC"), None).unwrap();
        let utc_text: String = conn
            .query_row(
                "SELECT utc_text FROM _row_time WHERE row_num = 2",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(utc_text, "2026-04-03T02:00:00Z");
    }

    #[test]
    fn ambiguous_slash_date_requires_convention_even_with_timezone() {
        let (mut conn, columns) = setup_with_timestamp(&["03/04/2026 02:00"]);

        let analysis = analyze_confirmed_timestamp_column(&conn, &columns).unwrap();
        assert!(analysis.needs_date_convention);
        assert!(analysis.needs_timezone);
        let error = normalize_timestamp_column_with_options(&mut conn, &columns, Some("UTC"), None)
            .expect_err("timezone must not silently choose the date order");
        assert!(error.to_string().contains("date_convention"));

        let summary = normalize_timestamp_column_with_options(
            &mut conn,
            &columns,
            Some("UTC"),
            Some("month_first"),
        )
        .unwrap();
        assert_eq!(
            summary.date_convention_applied.as_deref(),
            Some("month_first")
        );
    }

    #[test]
    fn mixed_unambiguous_slash_conventions_are_rejected() {
        let (mut conn, columns) = setup_with_timestamp(&["03/14/2026 01:00", "14/03/2026 01:00"]);

        let analysis = analyze_confirmed_timestamp_column(&conn, &columns).unwrap();
        assert!(analysis.needs_date_convention);
        let error = normalize_timestamp_column_with_options(
            &mut conn,
            &columns,
            Some("UTC"),
            Some("month_first"),
        )
        .expect_err("conflicting source conventions cannot be normalized safely");
        assert!(error.to_string().contains("mixes unambiguous"));
    }

    #[test]
    fn normalization_releases_writer_lock_between_batches_and_publishes_atomically() {
        let row_count = (ROW_TIME_BATCH_ROWS as i64) + 1;
        let (db_file, columns) = setup_file_with_naive_timestamps(row_count);
        let mut initial = db::open(db_file.path()).unwrap();
        normalize_timestamp_column_with_options(&mut initial, &columns, Some("UTC"), None).unwrap();
        drop(initial);

        let normalize_path = db_file.path().to_path_buf();
        let normalize_columns = columns.clone();
        let (paused_tx, paused_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let normalize_thread = thread::spawn(move || {
            let mut conn = db::open(&normalize_path).unwrap();
            let mut paused = false;
            normalize_timestamp_column_with_progress(
                &mut conn,
                &normalize_columns,
                Some("+02:00"),
                None,
                |rows_read, _| {
                    if rows_read >= ROW_TIME_BATCH_ROWS as i64 && !paused {
                        paused = true;
                        paused_tx.send(()).unwrap();
                        resume_rx.recv().unwrap();
                    }
                    Ok(())
                },
            )
        });

        paused_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("normalization should pause after its first committed batch");
        let observer = db::open(db_file.path()).unwrap();
        let still_published: String = observer
            .query_row(
                "SELECT utc_text FROM _row_time WHERE row_num = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(still_published, "2026-01-01T02:30:00Z");
        observer
            .execute("INSERT INTO _test_audit (action) VALUES ('accepted')", [])
            .expect("timestamp normalization must not retain a write transaction between batches");
        resume_tx.send(()).unwrap();

        let summary = normalize_thread.join().unwrap().unwrap();
        assert_eq!(summary.rows_read, row_count);
        assert_eq!(summary.rows_written, row_count);
        let newly_published: String = observer
            .query_row(
                "SELECT utc_text FROM _row_time WHERE row_num = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(newly_published, "2026-01-01T00:30:00Z");
        let stored_timezone: String = observer
            .query_row("SELECT timezone_applied FROM _row_time_info", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(stored_timezone, "+02:00");
        let audit_count: i64 = observer
            .query_row("SELECT COUNT(*) FROM _test_audit", [], |row| row.get(0))
            .unwrap();
        assert_eq!(audit_count, 1);
        assert_eq!(inactive_row_time_table_count(&observer), 0);
    }

    #[test]
    fn failed_staged_normalization_preserves_previous_result_and_cleans_up() {
        let row_count = (ROW_TIME_BATCH_ROWS as i64) + 1;
        let (db_file, columns) = setup_file_with_naive_timestamps(row_count);
        let mut conn = db::open(db_file.path()).unwrap();
        normalize_timestamp_column_with_options(&mut conn, &columns, Some("UTC"), None).unwrap();

        let error = normalize_timestamp_column_with_progress(
            &mut conn,
            &columns,
            Some("+02:00"),
            None,
            |rows_read, _| {
                if rows_read >= ROW_TIME_BATCH_ROWS as i64 {
                    return Err(anyhow::anyhow!("injected failure after committed batch"));
                }
                Ok(())
            },
        )
        .expect_err("injected staging failure must abort normalization");
        assert!(error.to_string().contains("injected failure"));

        let still_published: String = conn
            .query_row(
                "SELECT utc_text FROM _row_time WHERE row_num = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(still_published, "2026-01-01T02:30:00Z");
        let stored_timezone: String = conn
            .query_row("SELECT timezone_applied FROM _row_time_info", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(stored_timezone, "UTC");
        assert_eq!(inactive_row_time_table_count(&conn), 0);
    }

    #[test]
    fn older_paused_normalization_cannot_overwrite_newer_publication() {
        let row_count = (ROW_TIME_BATCH_ROWS as i64) + 1;
        let (db_file, columns) = setup_file_with_naive_timestamps(row_count);
        let older_path = db_file.path().to_path_buf();
        let older_columns = columns.clone();
        let (paused_tx, paused_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let older = thread::spawn(move || {
            let mut conn = db::open(&older_path).unwrap();
            let mut paused = false;
            normalize_timestamp_column_with_progress(
                &mut conn,
                &older_columns,
                Some("+02:00"),
                None,
                |rows_read, _| {
                    if rows_read >= ROW_TIME_BATCH_ROWS as i64 && !paused {
                        paused = true;
                        paused_tx.send(()).unwrap();
                        resume_rx.recv().unwrap();
                    }
                    Ok(())
                },
            )
        });

        paused_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("older operation must pause after its claim and first staged batch");
        let mut newer_conn = db::open(db_file.path()).unwrap();
        let newer =
            normalize_timestamp_column_with_options(&mut newer_conn, &columns, Some("UTC"), None)
                .unwrap();
        assert_eq!(newer.rows_written, row_count);
        resume_tx.send(()).unwrap();

        let older_error = older.join().unwrap().unwrap_err();
        assert!(older_error.to_string().contains("superseded"));
        let (utc_text, timezone): (String, String) = newer_conn
            .query_row(
                "SELECT t.utc_text, i.timezone_applied
                 FROM _row_time t CROSS JOIN _row_time_info i
                 WHERE t.row_num = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(utc_text, "2026-01-01T02:30:00Z");
        assert_eq!(timezone, "UTC");
        assert_eq!(inactive_row_time_table_count(&newer_conn), 0);
        let operation_count: i64 = newer_conn
            .query_row("SELECT COUNT(*) FROM _row_time_operation", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(operation_count, 0);
    }

    #[test]
    fn reopen_reclaims_interrupted_stage_and_backup_without_touching_active_time() {
        let (db_file, columns) = setup_file_with_naive_timestamps(1);
        let mut conn = db::open(db_file.path()).unwrap();
        normalize_timestamp_column_with_options(&mut conn, &columns, Some("UTC"), None).unwrap();
        let active_before: String = conn
            .query_row(
                "SELECT utc_text FROM _row_time WHERE row_num = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();

        let stage_name = unique_row_time_object_name("_row_time_stage");
        let index_name = unique_row_time_object_name("idx_row_time_stage_epoch");
        let claim = db::begin_row_time_operation(&mut conn, &stage_name, &index_name).unwrap();
        conn.execute(
            &format!(
                "INSERT INTO {} (row_num, epoch_ms, utc_text, source_text, parse_status)
                 VALUES (1, 1, 'interrupted', 'interrupted', 'test')",
                db::quote_ident(claim.stage_name())
            ),
            [],
        )
        .unwrap();
        let backup_name = unique_row_time_object_name("_row_time_previous");
        conn.execute_batch(&format!(
            "CREATE TABLE {} AS SELECT * FROM _row_time",
            db::quote_ident(&backup_name)
        ))
        .unwrap();
        assert!(db::set_row_time_operation_backup(&conn, &claim, &backup_name).unwrap());

        // Dropping the claim unregisters the in-process live token but deliberately leaves the
        // persisted operation and objects, matching an unwind/crash before normal retirement.
        drop(claim);
        drop(conn);
        let reopened = db::open(db_file.path()).unwrap();
        let active_after: String = reopened
            .query_row(
                "SELECT utc_text FROM _row_time WHERE row_num = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(active_after, active_before);
        assert_eq!(inactive_row_time_table_count(&reopened), 0);
        let operation_count: i64 = reopened
            .query_row("SELECT COUNT(*) FROM _row_time_operation", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(operation_count, 0);
    }

    #[test]
    fn row_time_binding_detects_wrong_column_stale_rows_and_old_tables() {
        let (mut conn, columns) = setup_with_timestamp(&["2026-01-01T00:00:00Z"]);
        normalize_confirmed_timestamp_column(&mut conn, &columns, None).unwrap();
        assert!(row_time_is_bound_to(&conn, &columns, "timegenerated").unwrap());
        assert!(!row_time_is_bound_to(&conn, &columns, "account").unwrap());
        let wrong = require_row_time_binding(&conn, &columns, "account").unwrap_err();
        assert!(wrong
            .to_string()
            .contains("bound to column 'timegenerated'"));

        conn.execute(
            "INSERT INTO rows (row_num, timegenerated, account)
             VALUES (2, '2026-01-02T00:00:00Z', 'alice')",
            [],
        )
        .unwrap();
        assert!(!row_time_is_bound_to(&conn, &columns, "timegenerated").unwrap());
        assert!(require_row_time_binding(&conn, &columns, "timegenerated")
            .unwrap_err()
            .to_string()
            .contains("stale"));

        conn.execute("DELETE FROM _row_time_info", []).unwrap();
        assert!(!row_time_is_bound_to(&conn, &columns, "timegenerated").unwrap());
        assert!(require_row_time_binding(&conn, &columns, "timegenerated")
            .unwrap_err()
            .to_string()
            .contains("metadata is missing"));
    }

    #[test]
    fn timezone_resolver_parses_flexible_offsets_and_abbreviations() {
        // Direct abbreviations
        let pdt = TimezoneResolver::from_answer("PDT").expect("PDT should parse");
        assert_eq!(pdt.label(), "PDT (UTC-07:00 fixed offset)");

        let est = TimezoneResolver::from_answer("EST").expect("EST should parse");
        assert_eq!(est.label(), "EST (UTC-05:00 fixed offset)");

        let edt = TimezoneResolver::from_answer("EDT").expect("EDT should parse");
        assert_eq!(edt.label(), "EDT (UTC-04:00 fixed offset)");

        // Numeric offsets with various formats
        let single_digit_minus = TimezoneResolver::from_answer("-5").expect("-5 should parse");
        assert!(single_digit_minus.label().contains("-5"));

        let single_digit_plus = TimezoneResolver::from_answer("+2").expect("+2 should parse");
        assert!(single_digit_plus.label().contains("+2"));

        let utc_offset = TimezoneResolver::from_answer("UTC-5").expect("UTC-5 should parse");
        assert!(utc_offset.label().contains("-5"));

        let colon_offset = TimezoneResolver::from_answer("-05:00").expect("-05:00 should parse");
        assert_eq!(colon_offset.label(), "-05:00");

        // Compound abbreviation and offset e.g. "PDT -5"
        let compound = TimezoneResolver::from_answer("PDT -5").expect("PDT -5 should parse");
        assert!(compound.label().contains("-5"));

        // Applying offset to naive datetime produces correct UTC
        let naive = NaiveDate::from_ymd_opt(2026, 11, 20)
            .unwrap()
            .and_hms_opt(15, 30, 0)
            .unwrap();
        let utc_from_minus_5 = single_digit_minus.apply(naive, "2026-11-20 15:30:00", 1).unwrap();
        assert_eq!(utc_from_minus_5.format("%Y-%m-%dT%H:%M:%SZ").to_string(), "2026-11-20T20:30:00Z");

        let utc_from_compound = compound.apply(naive, "2026-11-20 15:30:00", 1).unwrap();
        assert_eq!(utc_from_compound.format("%Y-%m-%dT%H:%M:%SZ").to_string(), "2026-11-20T20:30:00Z");
    }
}

#[cfg(test)]
mod hunt_time_policy_tests {
    use super::*;
    #[test]
    fn hunt_policy_preserves_absolute_and_resolves_examiner_local_dates() {
        let rule = HuntTimeRule { timezone: Some("Europe/Berlin".into()), date_convention: Some("day_first".into()), year: Some(2026) };
        let policy = HuntTimePolicy::new(&rule).unwrap();
        assert_eq!(policy.resolve("2026-07-01 12:00:00", 1, false, false).unwrap().utc_text, "2026-07-01T10:00:00Z");
        assert_eq!(policy.resolve("2026-12-01 12:00:00", 1, false, false).unwrap().utc_text, "2026-12-01T11:00:00Z");
        assert_eq!(policy.resolve("2026-07-01T12:00:00Z", 1, false, false).unwrap().utc_text, "2026-07-01T12:00:00Z");
        assert_eq!(policy.resolve("Dec  4 12:00:00", 1, false, true).unwrap().utc_text, "2026-12-04T11:00:00Z");
        assert!(policy.resolve("2026-10-25 02:30:00", 1, false, false).is_none());
        let none = HuntTimePolicy::new(&HuntTimeRule::default()).unwrap();
        assert!(none.resolve("2026-07-01 12:00:00", 1, false, false).is_none());
        assert!(none.resolve("Dec  4 12:00:00", 1, false, true).is_none());
    }

    #[test]
    fn auto_fallback_normalization_does_not_override_workspace_hunt_rule() {
        let (mut conn, columns) = super::tests::setup_with_timestamp(&["2026-07-01 12:00:00"]);
        normalize_timestamp_column_auto_fallback(&mut conn, &columns, Some("UTC"), Some("month_first")).unwrap();
        let (col, stored) = validated_hunt_time_rule(&conn, &columns).unwrap();
        assert_eq!(col.as_deref(), Some("timegenerated"));
        assert!(stored.timezone.is_none());
        assert!(stored.date_convention.is_none());

        let workspace = HuntTimeRule { timezone: Some("Europe/Berlin".into()), date_convention: Some("day_first".into()), year: None };
        let effective = stored.overlay(&workspace);
        assert_eq!(effective.timezone.as_deref(), Some("Europe/Berlin"));
        assert_eq!(effective.date_convention.as_deref(), Some("day_first"));

        normalize_timestamp_column_with_options(&mut conn, &columns, Some("America/New_York"), Some("month_first")).unwrap();
        let (_, confirmed) = validated_hunt_time_rule(&conn, &columns).unwrap();
        assert_eq!(confirmed.timezone.as_deref(), Some("America/New_York"));
        assert_eq!(confirmed.overlay(&workspace).timezone.as_deref(), Some("America/New_York"));
    }
}
