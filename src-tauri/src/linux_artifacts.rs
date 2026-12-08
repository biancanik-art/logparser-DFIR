//! Offline parsers for common Linux binary triage artifacts. All original
//! evidence is opened read-only. The SQLite reader operates on a scratch copy.
//! References: https://man7.org/linux/man-pages/man5/utmp.5.html
//! https://systemd.io/JOURNAL_FILE_FORMAT/
//! Layout-dependent records carry their assumed ABI and byte offset.

use super::{open_path_decompressed_reader, BinaryStringStream, RecordResult, RecordStream, UniversalFormat, CompressionKind, compression_and_inner_name};
use anyhow::{anyhow, bail, ensure, Context, Result};
use chrono::{TimeZone, Utc};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::mpsc::{self, SyncSender};

const MAX_DECODE_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_JOURNAL_OBJECT: u64 = 64 * 1024 * 1024;
const MAX_JOURNAL_ENTRY: usize = 64 * 1024 * 1024;

pub(super) struct ArtifactStream { rx: mpsc::Receiver<RecordResult> }
impl RecordStream for ArtifactStream {
    fn next_record(&mut self) -> Option<RecordResult> { self.rx.recv().ok() }
}
impl ArtifactStream {
    pub(super) fn new(path: &Path, format: UniversalFormat) -> Result<Self> {
        let path = path.to_path_buf();
        let (tx, rx) = mpsc::sync_channel(128);
        std::thread::spawn(move || {
            let result = match format {
                UniversalFormat::LinuxLogin => read_login(&path, false, &tx),
                UniversalFormat::LinuxLastlog => read_login(&path, true, &tx),
                UniversalFormat::SystemdJournal => read_journal(&path, &tx),
                UniversalFormat::SqliteArtifact => read_sqlite(&path, &tx),
                _ => Err(anyhow!("unexpected artifact format")),
            };
            if let Err(e) = result {
                if tx.send(Err((format!("Structured artifact coverage incomplete: {e:#}; attempting raw strings"), String::new()))).is_err() { return; }
                if let Ok(mut stream) = BinaryStringStream::new(&path) {
                    while let Some(record) = stream.next_record() {
                        if tx.send(record).is_err() { return; }
                    }
                }
            }
        });
        Ok(Self { rx })
    }
}
fn emit(tx: &SyncSender<RecordResult>, fields: HashMap<String, String>, raw: String) -> Result<()> {
    tx.send(Ok((fields, raw))).map_err(|_| anyhow!("artifact consumer closed"))
}
fn warn(tx: &SyncSender<RecordResult>, error: String, raw: String) -> Result<()> {
    tx.send(Err((error, raw))).map_err(|_| anyhow!("artifact consumer closed"))
}
fn field(fields: &mut HashMap<String, String>, name: &str, value: impl ToString) {
    fields.insert(name.into(), value.to_string());
}
fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}
fn u64le(bytes: &[u8], offset: usize) -> u64 { u64::from_le_bytes(bytes[offset..offset+8].try_into().unwrap()) }
fn u32le(bytes: &[u8], offset: usize) -> u32 { u32::from_le_bytes(bytes[offset..offset+4].try_into().unwrap()) }
fn i32le(bytes: &[u8], offset: usize) -> i32 { i32::from_le_bytes(bytes[offset..offset+4].try_into().unwrap()) }
fn stamp(fields: &mut HashMap<String,String>, sec: i64, nanos: u32) {
    if sec > 0 {
        if let Some(dt) = Utc.timestamp_opt(sec, nanos).single() {
            field(fields, "timestamp", dt.to_rfc3339());
            field(fields, "stamp_status", "recorded_epoch");
            return;
        }
    }
    field(fields, "stamp_status", "unresolved_epoch");
}

/// Supported ABI: little-endian glibc compat32 time layout. This is common
/// on x86 Linux; it is not universal. Invalid records trigger raw fallback.
/// lastlog UID is the record index, not an asserted username.
fn read_login(path: &Path, lastlog: bool, tx: &SyncSender<RecordResult>) -> Result<()> {
    let width = if lastlog { 292 } else { 384 };
    let mut reader = BufReader::new(open_path_decompressed_reader(path)?);
    let mut buf = vec![0u8; width];
    let mut index = 0u64;
    let mut invalid = 0u64;
    loop {
        let n = reader.read(&mut buf[..1])?;
        if n == 0 { break; }
        reader.read_exact(&mut buf[1..]).context("truncated login record")?;
        let offset = index.checked_mul(width as u64).ok_or_else(|| anyhow!("offset overflow"))?;
        ensure!(offset < MAX_DECODE_BYTES, "login decoded byte limit reached");
        let uid = index;
        index += 1;
        if buf.iter().all(|&b| b == 0) { continue; }
        let mut fields = HashMap::new();
        field(&mut fields,"norm_platform","Linux");
        field(&mut fields,"artifact_kind","parsed_binary_record");
        field(&mut fields,"layout_status","glibc_compat32_little_endian_assumed");
        field(&mut fields,"byte_offset",offset);
        field(&mut fields,"source_record_num",index);
        let source = if lastlog { "lastlog" } else { "utmp/wtmp/btmp" };
        field(&mut fields,"norm_log_source",source);
        if lastlog {
            let sec = i32le(&buf,0);
            let line = cstr(&buf[4..36]);
            let host = cstr(&buf[36..292]);
            if sec < 0 || (sec == 0 && (!line.is_empty() || !host.is_empty())) {
                invalid += 1;
                warn(tx,format!("Invalid compat32 lastlog record at {offset}"),String::from_utf8_lossy(&buf).into_owned())?;
                continue;
            }
            field(&mut fields,"uid",uid);
            field(&mut fields,"terminal",line);
            field(&mut fields,"remote_host",host);
            stamp(&mut fields, sec as i64, 0);
        } else {
            let typ = u16::from_le_bytes(buf[0..2].try_into().unwrap());
            let sec = i32le(&buf,340);
            let usec = i32le(&buf,344);
            if typ > 9 || sec < 0 || !(0..1_000_000).contains(&usec) {
                invalid += 1;
                warn(tx,format!("Invalid compat32 utmp record at {offset}"),String::from_utf8_lossy(&buf).into_owned())?;
                continue;
            }
            field(&mut fields,"ut_type",typ);
            field(&mut fields,"pid",i32le(&buf,4));
            field(&mut fields,"terminal",cstr(&buf[8..40]));
            field(&mut fields,"ut_id",cstr(&buf[40..44]));
            field(&mut fields,"user",cstr(&buf[44..76]));
            field(&mut fields,"remote_host",cstr(&buf[76..332]));
            field(&mut fields,"session_id",i32le(&buf,336));
            let addr = &buf[348..364];
            if addr.iter().any(|&b| b != 0) {
                let ip = if addr[4..].iter().all(|&b| b == 0) {
                    std::net::IpAddr::from([addr[0],addr[1],addr[2],addr[3]])
                } else {
                    std::net::IpAddr::from(<[u8;16]>::try_from(addr).unwrap())
                };
                field(&mut fields,"ip",ip);
            }
            stamp(&mut fields,sec as i64,(usec as u32)*1000);
        }
        let raw = serde_json::to_string(&fields)?;
        emit(tx,fields,raw)?;
    }
    ensure!(invalid == 0, "{invalid} records did not fit the assumed login ABI");
    Ok(())
}

/// Stages a decompressed file for seek-based parsers. Scratch files are not
/// evidence originals; their lifetime is controlled by TempDir.
fn stage(path: &Path, dest: &Path) -> Result<()> {
    let mut input = open_path_decompressed_reader(path)?;
    let mut output = File::create(dest)?;
    let copied = std::io::copy(&mut input.by_ref().take(MAX_DECODE_BYTES+1),&mut output)?;
    ensure!(copied <= MAX_DECODE_BYTES,"decoded byte budget exceeded");
    Ok(())
}

fn read_object_header(file: &mut File, offset: u64, limit: u64) -> Result<(u8,u8,u64)> {
    ensure!(offset % 8 == 0 && offset.checked_add(16).is_some_and(|end| end <= limit), "invalid journal object offset {offset}");
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = [0u8;16];
    file.read_exact(&mut buf)?;
    let size = u64le(&buf,8);
    ensure!(size >= 16 && offset.checked_add(size).is_some_and(|end| end <= limit), "invalid journal object size at {offset}");
    Ok((buf[0],buf[1],size))
}
fn object_bytes(file: &mut File, offset: u64, size: u64) -> Result<Vec<u8>> {
    ensure!(size <= MAX_JOURNAL_OBJECT, "journal object byte limit at {offset}");
    file.seek(SeekFrom::Start(offset))?;
    let mut data = vec![0;size as usize];
    file.read_exact(&mut data)?;
    Ok(data)
}
fn bounded_decode(mut reader: impl Read) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    reader.by_ref().take(MAX_JOURNAL_OBJECT+1).read_to_end(&mut out)?;
    ensure!(out.len() as u64 <= MAX_JOURNAL_OBJECT,"journal decoded payload exceeds limit");
    Ok(out)
}
fn data_payload(file: &mut File, offset: u64, limit: u64, compact: bool) -> Result<Vec<u8>> {
    let (kind, flags, size) = read_object_header(file,offset,limit)?;
    ensure!(kind == 1,"journal entry references non-DATA object at {offset}");
    let header = if compact {72} else {64};
    ensure!(size >= header,"short journal DATA object");
    let bytes = object_bytes(file,offset,size)?;
    let payload = &bytes[header as usize..];
    match flags {
        0 => Ok(payload.to_vec()),
        1 => bounded_decode(lzma_rust2::XzReader::new(payload,true)),
        2 => {
            ensure!(payload.len() >= 8,"short LZ4 DATA payload");
            let size = u64le(payload,0);
            ensure!(size <= MAX_JOURNAL_OBJECT,"LZ4 DATA decoded size exceeds limit");
            Ok(lz4_flex::block::decompress(&payload[8..],size as usize)?)
        }
        4 => bounded_decode(zstd::stream::read::Decoder::new(payload)?),
        _ => bail!("unknown or multiple journal compression flags {flags}"),
    }
}

fn read_journal(path: &Path, tx: &SyncSender<RecordResult>) -> Result<()> {
    let scratch = tempfile::tempdir()?;
    let staged = scratch.path().join("journal");
    let mut file = if compression_and_inner_name(path).0 == CompressionKind::None { File::open(path)? }
        else { stage(path,&staged)?; File::open(staged)? };
    let length = file.metadata()?.len();
    let mut header = [0u8;208];
    file.read_exact(&mut header)?;
    ensure!(&header[..8] == b"LPKSHHRH","invalid systemd journal signature");
    let incompatible = u32le(&header,12);
    ensure!(incompatible & !0x1f == 0,"unsupported journal incompatible flags {incompatible:#x}");
    let compact = incompatible & 16 != 0;
    let start = u64le(&header,88);
    let arena = u64le(&header,96);
    let tail = u64le(&header,136);
    let expected = u64le(&header,152);
    ensure!(start >= 208 && start % 8 == 0 && start <= length,"invalid journal header size");
    let declared_end = start.checked_add(arena).ok_or_else(|| anyhow!("journal arena overflow"))?;
    let limit = declared_end.min(length);
    if declared_end > length { warn(tx,"Journal arena exceeds acquired file size".into(),String::new())?; }
    if tail == 0 {
        ensure!(expected == 0,"journal has entries but no tail object");
        return Ok(());
    }
    ensure!(tail >= start && tail < limit && tail % 8 == 0,"journal tail outside acquired arena");
    let mut offset = start;
    let mut found = 0u64;
    while offset <= tail {
        let (kind,_flags,size) = read_object_header(&mut file,offset,limit)?;
        if kind == 3 {
            found += 1;
            let record = object_bytes(&mut file,offset,size)?;
            ensure!(record.len() >= 64,"short journal ENTRY");
            let stride = if compact {4} else {16};
            ensure!((record.len()-64) % stride == 0,"unaligned journal ENTRY items");
            let mut fields = HashMap::new();
            field(&mut fields,"norm_platform","Linux");
            field(&mut fields,"norm_log_source","systemd-journal");
            field(&mut fields,"artifact_kind","parsed_binary_record");
            field(&mut fields,"layout_status",if compact {"journal_compact"} else {"journal_regular"});
            field(&mut fields,"byte_offset",offset);
            field(&mut fields,"source_record_num",u64le(&record,16));
            let realtime = u64le(&record,24);
            stamp(&mut fields,(realtime/1_000_000) as i64,((realtime%1_000_000)*1000) as u32);
            field(&mut fields,"journal_monotonic_us",u64le(&record,32));
            let mut raw = String::new();
            let mut count = 0usize;
            for item in record[64..].chunks_exact(stride) {
                let ptr = if compact {u32le(item,0) as u64} else {u64le(item,0)};
                match data_payload(&mut file,ptr,limit,compact) {
                    Ok(bytes) => {
                        if raw.len().saturating_add(bytes.len()) > MAX_JOURNAL_ENTRY {
                            warn(tx,format!("Journal entry {offset}: decoded field byte limit reached"),raw.clone())?;
                            break;
                        }
                        let payload = String::from_utf8_lossy(&bytes);
                        raw.push_str(&payload); raw.push('\n');
                        if let Some((key,value)) = payload.split_once('=') {
                            let name = match key { "MESSAGE"=>"message", "_HOSTNAME"=>"hostname", "_COMM"=>"process", "_CMDLINE"=>"command", "_UID"=>"uid", "_PID"=>"pid", _=>key };
                            if fields.contains_key(name) {
                                count += 1;
                                field(&mut fields,&format!("journal_{count}_{name}"),value);
                            } else { field(&mut fields,name,value); }
                        }
                    }
                    Err(e) => warn(tx,format!("Journal ENTRY {offset}, DATA {ptr}: {e:#}"),String::new())?,
                }
            }
            emit(tx,fields,raw)?;
        }
        if offset == tail { break; }
        let padded = size.checked_add(7).ok_or_else(|| anyhow!("journal object size overflow"))? & !7;
        offset = offset.checked_add(padded).ok_or_else(|| anyhow!("journal object offset overflow"))?;
        ensure!(offset <= tail,"journal object sequence missed declared tail");
    }
    ensure!(found == expected,"journal header declares {expected} entries; parsed {found}");
    Ok(())
}

fn sidecar(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut value = path.as_os_str().to_os_string(); value.push(suffix); value.into()
}
fn read_sqlite(path: &Path, tx: &SyncSender<RecordResult>) -> Result<()> {
    let scratch = tempfile::tempdir()?;
    let db_path = scratch.path().join("artifact.db");
    stage(path,&db_path)?;
    // Preserve WAL state when adjacent to an uncompressed original. Never copy
    // SHM locks; SQLite rebuilds them on the scratch copy if necessary.
    if compression_and_inner_name(path).0 == CompressionKind::None {
        let wal = sidecar(path,"-wal");
        if let Ok(meta) = std::fs::symlink_metadata(&wal) {
            if meta.file_type().is_file() { stage(&wal,&sidecar(&db_path,"-wal"))?; }
            else { warn(tx,"SQLite WAL was not a regular file; not followed".into(),String::new())?; }
        }
    }
    let conn = rusqlite::Connection::open_with_flags(&db_path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
    let mut tables = conn.prepare("SELECT name,sql FROM sqlite_master WHERE type='table' AND sql IS NOT NULL ORDER BY name")?;
    let mut tables = tables.query([])?;
    while let Some(table) = tables.next()? {
        let name: String = table.get(0)?;
        let sql: String = table.get(1)?;
        if sql.trim_start().to_ascii_uppercase().starts_with("CREATE VIRTUAL TABLE") {
            warn(tx,format!("SQLite virtual table {name} not evaluated"),String::new())?;
            continue;
        }
        let quoted = crate::db::quote_ident(&name);
        let mut statement = conn.prepare(&format!("SELECT * FROM {quoted}"))?;
        let names: Vec<String> = statement.column_names().iter().map(|s|s.to_string()).collect();
        let mut rows = statement.query([])?;
        let mut index = 0u64;
        while let Some(row) = rows.next()? {
            index += 1;
            let mut fields = HashMap::new();
            field(&mut fields,"norm_log_source","sqlite_artifact");
            field(&mut fields,"artifact_kind","sqlite_table_record");
            field(&mut fields,"sqlite_table",&name);
            field(&mut fields,"source_record_num",index);
            for (i,key) in names.iter().enumerate() {
                let value = match row.get_ref(i)? {
                    rusqlite::types::ValueRef::Null => continue,
                    rusqlite::types::ValueRef::Integer(n) => n.to_string(),
                    rusqlite::types::ValueRef::Real(n) => n.to_string(),
                    rusqlite::types::ValueRef::Text(b) => String::from_utf8_lossy(b).into_owned(),
                    rusqlite::types::ValueRef::Blob(b) => {
                        // Text-like BLOBs remain searchable. Other BLOB bytes are
                        // not reconstructed; raw string coverage is separate.
                        let text = String::from_utf8_lossy(b).into_owned();
                        text
                    }
                };
                field(&mut fields,&format!("sqlite.{key}"),value);
            }
            let raw = serde_json::to_string(&fields)?;
            emit(tx,fields,raw)?;
        }
    }
    Ok(())
}
