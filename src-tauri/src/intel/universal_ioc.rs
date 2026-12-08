use crate::db;
use anyhow::Result;
use chrono::Utc;
use regex::Regex;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum UniversalIocType {
    Ip,
    Cidr,
    Domain,
    Url,
    Email,
    Username,
    Hostname,
    Filename,
    Path,
    Hash,
    RegistryKey,
    ProcessName,
    CommandLine,
    Guid,
    ResourceName,
    CustomString,
    Regex,
}

impl UniversalIocType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Cidr => "cidr",
            Self::Domain => "domain",
            Self::Url => "url",
            Self::Email => "email",
            Self::Username => "username",
            Self::Hostname => "hostname",
            Self::Filename => "filename",
            Self::Path => "path",
            Self::Hash => "hash",
            Self::RegistryKey => "registry_key",
            Self::ProcessName => "process_name",
            Self::CommandLine => "command_line",
            Self::Guid => "guid",
            Self::ResourceName => "resource_name",
            Self::CustomString => "custom_string",
            Self::Regex => "regex",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "ip" | "ipv4" | "ipv6" | "ip_address" => Self::Ip,
            "cidr" | "subnet" | "range" => Self::Cidr,
            "domain" | "domain_name" => Self::Domain,
            "url" | "uri" => Self::Url,
            "email" | "mail" => Self::Email,
            "username" | "user" | "account" => Self::Username,
            "hostname" | "host" | "computer" => Self::Hostname,
            "filename" | "file" => Self::Filename,
            "path" | "filepath" => Self::Path,
            "hash" | "md5" | "sha1" | "sha256" => Self::Hash,
            "registry" | "reg" | "registry_key" => Self::RegistryKey,
            "process" | "process_name" | "proc" => Self::ProcessName,
            "command" | "command_line" | "cmd" => Self::CommandLine,
            "guid" | "uuid" => Self::Guid,
            "resource" | "resource_name" => Self::ResourceName,
            "regex" | "pattern" => Self::Regex,
            _ => Self::CustomString,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UniversalIocEntry {
    pub id: i64,
    pub ioc_type: String,
    pub value: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub is_exclusion: bool,
    pub added_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IocMatchItem {
    pub match_id: i64,
    pub row_num: i64,
    pub ioc_id: i64,
    pub ioc_type: String,
    pub ioc_value: String,
    pub matched_field: String,
    pub matched_value: String,
    pub match_kind: String,
    pub is_suppressed: bool,
    pub timestamp_utc: Option<String>,
    pub source_file: String,
    pub event_summary: String,
    pub raw_evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrelationPivot {
    pub pivot_type: String,
    pub pivot_value: String,
    pub event_count: i64,
    pub related_iocs: Vec<String>,
    pub earliest_time: Option<String>,
    pub latest_time: Option<String>,
    pub sample_events: Vec<IocMatchItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UniversalScanSummary {
    pub total_rows_scanned: i64,
    pub total_matches: i64,
    pub unique_matched_rows: i64,
    pub unique_iocs_hit: i64,
    pub suppressed_matches: i64,
    pub parse_failures_count: i64,
    pub matches: Vec<IocMatchItem>,
    pub correlated_pivots: Vec<CorrelationPivot>,
}

pub fn auto_detect_ioc_type(indicator: &str) -> UniversalIocType {
    let s = indicator.trim();

    if s.starts_with("regex:") {
        return UniversalIocType::Regex;
    }

    if let Some((ip_str, prefix_str)) = s.split_once('/') {
        if ip_str.parse::<IpAddr>().is_ok() && prefix_str.parse::<u8>().is_ok() {
            return UniversalIocType::Cidr;
        }
    }

    if s.parse::<IpAddr>().is_ok() {
        return UniversalIocType::Ip;
    }

    if s.starts_with("http://") || s.starts_with("https://") || s.starts_with("ftp://") {
        return UniversalIocType::Url;
    }

    if s.contains('@') && !s.contains('/') && !s.contains('\\') && s.split('@').count() == 2 {
        let parts: Vec<&str> = s.split('@').collect();
        if parts[1].contains('.') {
            return UniversalIocType::Email;
        }
    }

    if s.len() == 36 && s.matches('-').count() == 4 {
        let clean = s.replace('-', "");
        if clean.chars().all(|c| c.is_ascii_hexdigit()) {
            return UniversalIocType::Guid;
        }
    }

    if (s.len() == 32 || s.len() == 40 || s.len() == 64) && s.chars().all(|c| c.is_ascii_hexdigit()) {
        return UniversalIocType::Hash;
    }

    let upper = s.to_ascii_uppercase();
    if upper.starts_with("HKLM\\")
        || upper.starts_with("HKCU\\")
        || upper.starts_with("HKEY_")
        || upper.starts_with("HKCR\\")
    {
        return UniversalIocType::RegistryKey;
    }

    if (s.len() >= 3 && s.chars().nth(1) == Some(':') && (s.contains('\\') || s.contains('/')))
        || s.starts_with('/')
        || s.starts_with("\\\\")
    {
        return UniversalIocType::Path;
    }

    if s.ends_with(".exe") || s.ends_with(".dll") || s.ends_with(".ps1") || s.ends_with(".bat") || s.ends_with(".sh") {
        return UniversalIocType::ProcessName;
    }

    if s.contains(' ')
        && (s.contains('-') || s.contains('/') || s.contains('\\'))
        && (s.to_ascii_lowercase().contains(".exe")
            || s.to_ascii_lowercase().contains("cmd")
            || s.to_ascii_lowercase().contains("powershell")
            || s.to_ascii_lowercase().contains("bash")
            || s.to_ascii_lowercase().contains("sh"))
    {
        return UniversalIocType::CommandLine;
    }

    let file_exts = [
        ".docx", ".doc", ".xlsx", ".xls", ".pdf", ".zip", ".tar", ".gz", ".xz", ".bz2", ".7z",
        ".rar", ".txt", ".csv", ".json", ".xml", ".evtx", ".sys", ".drv", ".vbs", ".js", ".py",
        ".sh", ".so", ".tmp", ".conf", ".log", ".timeout", ".service", ".yaml", ".yml", ".toml",
        ".pid", ".sock", ".lock", ".bak", ".old", ".swp",
    ];
    if file_exts.iter().any(|ext| s.to_ascii_lowercase().ends_with(ext)) {
        return UniversalIocType::Filename;
    }

    if crate::intel::ioc::is_valid_domain(s) {
        return UniversalIocType::Domain;
    }

    UniversalIocType::CustomString
}

pub struct CidrMatcher {
    network: IpAddr,
    prefix: u8,
    original_str: String,
}

impl CidrMatcher {
    pub fn parse(cidr_str: &str) -> Option<Self> {
        let (ip_part, prefix_part) = cidr_str.split_once('/')?;
        let network: IpAddr = ip_part.trim().parse().ok()?;
        let prefix: u8 = prefix_part.trim().parse().ok()?;
        if prefix > if network.is_ipv4() { 32 } else { 128 } { return None; }
        Some(Self { network, prefix, original_str: cidr_str.to_string() })
    }

    pub fn contains_ip(&self, ip: Ipv4Addr) -> bool {
        self.contains_addr(IpAddr::V4(ip))
    }

    pub fn contains_addr(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix) };
                (u32::from(a) & mask) == (u32::from(b) & mask)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = if self.prefix == 0 { 0 } else { u128::MAX << (128 - self.prefix) };
                (u128::from(a) & mask) == (u128::from(b) & mask)
            }
            _ => false,
        }
    }

    pub fn contains_str(&self, ip_str: &str) -> bool {
        ip_str.parse::<IpAddr>().is_ok_and(|ip| self.contains_addr(ip))
    }
}

/// Parse complete address tokens, including bracketed IPv6 and IPv4:port.
/// Never infer addresses from arbitrary hexadecimal substrings.
fn addresses_in(value: &str) -> impl Iterator<Item = IpAddr> + '_ {
    value.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '_' | '-')))
        .filter_map(|token| {
            let token = token.trim_matches('.');
            if let Ok(ip) = token.parse::<IpAddr>() { return Some(ip); }
            if token.matches(':').count() == 1 {
                let (addr, port) = token.split_once(':')?;
                if !port.is_empty() && port.parse::<u16>().is_ok() {
                    return addr.parse::<Ipv4Addr>().ok().map(IpAddr::V4);
                }
            }
            None
        })
}

fn domain_char(b: u8) -> bool { b.is_ascii_alphanumeric() || b == b'-' || b == b'_' }
fn bounded_match(value: &str, start: usize, end: usize, kind: &UniversalIocType) -> bool {
    let bytes = value.as_bytes();
    let left = start.checked_sub(1).and_then(|i| bytes.get(i)).copied();
    let right = bytes.get(end).copied();
    match kind {
        UniversalIocType::Domain => {
            !left.is_some_and(domain_char)
                && !right.is_some_and(domain_char)
                && !(right == Some(b'.') && bytes.get(end + 1).copied().is_some_and(domain_char))
        }
        UniversalIocType::Hash => !left.is_some_and(|b| b.is_ascii_hexdigit()) && !right.is_some_and(|b| b.is_ascii_hexdigit()),
        UniversalIocType::Username | UniversalIocType::Hostname | UniversalIocType::Email => {
            !left.is_some_and(|b| domain_char(b) || b == b'.' || b == b'@')
                && !right.is_some_and(|b| domain_char(b) || b == b'.' || b == b'@')
        }
        _ => true,
    }
}

/// Explicit prefixes override inference. Use literal: for punctuation-bearing
/// search strings and case: for case-sensitive literal searches.
pub fn hunt_indicator_type(input: &str) -> (UniversalIocType, &str, bool) {
    if let Some((prefix, val)) = input.split_once(':') {
        let kind = match prefix {
            "literal" => Some(UniversalIocType::CustomString),
            "case" => return (UniversalIocType::CustomString, val, true),
            "ip" | "cidr" | "domain" | "url" | "user" | "username" | "hostname" |
            "email" | "hash" | "regex" | "path" | "filename" => Some(UniversalIocType::from_str_loose(prefix)),
            _ => None,
        };
        if let Some(kind) = kind { return (kind, val, false); }
    }
    (auto_detect_ioc_type(input), input, false)
}

pub struct HuntMatcher {
    literal: Option<aho_corasick::AhoCorasick>,
    literal_meta: Vec<(usize, UniversalIocType, bool, String)>,
    ips: HashMap<IpAddr, Vec<usize>>,
    cidrs: Vec<(usize, CidrMatcher)>,
    regexes: Vec<(usize, Regex)>,
    count: usize,
}

impl HuntMatcher {
    pub fn compile(indicators: &[String]) -> Result<Self> {
        let mut literal_meta = Vec::new();
        let mut ips = HashMap::<IpAddr, Vec<usize>>::new();
        let mut cidrs = Vec::new();
        let mut regexes = Vec::new();
        for (i, input) in indicators.iter().enumerate() {
            let (kind, value, case_sensitive) = hunt_indicator_type(input.trim());
            anyhow::ensure!(!value.is_empty(), "empty IOC: {input}");
            match kind {
                UniversalIocType::Ip => {
                    let ip = value.parse::<IpAddr>().map_err(|e| anyhow::anyhow!("invalid IP {value}: {e}"))?;
                    ips.entry(ip).or_default().push(i);
                }
                UniversalIocType::Cidr => cidrs.push((i, CidrMatcher::parse(value)
                    .ok_or_else(|| anyhow::anyhow!("invalid CIDR: {value}"))?)),
                UniversalIocType::Regex => regexes.push((i, Regex::new(value)
                    .map_err(|e| anyhow::anyhow!("invalid regex {value}: {e}"))?)),
                _ => literal_meta.push((i, kind, case_sensitive, value.to_string())),
            }
        }
        let literal = if literal_meta.is_empty() { None } else {
            Some(aho_corasick::AhoCorasickBuilder::new().ascii_case_insensitive(true)
                .build(literal_meta.iter().map(|(_, _, _, s)| s.as_str()))?)
        };
        Ok(Self { literal, literal_meta, ips, cidrs, regexes, count: indicators.len() })
    }

    pub fn match_into(&self, value: &str, seen: &mut [bool]) {
        if let Some(matcher) = &self.literal {
            for m in matcher.find_overlapping_iter(value) {
                let (i, kind, sensitive, needle) = &self.literal_meta[m.pattern().as_usize()];
                if !seen[*i] && (!*sensitive || value.get(m.start()..m.end()) == Some(needle.as_str()))
                    && bounded_match(value, m.start(), m.end(), kind) {
                    seen[*i] = true;
                }
            }
        }
        if !self.ips.is_empty() || !self.cidrs.is_empty() {
            for ip in addresses_in(value) {
                if let Some(ids) = self.ips.get(&ip) {
                    for &i in ids { seen[i] = true; }
                }
                for (i, cidr) in &self.cidrs {
                    if cidr.contains_addr(ip) { seen[*i] = true; }
                }
            }
        }
        for (i, re) in &self.regexes {
            if !seen[*i] && re.is_match(value) { seen[*i] = true; }
        }
    }

    pub fn hits(&self, value: &str) -> Vec<usize> {
        let mut seen = vec![false; self.count];
        self.match_into(value, &mut seen);
        seen.into_iter().enumerate().filter_map(|(i, yes)| yes.then_some(i)).collect()
    }
}

/// Negative record IDs refer to _parse_failures.id, never ordinary rows.
pub fn visit_hunt_matches(
    conn: &Connection,
    columns: &[db::ColumnMeta],
    indicators: &[String],
    mut on_match: impl FnMut(i64, &[usize]),
) -> Result<()> {
    if indicators.is_empty() { return Ok(()); }
    let matcher = HuntMatcher::compile(indicators)?;
    let names: Vec<String> = columns.iter().filter(|c| c.inferred_type != "blob")
        .map(|c| format!("CAST({} AS TEXT)", db::quote_ident(&c.sql_name))).collect();
    if !names.is_empty() {
        let sql = format!("SELECT row_num, {} FROM rows ORDER BY row_num", names.join(", "));
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        let mut seen = vec![false; indicators.len()];
        while let Some(row) = rows.next()? {
            seen.fill(false);
            for idx in 0..names.len() {
                if let Some(value) = row.get::<_, Option<String>>(idx + 1)? {
                    matcher.match_into(&value, &mut seen);
                }
            }
            let hits: Vec<usize> = seen.iter().enumerate().filter_map(|(i, &yes)| yes.then_some(i)).collect();
            if !hits.is_empty() { on_match(row.get(0)?, &hits); }
        }
    }
    let has_failures: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='_parse_failures')", [], |r| r.get(0))?;
    if has_failures {
        let mut stmt = conn.prepare("SELECT id, COALESCE(raw_payload,'') FROM _parse_failures ORDER BY id")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let value: String = row.get(1)?;
            let hits = matcher.hits(&value);
            if !hits.is_empty() { on_match(-id, &hits); }
        }
    }
    Ok(())
}

/// Search every non-blob column, including raw evidence, in one pass.
/// ASCII-insensitive literal matching; no FTS tokenization or LIKE wildcards.
/// Each indicator is emitted once per row even if it occurs in several fields.
pub fn visit_literal_matches(
    conn: &Connection,
    columns: &[db::ColumnMeta],
    indicators: &[String],
    mut on_match: impl FnMut(i64, &[usize]),
) -> Result<()> {
    if indicators.is_empty() { return Ok(()); }
    anyhow::ensure!(indicators.iter().all(|s| !s.is_empty()), "empty literal indicator");
    let matcher = aho_corasick::AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(indicators)?;
    let names: Vec<String> = columns.iter()
        .filter(|c| c.inferred_type != "blob")
        .map(|c| format!("CAST({} AS TEXT)", db::quote_ident(&c.sql_name)))
        .collect();
    if names.is_empty() { return Ok(()); }
    let sql = format!("SELECT row_num, {} FROM rows ORDER BY row_num", names.join(", "));
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut seen = vec![false; indicators.len()];
    let mut hits = Vec::new();
    while let Some(row) = rows.next()? {
        let row_num: i64 = row.get(0)?;
        for idx in 0..names.len() {
            if let Some(value) = row.get::<_, Option<String>>(idx + 1)? {
                for m in matcher.find_overlapping_iter(&value) {
                    let i = m.pattern().as_usize();
                    if !seen[i] {
                        seen[i] = true;
                        hits.push(i);
                    }
                }
            }
        }
        if !hits.is_empty() {
            hits.sort_unstable();
            on_match(row_num, &hits);
            for &i in &hits { seen[i] = false; }
            hits.clear();
        }
    }
    Ok(())
}

pub struct CompiledUniversalIocs {
    pub exact_tokens: HashMap<String, (i64, String, bool)>,
    pub substrings: Vec<(String, i64, String, bool)>,
    pub cidrs: Vec<(CidrMatcher, i64, bool)>,
    pub regexes: Vec<(Regex, i64, String, bool)>,
}

impl CompiledUniversalIocs {
    pub fn load_active(conn: &Connection) -> Result<Self> {
        let mut exact_tokens = HashMap::new();
        let mut substrings = Vec::new();
        let mut cidrs = Vec::new();
        let mut regexes = Vec::new();

        let mut stmt = conn.prepare(
            "SELECT id, ioc_type, value, is_exclusion FROM _universal_iocs WHERE enabled = 1",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)? != 0,
            ))
        })?;

        for r in rows {
            let (id, ioc_type, val, is_exclusion) = r?;
            let trimmed = val.trim();
            if trimmed.is_empty() {
                continue;
            }

            match ioc_type.as_str() {
                "cidr" => {
                    let matcher = CidrMatcher::parse(trimmed)
                        .ok_or_else(|| anyhow::anyhow!("invalid CIDR: {trimmed}"))?;
                    cidrs.push((matcher, id, is_exclusion));
                }
                "regex" => {
                    let pat = if let Some(stripped) = trimmed.strip_prefix("regex:") {
                        stripped
                    } else {
                        trimmed
                    };
                    let re = Regex::new(pat)?;
                    regexes.push((re, id, ioc_type, is_exclusion));
                }
                "url" | "path" | "command_line" | "custom_string" => {
                    substrings.push((trimmed.to_ascii_lowercase(), id, ioc_type, is_exclusion));
                }
                _ => {
                    exact_tokens.insert(
                        trimmed.to_ascii_lowercase(),
                        (id, ioc_type.clone(), is_exclusion),
                    );
                    if ioc_type != "ip" {
                        substrings.push((trimmed.to_ascii_lowercase(), id, ioc_type, is_exclusion));
                    }
                }
            }
        }

        Ok(Self {
            exact_tokens,
            substrings,
            cidrs,
            regexes,
        })
    }

    pub fn match_value(
        &self,
        raw_val: &str,
    ) -> Vec<(i64, String, String, String, bool)> {
        let mut results = Vec::new();
        let val_lower = raw_val.to_ascii_lowercase();
        let trimmed_val = raw_val.trim();

        if let Some((id, ioc_type, is_ex)) = self.exact_tokens.get(&val_lower) {
            results.push((*id, ioc_type.clone(), raw_val.to_string(), "exact".to_string(), *is_ex));
        }

        for ip in addresses_in(trimmed_val) {
            for (needle, (id, kind, is_ex)) in &self.exact_tokens {
                if kind == "ip" && needle.parse::<IpAddr>().ok() == Some(ip) {
                    results.push((*id, kind.clone(), ip.to_string(), "ip_token".to_string(), *is_ex));
                }
            }
            for (cidr, id, is_ex) in &self.cidrs {
                if cidr.contains_addr(ip) {
                    results.push((
                        *id,
                        "cidr".to_string(),
                        format!("{} in {}", ip, cidr.original_str),
                        "cidr".to_string(),
                        *is_ex,
                    ));
                }
            }
        }

        for (needle, id, ioc_type, is_ex) in &self.substrings {
            let kind = UniversalIocType::from_str_loose(ioc_type);
            if val_lower.match_indices(needle).any(|(start, s)| bounded_match(raw_val, start, start + s.len(), &kind)) {
                results.push((*id, ioc_type.clone(), needle.clone(), "substring".to_string(), *is_ex));
            }
        }

        for (re, id, ioc_type, is_ex) in &self.regexes {
            if let Some(m) = re.find(raw_val) {
                results.push((
                    *id,
                    ioc_type.clone(),
                    m.as_str().to_string(),
                    "regex".to_string(),
                    *is_ex,
                ));
            }
        }

        results
    }
}

pub fn execute_universal_ioc_scan(
    conn: &mut Connection,
    mut on_progress: impl FnMut(i64, i64),
) -> Result<UniversalScanSummary> {
    let compiled = CompiledUniversalIocs::load_active(conn)?;
    let columns = db::load_columns(conn)?;

    conn.execute_batch("DELETE FROM _ioc_matches")?;

    let count_sql = "SELECT COUNT(*) FROM rows";
    let total_rows: i64 = conn.query_row(count_sql, [], |r| r.get(0)).unwrap_or(0);

    let col_names: Vec<String> = columns.iter().map(|c| c.sql_name.clone()).collect();
    let select_cols: Vec<String> = col_names.iter().map(|c| db::quote_ident(c)).collect();
    let query = format!(
        "SELECT row_num, {} FROM rows ORDER BY row_num",
        select_cols.join(", ")
    );

    let mut matches = Vec::new();
    let mut unique_rows = HashSet::new();
    let mut unique_iocs = HashSet::new();
    let mut suppressed_count = 0;
    let mut insert_batch: Vec<IocMatchItem> = Vec::with_capacity(1000);

    let now = Utc::now().to_rfc3339();

    // Query rows block (scoped so stmt & rows are dropped before transaction)
    {
        let mut stmt = conn.prepare(&query)?;
        let mut rows = stmt.query([])?;
        let mut scanned_rows: i64 = 0;

        while let Some(row) = rows.next()? {
            scanned_rows += 1;
            let row_num: i64 = row.get(0)?;

            let mut row_values: Vec<(String, String)> = Vec::with_capacity(columns.len());
            for (idx, col) in columns.iter().enumerate() {
                let val: Option<String> = row.get(idx + 1)?;
                if let Some(v) = val {
                    if !v.trim().is_empty() {
                        row_values.push((col.sql_name.clone(), v));
                    }
                }
            }

            let time_val = row_values
                .iter()
                .find(|(k, _)| k == "norm_time" || k.contains("time"))
                .map(|(_, v)| v.clone());
            let raw_evidence = row_values
                .iter()
                .find(|(k, _)| k == "raw_evidence")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();

            // Prefer a structured field when both it and the original evidence
            // contain the same IOC, but never skip original evidence.
            let mut row_iocs = HashSet::new();
            for (col_name, val_str) in row_values.iter()
                .filter(|(name, _)| name != "raw_evidence")
                .chain(row_values.iter().filter(|(name, _)| name == "raw_evidence"))
            {
                let hits = compiled.match_value(val_str);
                for (ioc_id, ioc_type, matched_val, match_kind, is_exclusion) in hits {
                    if !row_iocs.insert(ioc_id) { continue; }
                    unique_rows.insert(row_num);
                    unique_iocs.insert(ioc_id);
                    if is_exclusion {
                        suppressed_count += 1;
                    }

                    let summary = format!(
                        "[{}] Hit in column `{col_name}`: {matched_val}",
                        ioc_type.to_ascii_uppercase()
                    );

                    let item = IocMatchItem {
                        match_id: 0,
                        row_num,
                        ioc_id,
                        ioc_type: ioc_type.clone(),
                        ioc_value: matched_val.clone(),
                        matched_field: col_name.clone(),
                        matched_value: val_str.clone(),
                        match_kind,
                        is_suppressed: is_exclusion,
                        timestamp_utc: time_val.clone(),
                        source_file: "imported_log".to_string(),
                        event_summary: summary,
                        raw_evidence: raw_evidence.clone(),
                    };
                    insert_batch.push(item.clone());
                    matches.push(item);
                }
            }

            if scanned_rows % 5000 == 0 {
                on_progress(scanned_rows, total_rows);
            }
        }
    }

    // Flush batch into SQLite in transaction
    let tx = conn.transaction()?;
    {
        let mut ins_stmt = tx.prepare(
            "INSERT INTO _ioc_matches (
                row_num, ioc_id, ioc_type, ioc_value, matched_field, matched_value, match_kind,
                is_suppressed, timestamp_utc, source_file, event_summary, raw_evidence, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )?;
        for m in &insert_batch {
            ins_stmt.execute(rusqlite::params![
                m.row_num,
                m.ioc_id,
                m.ioc_type,
                m.ioc_value,
                m.matched_field,
                m.matched_value,
                m.match_kind,
                if m.is_suppressed { 1 } else { 0 },
                m.timestamp_utc,
                m.source_file,
                m.event_summary,
                m.raw_evidence,
                now
            ])?;
        }
    }
    tx.commit()?;

    let correlated_pivots = build_correlated_pivots(conn, &matches)?;

    let parse_failures_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM _parse_failures", [], |r| r.get(0))
        .unwrap_or(0);

    Ok(UniversalScanSummary {
        total_rows_scanned: total_rows,
        total_matches: matches.len() as i64,
        unique_matched_rows: unique_rows.len() as i64,
        unique_iocs_hit: unique_iocs.len() as i64,
        suppressed_matches: suppressed_count,
        parse_failures_count,
        matches,
        correlated_pivots,
    })
}

fn build_correlated_pivots(
    _conn: &Connection,
    matches: &[IocMatchItem],
) -> Result<Vec<CorrelationPivot>> {
    let mut pivots = Vec::new();
    let mut ip_groups: HashMap<String, Vec<IocMatchItem>> = HashMap::new();
    let mut user_groups: HashMap<String, Vec<IocMatchItem>> = HashMap::new();

    for m in matches {
        if m.is_suppressed {
            continue;
        }

        if m.ioc_type == "ip" {
            ip_groups
                .entry(m.ioc_value.clone())
                .or_default()
                .push(m.clone());
        } else if m.ioc_type == "username" || m.ioc_type == "email" {
            user_groups
                .entry(m.ioc_value.clone())
                .or_default()
                .push(m.clone());
        }
    }

    for (ip, events) in ip_groups {
        if events.len() >= 2 {
            let earliest = events.iter().filter_map(|e| e.timestamp_utc.as_deref()).min().map(String::from);
            let latest = events.iter().filter_map(|e| e.timestamp_utc.as_deref()).max().map(String::from);
            pivots.push(CorrelationPivot {
                pivot_type: "ip".to_string(),
                pivot_value: ip.clone(),
                event_count: events.len() as i64,
                related_iocs: vec![ip],
                earliest_time: earliest,
                latest_time: latest,
                sample_events: events.into_iter().take(5).collect(),
            });
        }
    }

    for (user, events) in user_groups {
        if events.len() >= 2 {
            let earliest = events.iter().filter_map(|e| e.timestamp_utc.as_deref()).min().map(String::from);
            let latest = events.iter().filter_map(|e| e.timestamp_utc.as_deref()).max().map(String::from);
            pivots.push(CorrelationPivot {
                pivot_type: "user".to_string(),
                pivot_value: user.clone(),
                event_count: events.len() as i64,
                related_iocs: vec![user],
                earliest_time: earliest,
                latest_time: latest,
                sample_events: events.into_iter().take(5).collect(),
            });
        }
    }

    Ok(pivots)
}

pub fn insert_bulk_iocs(
    conn: &mut Connection,
    raw_content: &str,
    default_description: Option<&str>,
) -> Result<(usize, usize)> {
    let now = Utc::now().to_rfc3339();
    let mut added = 0;
    let mut skipped = 0;

    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT OR IGNORE INTO _universal_iocs (ioc_type, value, description, enabled, is_exclusion, added_at)
             VALUES (?1, ?2, ?3, 1, 0, ?4)",
        )?;

        for line in raw_content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            let (ioc_type_str, val, desc) = if trimmed.contains(',') {
                let parts: Vec<&str> = trimmed.splitn(3, ',').collect();
                if parts.len() >= 2 {
                    let inferred_type = UniversalIocType::from_str_loose(parts[0]);
                    let d = if parts.len() == 3 {
                        parts[2].trim().to_string()
                    } else {
                        default_description.unwrap_or("Imported IOC").to_string()
                    };
                    (inferred_type.as_str().to_string(), parts[1].trim().to_string(), d)
                } else {
                    let inferred = auto_detect_ioc_type(trimmed);
                    (inferred.as_str().to_string(), trimmed.to_string(), default_description.unwrap_or("Pasted IOC").to_string())
                }
            } else {
                let inferred = auto_detect_ioc_type(trimmed);
                (inferred.as_str().to_string(), trimmed.to_string(), default_description.unwrap_or("Pasted IOC").to_string())
            };

            let changes = stmt.execute(rusqlite::params![ioc_type_str, val, desc, now])?;
            if changes > 0 {
                added += 1;
            } else {
                skipped += 1;
            }
        }
    }
    tx.commit()?;
    Ok((added, skipped))
}
