use anyhow::Result;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Two matched events belong to the same chain when they occur on the same host within this
/// window. Chosen to bridge realistic hands-on-keyboard / multi-stage progressions without
/// merging unrelated days.
const CHAIN_WINDOW_MS: i64 = 4 * 60 * 60 * 1000;
const CROSS_FILE_ENTITY_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
const CROSS_FILE_ARTIFACT_WINDOW_MS: i64 = 4 * 60 * 60 * 1000;
/// A chain normally progresses across at least 3 distinct tactics, or 2 tactics when a
/// high-confidence signal (`score >= 70`) is present so targeted 2-stage intrusions aren't dropped.
const MIN_CHAIN_TACTICS: usize = 3;
const MIN_HIGH_SCORE_CHAIN_TACTICS: usize = 2;
const HIGH_SCORE_CHAIN_THRESHOLD: i64 = 70;
const MAX_CHAIN_EVENTS: i64 = 500_000;
const MAX_CROSS_FILE_EVENTS_PER_TACTIC: usize = 5000;
const MAX_SAMPLE_ROWS: usize = 1000;
const MAX_TECHNIQUE_NAMES: usize = 8;
const MAX_PUBLISHED_CHAINS: usize = 2000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChainFileRow {
    pub path: String,
    pub file_name: String,
    pub row_num: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntelChainSummary {
    pub chain_id: i64,
    pub host: Option<String>,
    pub user: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    pub start_epoch_ms: Option<i64>,
    pub end_epoch_ms: Option<i64>,
    pub first_row: i64,
    pub last_row: i64,
    pub tactic_count: i64,
    pub event_count: i64,
    pub row_count: i64,
    pub score: i64,
    pub tactic_names: Vec<String>,
    pub technique_names: Vec<String>,
    pub sample_rows: Vec<i64>,
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub sample_file_rows: Vec<ChainFileRow>,
}

#[derive(Debug, Clone)]
pub struct CrossFileChainEvent {
    pub file_path: String,
    pub file_name: String,
    pub row_num: i64,
    pub host: Option<String>,
    pub user: Option<String>,
    pub platform: Option<String>,
    pub epoch_ms: Option<i64>,
    pub tactic_id: String,
    pub tactic_name: String,
    pub technique_name: String,
    pub score: i64,
}

#[derive(Debug, Clone)]
struct ChainEvent {
    row_num: i64,
    host: Option<String>,
    user: Option<String>,
    platform: Option<String>,
    epoch_ms: Option<i64>,
    tactic_id: String,
    tactic_name: String,
    technique_name: String,
    score: i64,
}

/// Computes host-scoped, time-windowed chains from a table of match rows. `match_table` is
/// either the private staging table (during a scan) or `_intel_match`; both share one shape.
///
/// Temporal semantics are strict: with normalized row time available, only rows that parsed
/// get chained and the 60-minute window applies. Without `_row_time`, chains make no time
/// claim — each host group is one window and `startEpochMs`/`endEpochMs` stay null.
pub fn compute_chains(conn: &Connection, match_table: &str) -> Result<Vec<IntelChainSummary>> {
    let host_column = detect_host_column(conn)?;
    let user_column = detect_user_column(conn)?;
    let platform_column = detect_platform_column(conn)?;
    // Only treat _row_time as active when the table exists AND actually holds parsed rows.
    // An empty _row_time table (e.g. left behind by a failed/interrupted normalization) must
    // not cause every matched event to be discarded as unparseable.
    let mut has_row_time = table_exists(conn, "_row_time")?
        && conn
            .query_row("SELECT EXISTS(SELECT 1 FROM _row_time LIMIT 1)", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap_or(0)
            != 0;

    let host_select = match &host_column {
        Some(column) => format!(", r.{}", crate::db::quote_ident(column)),
        None => ", NULL".to_string(),
    };
    let user_select = match &user_column {
        Some(column) => format!(", r.{}", crate::db::quote_ident(column)),
        None => ", NULL".to_string(),
    };
    let platform_select = match &platform_column {
        Some(column) => format!(", r.{}", crate::db::quote_ident(column)),
        None => ", NULL".to_string(),
    };
    let (time_select, time_join) = if has_row_time {
        (
            ", t.epoch_ms".to_string(),
            "LEFT JOIN _row_time t ON t.row_num = m.row_num".to_string(),
        )
    } else {
        (", NULL".to_string(), String::new())
    };
    let sql = format!(
        "SELECT m.row_num, m.tactic_id, m.tactic_name, m.technique_name, MAX(m.score)
                {host_select}{user_select}{time_select}{platform_select}
         FROM {match_table} m
         JOIN rows r ON r.row_num = m.row_num
         {time_join}
         GROUP BY m.row_num, m.tactic_id, m.technique_id
         ORDER BY m.row_num ASC
         LIMIT {MAX_CHAIN_EVENTS}"
    );

    let mut events: Vec<ChainEvent> = Vec::new();
    {
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            events.push(ChainEvent {
                row_num: row.get(0)?,
                tactic_id: row.get(1)?,
                tactic_name: row.get(2)?,
                technique_name: row.get(3)?,
                score: row.get(4)?,
                host: row
                    .get::<_, Option<String>>(5)?
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty()),
                user: row
                    .get::<_, Option<String>>(6)?
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty()),
                epoch_ms: row.get(7)?,
                platform: row
                    .get::<_, Option<String>>(8)?
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty()),
            });
        }
    }

    if has_row_time && !events.is_empty() && !events.iter().any(|e| e.epoch_ms.is_some()) {
        // None of the matched rows had a parsed timestamp in _row_time; fall back to
        // non-temporal host/user grouping (with null start/end timestamps) rather than
        // dropping all threat matches.
        has_row_time = false;
    }

    let mut groups: HashMap<Option<String>, Vec<ChainEvent>> = HashMap::new();
    for event in events {
        // Rows whose timestamp failed to parse cannot support a temporal claim.
        if has_row_time && event.epoch_ms.is_none() {
            continue;
        }
        // Group primarily by host so privilege escalations (e.g. user -> SYSTEM on the same host)
        // stay linked in one attack chain; fall back to user when no host column is present.
        let group_key = match (&event.host, &event.user) {
            (Some(h), _) => Some(h.to_ascii_lowercase()),
            (None, Some(u)) => Some(u.to_ascii_lowercase()),
            (None, None) => None,
        };
        groups.entry(group_key).or_default().push(event);
    }

    let mut chains = Vec::new();
    for (_, mut group) in groups {
        group.sort_by_key(|event| (event.epoch_ms.unwrap_or(0), event.row_num));
        if has_row_time {
            let mut start = 0usize;
            while start < group.len() {
                let window_start = group[start].epoch_ms.unwrap_or(0);
                let mut end = start;
                while end + 1 < group.len()
                    && group[end + 1].epoch_ms.unwrap_or(0) - window_start <= CHAIN_WINDOW_MS
                {
                    end += 1;
                }
                match build_chain(&group[start..=end]) {
                    Some(chain) => {
                        chains.push(chain);
                        start = end + 1;
                    }
                    None => start += 1,
                }
            }
        } else if let Some(chain) = build_chain(&group) {
            chains.push(chain);
        }
    }

    chains.sort_by(|a, b| {
        b.tactic_count
            .cmp(&a.tactic_count)
            .then_with(|| b.score.cmp(&a.score))
            .then_with(|| b.event_count.cmp(&a.event_count))
            .then_with(|| a.first_row.cmp(&b.first_row))
    });
    chains.truncate(MAX_PUBLISHED_CHAINS);
    for (index, chain) in chains.iter_mut().enumerate() {
        chain.chain_id = (index as i64) + 1;
    }
    Ok(chains)
}

fn build_chain(window: &[ChainEvent]) -> Option<IntelChainSummary> {
    let mut tactic_names: Vec<String> = Vec::new();
    let mut seen_tactics: Vec<&str> = Vec::new();
    let mut technique_names: Vec<String> = Vec::new();
    let mut sample_rows: Vec<i64> = Vec::new();
    let mut max_score = 0i64;
    for event in window {
        if !seen_tactics.contains(&event.tactic_id.as_str()) {
            seen_tactics.push(&event.tactic_id);
            tactic_names.push(event.tactic_name.clone());
        }
        if !technique_names.contains(&event.technique_name)
            && technique_names.len() < MAX_TECHNIQUE_NAMES
        {
            technique_names.push(event.technique_name.clone());
        }
        if sample_rows.last() != Some(&event.row_num) && sample_rows.len() < MAX_SAMPLE_ROWS {
            sample_rows.push(event.row_num);
        }
        max_score = max_score.max(event.score);
    }
    let min_tactics = if max_score >= HIGH_SCORE_CHAIN_THRESHOLD {
        MIN_HIGH_SCORE_CHAIN_TACTICS
    } else {
        MIN_CHAIN_TACTICS
    };
    if seen_tactics.len() < min_tactics {
        return None;
    }

    let mut distinct_rows: Vec<i64> = window.iter().map(|event| event.row_num).collect();
    distinct_rows.sort_unstable();
    distinct_rows.dedup();

    let sample_rows: Vec<i64> = distinct_rows.iter().take(MAX_SAMPLE_ROWS).copied().collect();

    Some(IntelChainSummary {
        chain_id: 0,
        host: window.iter().find_map(|event| event.host.clone()),
        user: window.iter().find_map(|event| event.user.clone()),
        platform: window.iter().find_map(|event| event.platform.clone()),
        start_epoch_ms: window.iter().filter_map(|event| event.epoch_ms).min(),
        end_epoch_ms: window.iter().filter_map(|event| event.epoch_ms).max(),
        first_row: distinct_rows.first().copied().unwrap_or(0),
        last_row: distinct_rows.last().copied().unwrap_or(0),
        tactic_count: seen_tactics.len() as i64,
        event_count: window.len() as i64,
        row_count: distinct_rows.len() as i64,
        // Severity leads with the strongest single match and rewards breadth of progression.
        score: (max_score + 10 * (seen_tactics.len() as i64 - 1)).min(100),
        tactic_names,
        technique_names,
        sample_rows,
        file_path: None,
        file_name: None,
        sample_file_rows: Vec::new(),
    })
}

/// Writes `chains` as the sole published chain set. Callers run this inside the same
/// transaction that publishes `_intel_match`, so readers never see matches and chains from
/// different scans.
pub fn publish_chains(conn: &Connection, chains: &[IntelChainSummary]) -> Result<()> {
    ensure_intel_chain_platform_column(conn)?;
    conn.execute("DELETE FROM _intel_chain", [])?;
    let mut stmt = conn.prepare(
        "INSERT INTO _intel_chain (
            chain_id, host, user, platform, start_epoch_ms, end_epoch_ms, first_row, last_row,
            tactic_count, event_count, row_count, score,
            tactic_names, technique_names, sample_rows
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
    )?;
    for chain in chains {
        stmt.execute(rusqlite::params![
            chain.chain_id,
            chain.host,
            chain.user,
            chain.platform,
            chain.start_epoch_ms,
            chain.end_epoch_ms,
            chain.first_row,
            chain.last_row,
            chain.tactic_count,
            chain.event_count,
            chain.row_count,
            chain.score,
            serde_json::to_string(&chain.tactic_names)?,
            serde_json::to_string(&chain.technique_names)?,
            serde_json::to_string(&chain.sample_rows)?,
        ])?;
    }
    Ok(())
}

/// Loads previously published chains from `_intel_chain` so restarting the app restores
/// correlated attack chains immediately without forcing a destructive re-scan.
pub fn load_published_chains(conn: &Connection) -> Result<Vec<IntelChainSummary>> {
    if !table_exists(conn, "_intel_chain")? {
        return Ok(Vec::new());
    }
    let has_platform = table_has_column(conn, "_intel_chain", "platform")?;
    let platform_col = if has_platform { "platform" } else { "NULL" };
    let sql = format!(
        "SELECT chain_id, host, user, {platform_col}, start_epoch_ms, end_epoch_ms, first_row, last_row,
                tactic_count, event_count, row_count, score,
                tactic_names, technique_names, sample_rows
         FROM _intel_chain
         ORDER BY chain_id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |row| {
        let tactic_json: String = row.get(12)?;
        let technique_json: String = row.get(13)?;
        let sample_json: String = row.get(14)?;
        Ok(IntelChainSummary {
            chain_id: row.get(0)?,
            host: row.get(1)?,
            user: row.get(2)?,
            platform: row.get(3)?,
            start_epoch_ms: row.get(4)?,
            end_epoch_ms: row.get(5)?,
            first_row: row.get(6)?,
            last_row: row.get(7)?,
            tactic_count: row.get(8)?,
            event_count: row.get(9)?,
            row_count: row.get(10)?,
            score: row.get(11)?,
            tactic_names: serde_json::from_str(&tactic_json).unwrap_or_default(),
            technique_names: serde_json::from_str(&technique_json).unwrap_or_default(),
            sample_rows: serde_json::from_str(&sample_json).unwrap_or_default(),
            file_path: None,
            file_name: None,
            sample_file_rows: Vec::new(),
        })
    })?;
    let mut chains = Vec::new();
    for item in rows {
        chains.push(item?);
    }
    Ok(chains)
}

/// Collects a balanced per-tactic sample of matched events from one database for cross-file
/// attack chain correlation. Capping per-tactic prevents one high-volume tactic (e.g. 40k C2
/// hits) from starving rarer tactics (Persistence, Collection, Discovery, Exfiltration).
pub fn collect_cross_file_events_from_db(
    conn: &Connection,
    file_path: &str,
    file_name: &str,
) -> Result<Vec<CrossFileChainEvent>> {
    if !table_exists(conn, "_intel_match")? {
        return Ok(Vec::new());
    }
    let host_column = detect_host_column(conn)?;
    let user_column = detect_user_column(conn)?;
    let platform_column = detect_platform_column(conn)?;
    let has_row_time = table_exists(conn, "_row_time")?
        && conn
            .query_row("SELECT EXISTS(SELECT 1 FROM _row_time LIMIT 1)", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap_or(0)
            != 0;

    let host_select = match &host_column {
        Some(column) => format!(", r.{}", crate::db::quote_ident(column)),
        None => ", NULL".to_string(),
    };
    let user_select = match &user_column {
        Some(column) => format!(", r.{}", crate::db::quote_ident(column)),
        None => ", NULL".to_string(),
    };
    let platform_select = match &platform_column {
        Some(column) => format!(", r.{}", crate::db::quote_ident(column)),
        None => ", NULL".to_string(),
    };
    let (time_select, time_join) = if has_row_time {
        (
            ", t.epoch_ms".to_string(),
            "LEFT JOIN _row_time t ON t.row_num = m.row_num".to_string(),
        )
    } else {
        (", NULL".to_string(), String::new())
    };

    let mut tactic_ids = Vec::new();
    {
        let mut tstmt = conn.prepare("SELECT DISTINCT tactic_id FROM _intel_match")?;
        let mut trows = tstmt.query([])?;
        while let Some(row) = trows.next()? {
            tactic_ids.push(row.get::<_, String>(0)?);
        }
    }

    let sql = format!(
        "SELECT m.row_num, m.tactic_id, m.tactic_name, m.technique_name, MAX(m.score)
                {host_select}{user_select}{time_select}{platform_select}
         FROM _intel_match m
         JOIN rows r ON r.row_num = m.row_num
         {time_join}
         WHERE m.tactic_id = ?1
         GROUP BY m.row_num, m.tactic_id, m.technique_id
         ORDER BY MAX(m.score) DESC, m.row_num ASC
         LIMIT {MAX_CROSS_FILE_EVENTS_PER_TACTIC}"
    );

    let mut out = Vec::new();
    let mut stmt = conn.prepare(&sql)?;
    for tactic_id in tactic_ids {
        let mut rows = stmt.query([&tactic_id])?;
        while let Some(row) = rows.next()? {
            out.push(CrossFileChainEvent {
                file_path: file_path.to_string(),
                file_name: file_name.to_string(),
                row_num: row.get(0)?,
                tactic_id: row.get(1)?,
                tactic_name: row.get(2)?,
                technique_name: row.get(3)?,
                score: row.get(4)?,
                host: row
                    .get::<_, Option<String>>(5)?
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty()),
                user: row
                    .get::<_, Option<String>>(6)?
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty()),
                epoch_ms: row.get(7)?,
                platform: row
                    .get::<_, Option<String>>(8)?
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty()),
            });
        }
    }
    Ok(out)
}

fn build_cross_file_chain(
    window: &[CrossFileChainEvent],
    require_multi_file: bool,
) -> Option<IntelChainSummary> {
    let mut tactic_names: Vec<String> = Vec::new();
    let mut seen_tactics: Vec<&str> = Vec::new();
    let mut technique_names: Vec<String> = Vec::new();
    let mut distinct_files: Vec<(&str, &str)> = Vec::new();
    let mut max_score = 0i64;

    for ev in window {
        if !seen_tactics.contains(&ev.tactic_id.as_str()) {
            seen_tactics.push(&ev.tactic_id);
            tactic_names.push(ev.tactic_name.clone());
        }
        if !technique_names.contains(&ev.technique_name)
            && technique_names.len() < MAX_TECHNIQUE_NAMES
        {
            technique_names.push(ev.technique_name.clone());
        }
        if !distinct_files.iter().any(|(p, _)| *p == ev.file_path.as_str()) {
            distinct_files.push((ev.file_path.as_str(), ev.file_name.as_str()));
        }
        max_score = max_score.max(ev.score);
    }

    let min_tactics = if max_score >= HIGH_SCORE_CHAIN_THRESHOLD {
        MIN_HIGH_SCORE_CHAIN_TACTICS
    } else {
        MIN_CHAIN_TACTICS
    };
    if seen_tactics.len() < min_tactics {
        return None;
    }
    if require_multi_file && distinct_files.len() < 2 {
        return None;
    }

    // Balance sample_file_rows across tactics so noisy tactics never crowd out rarer stages.
    let per_tactic_cap = (MAX_SAMPLE_ROWS / seen_tactics.len().max(1)).max(25);
    let mut tactic_counts: HashMap<&str, usize> = HashMap::new();
    let mut seen_pairs: std::collections::HashSet<(&str, i64)> = std::collections::HashSet::new();
    let mut sample_file_rows: Vec<ChainFileRow> = Vec::new();
    let mut sample_rows: Vec<i64> = Vec::new();

    for ev in window {
        if !seen_pairs.insert((ev.file_path.as_str(), ev.row_num)) {
            continue;
        }
        let tc = tactic_counts.entry(ev.tactic_id.as_str()).or_insert(0);
        if *tc < per_tactic_cap && sample_file_rows.len() < MAX_SAMPLE_ROWS {
            *tc += 1;
            sample_file_rows.push(ChainFileRow {
                path: ev.file_path.clone(),
                file_name: ev.file_name.clone(),
                row_num: ev.row_num,
            });
            sample_rows.push(ev.row_num);
        }
    }

    let first_row = sample_rows.iter().copied().min().unwrap_or(0);
    let last_row = sample_rows.iter().copied().max().unwrap_or(0);
    let total_distinct_rows = seen_pairs.len() as i64;

    let (file_path, file_name) = if distinct_files.len() == 1 {
        (
            Some(distinct_files[0].0.to_string()),
            Some(distinct_files[0].1.to_string()),
        )
    } else {
        let preview: Vec<&str> = distinct_files.iter().take(2).map(|(_, n)| *n).collect();
        let suffix = if distinct_files.len() > 2 { ", …" } else { "" };
        (
            None,
            Some(format!(
                "{} files ({}{})",
                distinct_files.len(),
                preview.join(", "),
                suffix
            )),
        )
    };

    let host = window.iter().find_map(|e| e.host.clone());
    let user = window.iter().find_map(|e| e.user.clone());
    let platform = window.iter().find_map(|e| e.platform.clone());

    Some(IntelChainSummary {
        chain_id: 0,
        host,
        user,
        platform,
        start_epoch_ms: window.iter().filter_map(|e| e.epoch_ms).min(),
        end_epoch_ms: window.iter().filter_map(|e| e.epoch_ms).max(),
        first_row,
        last_row,
        tactic_count: seen_tactics.len() as i64,
        event_count: window.len() as i64,
        row_count: total_distinct_rows,
        score: (max_score + 10 * (seen_tactics.len() as i64 - 1)).min(100),
        tactic_names,
        technique_names,
        sample_rows,
        file_path,
        file_name,
        sample_file_rows,
    })
}

/// Correlates multi-stage attack chains across multiple loaded evidence files (e.g. KAPE
/// Registry + EVTX + Browser + Network artifacts) so multi-tactic attacks spanning distinct
/// artifacts are surfaced even when no single file contains 3+ tactics within one window.
pub fn compute_cross_file_chains(
    events: &[CrossFileChainEvent],
    existing_single_file_chain_count: usize,
) -> Vec<IntelChainSummary> {
    if events.is_empty() {
        return Vec::new();
    }

    let mut chains: Vec<IntelChainSummary> = Vec::new();

    // Pass 1: Entity-scoped (host or user) temporal chains across >= 2 files within 24 hours.
    let mut entity_groups: HashMap<String, Vec<CrossFileChainEvent>> = HashMap::new();
    for ev in events {
        if ev.epoch_ms.is_none() {
            continue;
        }
        let key = match (&ev.host, &ev.user) {
            (Some(h), _) => format!("host:{}", h.to_ascii_lowercase()),
            (None, Some(u)) => format!("user:{}", u.to_ascii_lowercase()),
            (None, None) => continue,
        };
        entity_groups.entry(key).or_default().push(ev.clone());
    }

    for (_, mut group) in entity_groups {
        group.sort_by_key(|e| (e.epoch_ms.unwrap_or(0), e.row_num));
        let mut start = 0usize;
        while start < group.len() {
            let w_start = group[start].epoch_ms.unwrap_or(0);
            let mut end = start;
            while end + 1 < group.len()
                && group[end + 1].epoch_ms.unwrap_or(0) - w_start <= CROSS_FILE_ENTITY_WINDOW_MS
            {
                end += 1;
            }
            if let Some(chain) = build_cross_file_chain(&group[start..=end], true) {
                chains.push(chain);
                start = end + 1;
            } else {
                start += 1;
            }
        }
    }

    // Pass 2: Cross-artifact temporal chains within 4 hours when artifacts lack a common host column
    // (common in KAPE triage where RECmd/Browser/MFT have no Computer column while EVTX does).
    if chains.is_empty() {
        let mut timed: Vec<CrossFileChainEvent> =
            events.iter().filter(|e| e.epoch_ms.is_some()).cloned().collect();
        timed.sort_by_key(|e| (e.epoch_ms.unwrap_or(0), e.row_num));
        let mut start = 0usize;
        while start < timed.len() {
            let w_start = timed[start].epoch_ms.unwrap_or(0);
            let mut end = start;
            while end + 1 < timed.len()
                && timed[end + 1].epoch_ms.unwrap_or(0) - w_start <= CROSS_FILE_ARTIFACT_WINDOW_MS
            {
                end += 1;
            }
            if let Some(chain) = build_cross_file_chain(&timed[start..=end], true) {
                chains.push(chain);
                start = end + 1;
            } else {
                start += 1;
            }
        }
    }

    // Pass 3: Fallback when 3+ distinct tactics exist across the case (e.g. mixed artifact eras
    // like OS-install Registry LastWrite timestamps + incident EVTX timestamps) and no temporal
    // chain fired yet — build a case-level multi-tactic progression chain so examiners can pivot.
    if chains.is_empty() && existing_single_file_chain_count == 0 {
        let mut sorted = events.to_vec();
        sorted.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.epoch_ms.cmp(&b.epoch_ms))
                .then_with(|| a.row_num.cmp(&b.row_num))
        });
        if let Some(chain) = build_cross_file_chain(&sorted, false) {
            chains.push(chain);
        }
    }

    chains.sort_by(|a, b| {
        b.tactic_count
            .cmp(&a.tactic_count)
            .then_with(|| b.score.cmp(&a.score))
            .then_with(|| b.event_count.cmp(&a.event_count))
            .then_with(|| a.first_row.cmp(&b.first_row))
    });
    chains.truncate(MAX_PUBLISHED_CHAINS);
    chains
}

/// The chain grouping host column: the examiner's (or detector's) non-rejected `host`
/// mapping. Shared with the report's Attack Story sheet so story reconstruction filters by
/// the same column the chains were grouped on.
pub fn detect_host_column(conn: &Connection) -> Result<Option<String>> {
    if !table_exists(conn, "_column_roles")? {
        return Ok(None);
    }
    let column = conn
        .query_row(
            "SELECT sql_name FROM _column_roles
             WHERE role = 'host' AND status IN ('suggested', 'confirmed')",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    Ok(column)
}

pub fn detect_user_column(conn: &Connection) -> Result<Option<String>> {
    if !table_exists(conn, "_column_roles")? {
        return Ok(None);
    }
    let column = conn
        .query_row(
            "SELECT sql_name FROM _column_roles
             WHERE role = 'user' AND status IN ('suggested', 'confirmed')",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    Ok(column)
}

pub fn detect_platform_column(conn: &Connection) -> Result<Option<String>> {
    if !table_exists(conn, "rows")? {
        return Ok(None);
    }
    for candidate in ["norm_platform", "platform"] {
        if table_has_column(conn, "rows", candidate)? {
            return Ok(Some(candidate.to_string()));
        }
    }
    Ok(None)
}

fn ensure_intel_chain_platform_column(conn: &Connection) -> Result<()> {
    if table_exists(conn, "_intel_chain")? && !table_has_column(conn, "_intel_chain", "platform")? {
        conn.execute("ALTER TABLE _intel_chain ADD COLUMN platform TEXT", [])?;
    }
    Ok(())
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({})", crate::db::quote_ident(table)))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        if row
            .get::<_, String>(1)?
            .eq_ignore_ascii_case(column)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool> {
    let exists: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [name],
        |row| row.get(0),
    )?;
    Ok(exists != 0)
}
