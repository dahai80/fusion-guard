use crate::{Redactor, CREDENTIAL_PATTERNS};
use serde::Serialize;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

// Issue #55 deliverables 2+3: TraceSanitizer wraps the existing Redactor with trace/diff-blob
// framing, and quarantines (not just redacts) traces carrying private-key material.
// The trace framing input is generic JSONL (one JSON object per line) — the fusion-core
// TraceRecord v1 schema is a compatible refinement of it, so the sanitizer does not block on
// the upstream contracts issue.

/// Quarantine-worthy pattern names: material whose presence in a trace means the trace must be
/// pulled out of the ordinary store, not merely masked in place.
const QUARANTINE_PATTERNS: &[&str] = &["private_key"];

/// Per-pattern hit counts for a sanitize run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PatternHit {
    pub name: String,
    pub count: usize,
}

/// Overall verdict of a sanitize run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SanitizeVerdict {
    /// Nothing sensitive found.
    Clean,
    /// Sensitive content found and masked in place; safe to store.
    Redacted,
    /// Quarantine-worthy material found; the original was moved to the quarantine store.
    Quarantined,
}

/// Structured report for one sanitize_trace / sanitize_diff_blob call (issue #55 deliverable 2).
#[derive(Debug, Clone, Serialize)]
pub struct SanitizeReport {
    /// "trace" (JSONL) or "diff_blob".
    pub input_kind: &'static str,
    /// trace: JSONL records scanned; diff_blob: 1.
    pub records_scanned: usize,
    /// Records (or blob) that contained at least one sensitive hit.
    pub redacted_records: usize,
    /// Records skipped because the line was not valid JSON (non-fatal, content kept unmasked).
    pub malformed_records: usize,
    pub hits: Vec<PatternHit>,
    pub verdict: SanitizeVerdict,
    /// Quarantine store file paths written for this run (empty unless quarantined).
    pub quarantined_paths: Vec<String>,
    /// Set when quarantine-worthy material was found but the quarantine write failed —
    /// the caller must NOT store the (even redacted) input as if it were clean.
    pub quarantine_failed: bool,
}

/// Filesystem quarantine store (issue #55 deliverable 3): one 0600 file per quarantined record.
/// Containment, not reversible storage — reveal/redact token plumbing does not apply here.
pub struct QuarantineStore {
    dir: PathBuf,
}

impl QuarantineStore {
    pub fn new(dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&dir);
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Persist one quarantined payload; returns the file path it landed at.
    pub fn put(&self, payload: &str, reason: &str) -> std::io::Result<PathBuf> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let path = self.dir.join(format!("q_{}_{}", ts, Self::slug(reason)));
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(payload.as_bytes())?;
        f.write_all(b"\n")?;
        tracing::warn!(
            "trace record quarantined | dir={} | reason={}",
            self.dir.display(),
            reason
        );
        Ok(path)
    }

    pub fn count(&self) -> usize {
        fs::read_dir(&self.dir)
            .map(|entries| {
                entries
                    .filter_map(|e| e.ok())
                    .filter(|e| {
                        e.path()
                            .file_name()
                            .and_then(|n| n.to_str())
                            .map(|n| n.starts_with("q_"))
                            .unwrap_or(false)
                    })
                    .count()
            })
            .unwrap_or(0)
    }

    fn slug(reason: &str) -> String {
        reason
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .take(48)
            .collect()
    }
}

/// Trace/diff-blob framing on top of [`Redactor`] (issue #55 deliverable 2).
pub struct TraceSanitizer {
    redactor: Redactor,
    quarantine: Option<QuarantineStore>,
}

impl TraceSanitizer {
    pub fn new(redactor: Redactor, quarantine: Option<QuarantineStore>) -> Self {
        Self {
            redactor,
            quarantine,
        }
    }

    /// Credential-subset Redactor preloaded with CREDENTIAL_PATTERNS — the common trace use case.
    pub fn with_credential_patterns(
        quarantine: Option<QuarantineStore>,
    ) -> Result<Self, crate::RedactError> {
        Ok(Self {
            redactor: Redactor::with_patterns(CREDENTIAL_PATTERNS)?,
            quarantine,
        })
    }

    /// Sanitize a JSONL trace stream: each line is one JSON object; every string value is
    /// redacted recursively (keys and structure stay visible). Malformed lines are counted
    /// and passed through unmasked (never silently dropped).
    pub fn sanitize_trace(&self, jsonl: &str) -> SanitizeReport {
        let mut report = self.blank_report("trace");
        for line in jsonl.lines() {
            if line.trim().is_empty() {
                continue;
            }
            report.records_scanned += 1;
            let mut value = match serde_json::from_str::<serde_json::Value>(line) {
                Ok(v) => v,
                Err(_) => {
                    report.malformed_records += 1;
                    tracing::warn!("trace line is not valid JSON, left unmasked");
                    continue;
                }
            };
            let (hits, quarantine_hits) = self.redact_json_value(&mut value);
            merge_hits(&mut report.hits, hits);
            if quarantine_hits.is_empty() {
                if report_hits(&report.hits) > 0 {
                    report.redacted_records += 1;
                }
            } else {
                report.redacted_records += 1;
                self.quarantine_payload(&mut report, line, &quarantine_hits.join(","));
            }
        }
        finish_verdict(&mut report);
        report
    }

    /// Sanitize a unified-diff blob as one unit of text; private-key material quarantines
    /// the whole blob.
    pub fn sanitize_diff_blob(&self, blob: &str) -> SanitizeReport {
        let mut report = self.blank_report("diff_blob");
        report.records_scanned = 1;
        let (_redacted, hits) = self.redactor.redact_detailed(blob);
        let quarantine_reason = hits
            .iter()
            .filter(|h| QUARANTINE_PATTERNS.contains(&h.name.as_str()))
            .map(|h| h.name.clone())
            .collect::<Vec<_>>()
            .join(",");
        report.hits = hits;
        if !quarantine_reason.is_empty() {
            report.redacted_records = 1;
            self.quarantine_payload(&mut report, blob, &quarantine_reason);
        } else if report_hits(&report.hits) > 0 {
            report.redacted_records = 1;
        }
        finish_verdict(&mut report);
        report
    }

    /// Redact every string value in a JSON tree in place; returns per-pattern hit counts and
    /// the quarantine-worthy pattern names encountered.
    fn redact_json_value(&self, value: &mut serde_json::Value) -> (Vec<PatternHit>, Vec<String>) {
        let mut hits: Vec<PatternHit> = Vec::new();
        let mut quarantine_hits: Vec<String> = Vec::new();
        match value {
            serde_json::Value::String(s) => {
                let (redacted, per_pattern) = self.redactor.redact_detailed(s);
                merge_hits(&mut hits, per_pattern);
                for h in &hits {
                    if QUARANTINE_PATTERNS.contains(&h.name.as_str()) {
                        quarantine_hits.push(h.name.clone());
                    }
                }
                *s = redacted;
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    let (h, q) = self.redact_json_value(item);
                    merge_hits(&mut hits, h);
                    quarantine_hits.extend(q);
                }
            }
            serde_json::Value::Object(map) => {
                for (_, v) in map.iter_mut() {
                    let (h, q) = self.redact_json_value(v);
                    merge_hits(&mut hits, h);
                    quarantine_hits.extend(q);
                }
            }
            _ => {}
        }
        (hits, quarantine_hits)
    }

    fn quarantine_payload(&self, report: &mut SanitizeReport, payload: &str, reason: &str) {
        match &self.quarantine {
            Some(store) => match store.put(payload, reason) {
                Ok(path) => report.quarantined_paths.push(path.display().to_string()),
                Err(e) => {
                    report.quarantine_failed = true;
                    tracing::error!(
                        "quarantine write failed (caller must not store as clean): {}",
                        e
                    );
                }
            },
            None => {
                report.quarantine_failed = true;
                tracing::error!(
                    "quarantine-worthy material but no quarantine store configured — refusing to mark clean"
                );
            }
        }
    }

    fn blank_report(&self, kind: &'static str) -> SanitizeReport {
        SanitizeReport {
            input_kind: kind,
            records_scanned: 0,
            redacted_records: 0,
            malformed_records: 0,
            hits: Vec::new(),
            verdict: SanitizeVerdict::Clean,
            quarantined_paths: Vec::new(),
            quarantine_failed: false,
        }
    }
}

fn merge_hits(into: &mut Vec<PatternHit>, from: Vec<PatternHit>) {
    for hit in from {
        if let Some(existing) = into.iter_mut().find(|h| h.name == hit.name) {
            existing.count += hit.count;
        } else {
            into.push(hit);
        }
    }
}

fn report_hits(hits: &[PatternHit]) -> usize {
    hits.iter().map(|h| h.count).sum()
}

fn finish_verdict(report: &mut SanitizeReport) {
    report.verdict = if !report.quarantined_paths.is_empty() || report.quarantine_failed {
        SanitizeVerdict::Quarantined
    } else if report_hits(&report.hits) > 0 {
        SanitizeVerdict::Redacted
    } else {
        SanitizeVerdict::Clean
    };
}
