use fg_redact::{QuarantineStore, SanitizeVerdict, TraceSanitizer};

fn sanitizer_with_quarantine(dir: std::path::PathBuf) -> TraceSanitizer {
    let store = QuarantineStore::new(dir);
    TraceSanitizer::with_credential_patterns(Some(store)).expect("sanitizer build")
}

#[test]
fn clean_trace_reported_clean() {
    let tmp = std::env::temp_dir().join(format!("fg-trace-clean-{}", std::process::id()));
    let s = sanitizer_with_quarantine(tmp.clone());
    let report = s.sanitize_trace(
        r#"{"event":"tool_call","command":"ls -la","outcome":"ok"}
{"event":"tool_call","command":"cargo test","outcome":"ok"}"#,
    );
    assert_eq!(report.verdict, SanitizeVerdict::Clean);
    assert_eq!(report.records_scanned, 2);
    assert_eq!(report.redacted_records, 0);
    assert!(report.hits.is_empty());
    let _ = std::fs::remove_dir_all(tmp);
}

#[test]
fn trace_strings_redacted_recursively_with_per_pattern_hits() {
    let tmp = std::env::temp_dir().join(format!("fg-trace-redact-{}", std::process::id()));
    let s = sanitizer_with_quarantine(tmp.clone());
    let trace = r#"{"event":"log","msg":"connect postgres://user:secretpw@db.internal/prod","meta":{"nested":"Authorization: Bearer abc.def.ghi"}}"#;
    let report = s.sanitize_trace(trace);
    assert_eq!(report.verdict, SanitizeVerdict::Redacted);
    assert_eq!(report.records_scanned, 1);
    assert_eq!(report.redacted_records, 1);
    assert!(
        report
            .hits
            .iter()
            .any(|h| h.name == "conn_string" && h.count >= 1),
        "conn_string hit expected, got {:?}",
        report.hits
    );
    assert!(report.quarantined_paths.is_empty());
    let _ = std::fs::remove_dir_all(tmp);
}

#[test]
fn private_key_trace_quarantined() {
    let tmp = std::env::temp_dir().join(format!("fg-trace-quar-{}", std::process::id()));
    let qdir = tmp.join("quarantine");
    let s = sanitizer_with_quarantine(qdir.clone());
    let trace = r#"{"event":"file_read","content":"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"}"#;
    let report = s.sanitize_trace(trace);
    assert_eq!(report.verdict, SanitizeVerdict::Quarantined);
    assert_eq!(report.quarantined_paths.len(), 1);
    let path = &report.quarantined_paths[0];
    assert!(
        std::path::Path::new(path).exists(),
        "quarantine file {path}"
    );
    let body = std::fs::read_to_string(path).expect("read quarantine file");
    assert!(body.contains("event"), "original record preserved");
    assert_eq!(QuarantineStore::new(qdir.clone()).count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "quarantine file must be 0600");
    }
    let _ = std::fs::remove_dir_all(tmp);
}

#[test]
fn malformed_jsonl_line_counted_not_dropped() {
    let tmp = std::env::temp_dir().join(format!("fg-trace-mal-{}", std::process::id()));
    let s = sanitizer_with_quarantine(tmp.clone());
    let report = s.sanitize_trace("{\"ok\":1}\nnot-json-at-all\n{\"ok\":2}\n");
    assert_eq!(report.records_scanned, 3);
    assert_eq!(report.malformed_records, 1);
    assert_eq!(report.verdict, SanitizeVerdict::Clean);
    let _ = std::fs::remove_dir_all(tmp);
}

#[test]
fn diff_blob_api_key_redacted() {
    let tmp = std::env::temp_dir().join(format!("fg-trace-diff-{}", std::process::id()));
    let s = sanitizer_with_quarantine(tmp.clone());
    let blob = "--- a/src/main.rs\n+++ b/src/main.rs\n@@ -1,3 +1,4 @@\n+let key = \"api_key=AKIA1234567890ABCD\";\n fn main() {}";
    let report = s.sanitize_diff_blob(blob);
    assert_eq!(report.input_kind, "diff_blob");
    assert_eq!(report.verdict, SanitizeVerdict::Redacted);
    assert_eq!(report.records_scanned, 1);
    let _ = std::fs::remove_dir_all(tmp);
}

#[test]
fn diff_blob_private_key_quarantined_whole_blob() {
    let tmp = std::env::temp_dir().join(format!("fg-trace-diffq-{}", std::process::id()));
    let s = sanitizer_with_quarantine(tmp.join("q"));
    let blob = "--- a/deploy/id_server\n+++ b/deploy/id_server\n@@ -0,0 +1 @@\n+-----BEGIN OPENSSH PRIVATE KEY-----\n+b3BlbnNzaC1rZXktdjEAAAAA\n+-----END OPENSSH PRIVATE KEY-----";
    let report = s.sanitize_diff_blob(blob);
    assert_eq!(report.verdict, SanitizeVerdict::Quarantined);
    assert!(!report.quarantined_paths.is_empty());
    let _ = std::fs::remove_dir_all(tmp);
}

#[test]
fn no_quarantine_store_configured_fails_visible() {
    let s = TraceSanitizer::with_credential_patterns(None).expect("sanitizer build");
    let trace = r#"{"content":"-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----"}"#;
    let report = s.sanitize_trace(trace);
    assert_eq!(report.verdict, SanitizeVerdict::Quarantined);
    assert!(report.quarantine_failed, "must fail visibly, not silently");
    assert!(report.quarantined_paths.is_empty());
}
