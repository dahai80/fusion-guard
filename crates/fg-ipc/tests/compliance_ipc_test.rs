// Issue #62 (settlement P2): UDS contract tests for the five new compliance methods —
// guard.admit.material, guard.compliance.scan / approve / recheck / latest_pass.
// Fail-closed semantics: block verdicts never approvable (-32012), ack ids must be a
// subset of the presented verdict, approvals bind to the persisted scan verdict.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use fg_ipc::IpcServer;
use fg_store::AuditStore;

const TEST_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const TIER2_BODY: &[u8] = b"we offer unlimited revisions for this project";

fn ensure_env() -> PathBuf {
    if std::env::var("FUSION_GUARD_TOKEN_KEY").is_err() {
        std::env::set_var("FUSION_GUARD_TOKEN_KEY", TEST_KEY_HEX);
    }
    let dir = std::env::temp_dir().join(format!(
        "fg-compliance-test-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("FUSION_GUARD_DATA_DIR", &dir);
    dir
}

async fn spawn_server(dir: &std::path::Path) -> PathBuf {
    let db = dir.join("guard-compliance.db");
    let short = uuid::Uuid::new_v4().simple().to_string();
    let sock = PathBuf::from(format!(
        "/tmp/fg-compliance-{}-{}.sock",
        std::process::id(),
        &short[..8]
    ));
    let _ = std::fs::remove_file(&sock);
    std::env::set_var("FUSION_GUARD_SOCK", &sock);
    let store = Arc::new(AuditStore::open(&db).unwrap());
    let engine = fg_audit_engine::AuditEngine::new(store.clone()).unwrap();
    let server = IpcServer::new(engine, store);
    let s = sock.clone();
    tokio::spawn(async move {
        if let Err(e) = server.serve(s).await {
            tracing::error!(error = %e, "test server exited");
        }
    });
    for _ in 0..100 {
        if sock.exists() {
            return sock;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("server sock never appeared: {}", sock.display());
}

fn raw_call(sock: &std::path::Path, req: &str) -> serde_json::Value {
    let mut stream = UnixStream::connect(sock).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&[0x0A]).unwrap();
    stream.flush().unwrap();
    let mut reader = BufReader::new(stream);
    let mut buf = Vec::new();
    reader.read_until(0x0A, &mut buf).unwrap();
    while buf.last() == Some(&0x0A) {
        buf.pop();
    }
    serde_json::from_slice(&buf).unwrap()
}

fn result_of(resp: &serde_json::Value) -> serde_json::Value {
    match resp.get("result") {
        Some(r) if r.is_object() => r.clone(),
        _ => panic!("unexpected response: {resp}"),
    }
}

fn error_of(resp: &serde_json::Value) -> serde_json::Value {
    match resp.get("error") {
        Some(e) if e.is_object() => e.clone(),
        _ => panic!("expected error response: {resp}"),
    }
}

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn scan_params(policy: &str, name: &str, body: &[u8]) -> String {
    format!(
        r#"{{"tenant_id":"default","action":"import","target":"m-1","policy_version":"{policy}","artifacts":[{{"name":"{name}","content_b64":"{}"}}]}}"#,
        b64(body)
    )
}

fn call_scan(sock: &std::path::Path, params: &str) -> serde_json::Value {
    let req =
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"guard.compliance.scan","params":{params}}}"#);
    result_of(&raw_call(sock, &req))
}

// ---------- guard.admit.material ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admit_material_blocked_and_admitted() {
    let dir = ensure_env();
    let sock = spawn_server(&dir).await;

    let req = r#"{"jsonrpc":"2.0","id":1,"method":"guard.admit.material","params":{"tenant_id":"default","source":"csv-upload","kind":"acquisition","facts":{"restricted":true}}}"#;
    let p = result_of(&raw_call(&sock, req));
    assert_eq!(p["decision"], "blocked_scope");
    assert_eq!(p["reason"], "restricted");

    let req = r#"{"jsonrpc":"2.0","id":2,"method":"guard.admit.material","params":{"tenant_id":"default","source":"csv-upload","kind":"acquisition","facts":{"restricted":false,"model_scope":"auto"}}}"#;
    let p = result_of(&raw_call(&sock, req));
    assert_eq!(p["decision"], "admit");
    assert!(p["reason"].is_null());

    // Unknown scope fails closed with the canonical reason vocabulary.
    let req = r#"{"jsonrpc":"2.0","id":3,"method":"guard.admit.material","params":{"tenant_id":"default","source":"s","kind":"acquisition","facts":{"model_scope":"hyper_cloud_max"}}}"#;
    let p = result_of(&raw_call(&sock, req));
    assert_eq!(p["decision"], "blocked_scope");
    assert_eq!(p["reason"], "unknown_scope");

    // Non-acquisition kinds pass through ungated.
    let req = r#"{"jsonrpc":"2.0","id":4,"method":"guard.admit.material","params":{"tenant_id":"default","source":"s","kind":"g1_decision","facts":{"restricted":true}}}"#;
    let p = result_of(&raw_call(&sock, req));
    assert_eq!(p["decision"], "admit");

    // Kindless legacy lines stay gated (conservative).
    let req = r#"{"jsonrpc":"2.0","id":5,"method":"guard.admit.material","params":{"tenant_id":"default","source":"s","facts":{"restricted":true}}}"#;
    let p = result_of(&raw_call(&sock, req));
    assert_eq!(p["decision"], "blocked_scope");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admit_material_is_tenant_scoped() {
    let dir = ensure_env();
    let sock = spawn_server(&dir).await;

    let req = r#"{"jsonrpc":"2.0","id":1,"method":"guard.admit.material","params":{"tenant_id":"other-tenant","source":"s","kind":"acquisition","facts":{}}}"#;
    let resp = raw_call(&sock, req);
    let e = error_of(&resp);
    assert_eq!(
        e["code"], -32001,
        "cross-tenant admit must be denied: {resp}"
    );
}

// ---------- guard.compliance.scan ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_block_verdict_persisted_and_not_approvable() {
    let dir = ensure_env();
    let sock = spawn_server(&dir).await;

    let params = scan_params("p1", "b.txt", b"pay via paypal to settle");
    let v = call_scan(&sock, &params);
    assert_eq!(v["decision"], "block");
    assert_eq!(v["rule_ids"], serde_json::json!(["off-platform-payment"]));
    assert_eq!(v["rules_version"], "v1");
    assert!(!v["payload_hash"].as_str().unwrap().is_empty());

    // A block verdict can never be approved (fail-closed, -32012).
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"guard.compliance.approve","params":{{"tenant_id":"default","action":"import","target":"m-1","payload_hash":{},"policy_version":"p1","rules_version":"v1","decision":"block","actor":"op","current_review_ids":[],"acknowledged_review_ids":[],"valid_until":9999999999}}}}"#,
        serde_json::to_string(v["payload_hash"].as_str().unwrap()).unwrap()
    );
    let resp = raw_call(&sock, &req);
    let e = error_of(&resp);
    assert_eq!(e["code"], -32012, "block approval must be denied: {resp}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_review_then_approve_then_latest_pass() {
    let dir = ensure_env();
    let sock = spawn_server(&dir).await;

    let v = call_scan(&sock, &scan_params("p1", "terms.txt", TIER2_BODY));
    assert_eq!(v["decision"], "review");
    let ids: Vec<String> = v["current_review_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids.len(), 1);

    // Approve with acks not part of the presented verdict must fail.
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"guard.compliance.approve","params":{{"tenant_id":"default","action":"import","target":"m-1","payload_hash":{},"policy_version":"p1","rules_version":"v1","decision":"review","actor":"op","current_review_ids":{},"acknowledged_review_ids":["cr1:bogus"],"valid_until":9999999999}}}}"#,
        serde_json::to_string(v["payload_hash"].as_str().unwrap()).unwrap(),
        serde_json::to_string(&ids).unwrap()
    );
    let e = error_of(&raw_call(&sock, &req));
    assert_eq!(e["code"], -32012, "foreign ack id must be denied: {e}");

    // Approve with a decision that mismatches the persisted scan must fail.
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"guard.compliance.approve","params":{{"tenant_id":"default","action":"import","target":"m-1","payload_hash":{},"policy_version":"p1","rules_version":"v1","decision":"pass","actor":"op","current_review_ids":{},"acknowledged_review_ids":{},"valid_until":9999999999}}}}"#,
        serde_json::to_string(v["payload_hash"].as_str().unwrap()).unwrap(),
        serde_json::to_string(&ids).unwrap(),
        serde_json::to_string(&ids).unwrap()
    );
    let e = error_of(&raw_call(&sock, &req));
    assert_eq!(e["code"], -32012, "decision mismatch must be denied: {e}");

    // Approve with no persisted scan for the payload must fail.
    let req = r#"{"jsonrpc":"2.0","id":4,"method":"guard.compliance.approve","params":{"tenant_id":"default","action":"import","target":"m-1","payload_hash":"deadbeefdeadbeef","policy_version":"p1","rules_version":"v1","decision":"review","actor":"op","current_review_ids":[],"acknowledged_review_ids":[],"valid_until":9999999999}}"#;
    let e = error_of(&raw_call(&sock, req));
    assert_eq!(e["code"], -32012, "unscanned payload must be denied: {e}");

    // Valid approval: acks ⊆ presented ids, decision + versions match persisted scan.
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":5,"method":"guard.compliance.approve","params":{{"tenant_id":"default","action":"import","target":"m-1","payload_hash":{},"policy_version":"p1","rules_version":"v1","decision":"review","actor":"op","current_review_ids":{},"acknowledged_review_ids":{},"valid_until":9999999999}}}}"#,
        serde_json::to_string(v["payload_hash"].as_str().unwrap()).unwrap(),
        serde_json::to_string(&ids).unwrap(),
        serde_json::to_string(&ids).unwrap()
    );
    let p = result_of(&raw_call(&sock, &req));
    assert_eq!(
        p["acknowledged_review_ids"],
        serde_json::to_value(&ids).unwrap()
    );
    assert_eq!(p["actor_valid"], serde_json::Value::Null); // shape guard: no stray fields expected

    // latest_pass fail-closed: valid for the approved payload + versions.
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":6,"method":"guard.compliance.latest_pass","params":{{"tenant_id":"default","action":"import","target":"m-1","payload_hash":{},"policy_version":"p1","rules_version":"v1"}}}}"#,
        serde_json::to_string(v["payload_hash"].as_str().unwrap()).unwrap()
    );
    let p = result_of(&raw_call(&sock, &req));
    assert_eq!(p["valid"], true);

    // latest_pass denies an unknown payload.
    let req = r#"{"jsonrpc":"2.0","id":7,"method":"guard.compliance.latest_pass","params":{"tenant_id":"default","action":"import","target":"m-1","payload_hash":"cafecafecafecafe","policy_version":"p1","rules_version":"v1"}}"#;
    let e = error_of(&raw_call(&sock, req));
    assert_eq!(e["code"], -32012, "unknown payload must be denied: {e}");

    // latest_pass denies a version mismatch.
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":8,"method":"guard.compliance.latest_pass","params":{{"tenant_id":"default","action":"import","target":"m-1","payload_hash":{},"policy_version":"p1","rules_version":"v9"}}}}"#,
        serde_json::to_string(v["payload_hash"].as_str().unwrap()).unwrap()
    );
    let e = error_of(&raw_call(&sock, &req));
    assert_eq!(e["code"], -32012, "version mismatch must be denied: {e}");
}

// ---------- guard.compliance.recheck ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recheck_reuses_acks_for_identical_payload() {
    let dir = ensure_env();
    let sock = spawn_server(&dir).await;

    let v = call_scan(&sock, &scan_params("p1", "terms.txt", TIER2_BODY));
    assert_eq!(v["decision"], "review");
    let ids: Vec<String> = v["current_review_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();

    let req = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"guard.compliance.approve","params":{{"tenant_id":"default","action":"import","target":"m-1","payload_hash":{},"policy_version":"p1","rules_version":"v1","decision":"review","actor":"op","current_review_ids":{},"acknowledged_review_ids":{},"valid_until":9999999999}}}}"#,
        serde_json::to_string(v["payload_hash"].as_str().unwrap()).unwrap(),
        serde_json::to_string(&ids).unwrap(),
        serde_json::to_string(&ids).unwrap()
    );
    result_of(&raw_call(&sock, &req));

    // Recheck the identical payload: acks are reused and the decision upgrades to pass.
    let recheck = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"guard.compliance.recheck","params":{{"tenant_id":"default","action":"import","target":"m-1","scan":{{"action":"import","target":"m-1","policy_version":"p1","artifacts":[{{"name":"terms.txt","content_b64":"{}"}}]}}}}}}"#,
        b64(TIER2_BODY)
    );
    let p = result_of(&raw_call(&sock, &recheck));
    assert_eq!(p["decision"], "pass", "ack reuse must upgrade to pass: {p}");
    assert_eq!(
        p["acknowledged_review_ids"],
        serde_json::to_value(&ids).unwrap()
    );

    // Recheck with a NEW payload: no ack reuse, review again.
    let recheck = format!(
        r#"{{"jsonrpc":"2.0","id":4,"method":"guard.compliance.recheck","params":{{"tenant_id":"default","action":"import","target":"m-1","scan":{{"action":"import","target":"m-1","policy_version":"p1","artifacts":[{{"name":"terms.txt","content_b64":"{}"}}]}}}}}}"#,
        b64(b"we offer unlimited revisions for this whole project")
    );
    let p = result_of(&raw_call(&sock, &recheck));
    assert_eq!(
        p["decision"], "review",
        "new payload must not reuse acks: {p}"
    );
    assert!(p["acknowledged_review_ids"].as_array().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recheck_tier1_block_wins_over_approval() {
    let dir = ensure_env();
    let sock = spawn_server(&dir).await;

    // Approve a clean scan first.
    let clean = scan_params("p1", "ok.txt", b"plain delivery notes");
    let v = call_scan(&sock, &clean);
    assert_eq!(v["decision"], "pass");
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"guard.compliance.approve","params":{{"tenant_id":"default","action":"import","target":"m-1","payload_hash":{},"policy_version":"p1","rules_version":"v1","decision":"pass","actor":"op","current_review_ids":[],"acknowledged_review_ids":[],"valid_until":9999999999}}}}"#,
        serde_json::to_string(v["payload_hash"].as_str().unwrap()).unwrap()
    );
    result_of(&raw_call(&sock, &req));

    // Recheck with a Tier 1 hit in the payload: block always wins, no ack reuse path.
    let recheck = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"guard.compliance.recheck","params":{{"tenant_id":"default","action":"import","target":"m-1","scan":{{"action":"import","target":"m-1","policy_version":"p1","artifacts":[{{"name":"ok.txt","content_b64":"{}"}}]}}}}}}"#,
        b64(b"pay via paypal to settle")
    );
    let p = result_of(&raw_call(&sock, &recheck));
    assert_eq!(p["decision"], "block", "tier1 must block on recheck: {p}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_is_tenant_scoped() {
    let dir = ensure_env();
    let sock = spawn_server(&dir).await;

    let req = r#"{"jsonrpc":"2.0","id":1,"method":"guard.compliance.scan","params":{"tenant_id":"other-tenant","action":"import","target":"m-1","policy_version":"p1","artifacts":[]}}"#.to_string();
    let resp = raw_call(&sock, &req);
    let e = error_of(&resp);
    assert_eq!(
        e["code"], -32001,
        "cross-tenant scan must be denied: {resp}"
    );
}
