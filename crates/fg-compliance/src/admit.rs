use serde::Serialize;

pub const APPROVED_MODEL_SCOPES: [&str; 5] = [
    "auto",
    "local_first",
    "cloud_first",
    "cloud_only",
    "explicit",
];

pub const REASON_RESTRICTED: &str = "restricted";
pub const REASON_NO_LLM: &str = "no_llm";
pub const REASON_LOCAL_ONLY: &str = "local_only";
pub const REASON_UNKNOWN_SCOPE: &str = "unknown_scope";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdmitDecision {
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn blocked(reason: &str) -> AdmitDecision {
    AdmitDecision {
        decision: "blocked_scope".to_string(),
        reason: Some(reason.to_string()),
    }
}

fn admitted() -> AdmitDecision {
    AdmitDecision {
        decision: "admit".to_string(),
        reason: None,
    }
}

// Single authority for the material-scope admission gate (contract 01,
// settlement plan P2). Canonical reason vocabulary mirrors the console
// Python gate (`_scope_block_reason`): restricted / no_llm / local_only /
// unknown_scope. The gate applies to acquisition material only; callers
// pass kind=None for legacy kindless lines which stay gated (conservative).
pub fn admit_material(kind: Option<&str>, facts: &serde_json::Value) -> AdmitDecision {
    match kind {
        Some(k) if k != "acquisition" => return admitted(),
        _ => {}
    }
    if facts.get("restricted") == Some(&serde_json::Value::Bool(true)) {
        return blocked(REASON_RESTRICTED);
    }
    let scope = facts
        .get("model_scope")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if scope.is_empty() {
        return blocked(REASON_UNKNOWN_SCOPE);
    }
    if scope == "no_llm" {
        return blocked(REASON_NO_LLM);
    }
    if scope == "local_only" {
        return blocked(REASON_LOCAL_ONLY);
    }
    if !APPROVED_MODEL_SCOPES.contains(&scope) {
        return blocked(REASON_UNKNOWN_SCOPE);
    }
    admitted()
}
