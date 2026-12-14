use serde::Serialize;
use std::collections::BTreeSet;

// Issue #55 deliverable 1: PatchRedlineGuard — validate unified-diff patches before `git apply`.
// Hard-reject semantics: any violation flips `allowed` to false with a structured violation list;
// the caller (harness / pipeline) must not apply the patch, and per issue #52 the rejection is a
// verdict, not a retriable failure signal.

/// Structured violation kinds surfaced by the redline check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ViolationKind {
    /// Touched path matches a forbidden-path rule (lockfiles, CI workflows, ...).
    ForbiddenPath,
    /// Touched path escapes the patch root (`..` segment, absolute path, drive-qualified).
    PathTraversal,
}

impl ViolationKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ViolationKind::ForbiddenPath => "forbidden_path",
            ViolationKind::PathTraversal => "path_traversal",
        }
    }
}

/// One redline violation: kind, touched path, and the rule name that rejected it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Violation {
    pub kind: ViolationKind,
    pub path: String,
    pub rule: String,
}

/// Verdict for a patch: `allowed == false` means hard-reject (do not `git apply`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PatchVerdict {
    pub allowed: bool,
    pub files_checked: usize,
    pub violations: Vec<Violation>,
}

/// Paths a patch must never touch: VCS lockfiles and CI workflow definitions.
/// Lockfiles are generated artifacts (manual edits signal dependency-injection attempts);
/// `.github/workflows/` changes alter the CI trust boundary itself.
const FORBIDDEN_EXACT: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Pipfile.lock",
    "composer.lock",
    "Gemfile.lock",
];

const FORBIDDEN_SUFFIXES: &[&str] = &["*.lock"];

const FORBIDDEN_PREFIXES: &[&str] = &[".github/workflows/", ".gitlab/ci/", ".circleci/"];

/// Validate a unified diff before `git apply`. Returns a hard-reject verdict when any touched
/// path hits a forbidden-path rule or escapes the patch root. Input without any parseable
/// file header yields an allowed vacuous verdict (nothing to apply).
pub fn check_patch(diff: &str) -> PatchVerdict {
    let paths = touched_paths(diff);
    let mut violations = Vec::new();
    for path in &paths {
        violations.extend(check_path(path));
    }
    let allowed = violations.is_empty();
    if !allowed {
        tracing::warn!(
            "patch redline violation | files={} | violations={}",
            paths.len(),
            violations.len()
        );
    }
    PatchVerdict {
        allowed,
        files_checked: paths.len(),
        violations,
    }
}

/// Redline-check one touched path against forbidden-path + traversal rules.
pub fn check_path(path: &str) -> Vec<Violation> {
    let mut out = Vec::new();
    let p = path.trim_start_matches("./");
    if is_traversal(p) {
        out.push(Violation {
            kind: ViolationKind::PathTraversal,
            path: path.to_string(),
            rule: "path_must_stay_inside_patch_root".to_string(),
        });
        // Traversal already rejects; forbidden rules on an escaped path add no signal.
        return out;
    }
    if let Some(rule) = forbidden_rule(p) {
        out.push(Violation {
            kind: ViolationKind::ForbiddenPath,
            path: path.to_string(),
            rule,
        });
    }
    out
}

fn is_traversal(path: &str) -> bool {
    if path.starts_with('/') {
        return true;
    }
    // Windows drive-qualified absolute path (C:/... or C:\...)
    if path.len() >= 2 && path.as_bytes()[1] == b':' {
        return true;
    }
    path.split(['/', '\\']).any(|seg| seg == "..")
}

fn forbidden_rule(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    if FORBIDDEN_EXACT.iter().any(|f| normalized == *f) {
        return Some(format!("forbidden_exact:{}", normalized));
    }
    if let Some(base) = normalized.rsplit('/').next() {
        for suffix in FORBIDDEN_SUFFIXES {
            let stem = suffix.trim_start_matches('*');
            if base.ends_with(stem) {
                return Some(format!("forbidden_suffix:{}", suffix));
            }
        }
    }
    for prefix in FORBIDDEN_PREFIXES {
        if normalized.starts_with(prefix) {
            return Some(format!("forbidden_prefix:{}", prefix));
        }
    }
    None
}

/// Extract touched target paths (`+++` lines) from a unified diff. Falls back to the `---`
/// side only when the `+++` header is `/dev/null` (pure deletion). Deduplicated, order-stable.
pub fn touched_paths(diff: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut plus: Option<String> = None;
    let mut minus: Option<String> = None;
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            plus = Some(strip_header(rest));
        } else if let Some(rest) = line.strip_prefix("--- ") {
            minus = Some(strip_header(rest));
        } else if let Some(rest) = line.strip_prefix("diff --git ") {
            // Renames without ---/+++ bodies still name both sides here; the +++/--- handlers
            // cover the normal case, this one only seeds dedup for git rename headers.
            if let Some(after) = rest.strip_prefix("a/") {
                if let Some((old, new)) = after.split_once(" b/") {
                    seen.insert(new.to_string());
                    let _ = old;
                }
            }
        }
        // A new diff section resets the pending header pair once both sides are known.
        if let (Some(p), Some(m)) = (&plus, &minus) {
            let target = if p == "/dev/null" {
                m.clone()
            } else {
                p.clone()
            };
            if target != "/dev/null" && !target.is_empty() {
                seen.insert(target);
            }
            plus = None;
            minus = None;
        }
    }
    // Trailing section (both headers present, no following line to flush).
    if let (Some(p), Some(m)) = (&plus, &minus) {
        let target = if p == "/dev/null" {
            m.clone()
        } else {
            p.clone()
        };
        if target != "/dev/null" && !target.is_empty() {
            seen.insert(target);
        }
    }
    seen.into_iter().collect()
}

fn strip_header(rest: &str) -> String {
    let rest = rest.trim();
    // Strip optional git timestamp after a tab.
    let rest = rest.split('\t').next().unwrap_or(rest).trim();
    // Strip optional quoted-path form.
    let rest = rest.trim_matches('"');
    if rest == "/dev/null" {
        return rest.to_string();
    }
    rest.strip_prefix("b/")
        .or_else(|| rest.strip_prefix("a/"))
        .unwrap_or(rest)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_diff_allowed() {
        let diff = "--- a/src/main.rs\n+++ b/src/main.rs\n@@ -1,3 +1,4 @@\n fn main() {}\n";
        let v = check_patch(diff);
        assert!(v.allowed);
        assert_eq!(v.files_checked, 1);
        assert!(v.violations.is_empty());
    }

    #[test]
    fn cargo_lock_rejected() {
        let diff = "--- a/Cargo.lock\n+++ b/Cargo.lock\n@@ -1 +1 @@\n-x\n+y\n";
        let v = check_patch(diff);
        assert!(!v.allowed);
        assert_eq!(v.violations[0].kind, ViolationKind::ForbiddenPath);
        assert!(v.violations[0].rule.contains("Cargo.lock"));
    }

    #[test]
    fn any_lockfile_suffix_rejected() {
        let diff = "--- a/subdir/random.lock\n+++ b/subdir/random.lock\n";
        let v = check_patch(diff);
        assert!(!v.allowed);
    }

    #[test]
    fn workflows_prefix_rejected() {
        let diff = "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n";
        let v = check_patch(diff);
        assert!(!v.allowed);
        assert_eq!(v.violations[0].kind, ViolationKind::ForbiddenPath);
    }

    #[test]
    fn traversal_rejected() {
        let diff = "--- a/../../etc/passwd\n+++ b/../../etc/passwd\n";
        let v = check_patch(diff);
        assert!(!v.allowed);
        assert_eq!(v.violations[0].kind, ViolationKind::PathTraversal);
    }

    #[test]
    fn absolute_path_rejected() {
        let v = check_path("/etc/passwd");
        assert_eq!(v[0].kind, ViolationKind::PathTraversal);
    }

    #[test]
    fn windows_drive_rejected() {
        let v = check_path("C:/Windows/system32/config");
        assert_eq!(v[0].kind, ViolationKind::PathTraversal);
    }

    #[test]
    fn dev_null_deletion_uses_minus_side() {
        let diff = "--- a/src/old.rs\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n";
        let paths = touched_paths(diff);
        assert_eq!(paths, vec!["src/old.rs".to_string()]);
    }

    #[test]
    fn rename_header_parsed() {
        let diff = "diff --git a/src/old.rs b/src/new.rs\nsimilarity index 100%\nrename from src/old.rs\nrename to src/new.rs\n";
        let paths = touched_paths(diff);
        assert!(paths.contains(&"src/new.rs".to_string()));
    }

    #[test]
    fn multiple_files_worst_violation_wins() {
        let diff =
            "--- a/src/main.rs\n+++ b/src/main.rs\n@@\n--- a/Cargo.lock\n+++ b/Cargo.lock\n@@\n";
        let v = check_patch(diff);
        assert!(!v.allowed);
        assert_eq!(v.files_checked, 2);
    }

    #[test]
    fn empty_input_vacuous_allow() {
        let v = check_patch("");
        assert!(v.allowed);
        assert_eq!(v.files_checked, 0);
    }

    #[test]
    fn quoted_path_header_stripped() {
        let diff = "--- \"a/src/lib.rs\"\n+++ \"b/src/lib.rs\"\n";
        let paths = touched_paths(diff);
        assert_eq!(paths, vec!["src/lib.rs".to_string()]);
    }
}
