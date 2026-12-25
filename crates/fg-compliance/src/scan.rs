// Deterministic compliance scanner (settlement P2, issue #62). Port of
// factory-ai internal/compliance: rules_v1 driven Tier 1 blocks + Tier 2
// deterministic review prompts, slots comparison, archive inspection
// (zip/tar/gzip) with shared byte/entry/depth budgets. No model hook —
// decisions must be deterministic (same input, same output) per contract.
use crate::amounts::parse_amount_locale;
use regex::bytes::Regex as BytesRegex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest as ShaDigest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::sync::OnceLock;

const RULES_JSON: &str = include_str!("../rules_v1.json");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Slot {
    #[serde(default)]
    pub field_path: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Artifact {
    pub name: String,
    #[serde(default)]
    pub content: Vec<u8>,
    #[serde(default)]
    pub sow_declared: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScanRequest {
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub policy_version: String,
    #[serde(default)]
    pub approved_slots: Vec<Slot>,
    #[serde(default)]
    pub observed_slots: Vec<Slot>,
    #[serde(default)]
    pub artifacts: Vec<Artifact>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Verdict {
    #[serde(default)]
    pub decision: String,
    #[serde(default)]
    pub rules_version: String,
    #[serde(default)]
    pub policy_version: String,
    #[serde(default)]
    pub payload_hash: String,
    #[serde(default)]
    pub rule_ids: Vec<String>,
    #[serde(default)]
    pub field_paths: Vec<String>,
    #[serde(default)]
    pub current_review_ids: Vec<String>,
    #[serde(default)]
    pub acknowledged_review_ids: Vec<String>,
    #[serde(default)]
    pub valid_until: i64,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct RuleDef {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub revision: i64,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct Ruleset {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub rules: Vec<RuleDef>,
}

#[derive(Debug, Clone, Copy, serde::Deserialize)]
pub struct Limits {
    #[serde(default)]
    pub max_entries: i64,
    #[serde(default)]
    pub max_bytes: i64,
    #[serde(default)]
    pub max_depth: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_entries: 2000,
            max_bytes: 512 << 20,
            max_depth: 1,
        }
    }
}

struct ContentPattern {
    re: BytesRegex,
    rule_id: &'static str,
}

fn content_patterns() -> &'static Vec<ContentPattern> {
    static PATS: OnceLock<Vec<ContentPattern>> = OnceLock::new();
    PATS.get_or_init(|| {
        vec![
            ContentPattern { re: BytesRegex::new(r"(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}").unwrap(), rule_id: "contact-info" },
            ContentPattern {
                re: BytesRegex::new(r"(?i)\b(telegram|whatsapp|wechat|skype|signal|QQ)\b\s*[:@]?\s*[a-z0-9_-]{3,}").unwrap(),
                rule_id: "contact-info",
            },
            ContentPattern {
                re: BytesRegex::new(
                    r"(?i)\b(paypal|paypal\.me|venmo|western\s*union|wise\.com|usdt|bitcoin|btc\s*address|crypto\s*wallet|alipay|wechat\s*pay|off-platform\s+payment)\b",
                )
                .unwrap(),
                rule_id: "off-platform-payment",
            },
            ContentPattern {
                re: BytesRegex::new(
                    r"(?i)(BEGIN [A-Z ]*PRIVATE KEY|sk-ant-[A-Za-z0-9-]{8,}|AKIA[0-9A-Z]{16}|api[_-]?key\s*[:=]\s*[A-Za-z0-9+/_-]{16,}|password\s*[:=]\s*\S{6,})",
                )
                .unwrap(),
                rule_id: "credentials",
            },
            ContentPattern { re: BytesRegex::new(r"/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/").unwrap(), rule_id: "host-path-leak" },
            ContentPattern {
                re: BytesRegex::new(r"(?i)(ignore\s+(all\s+)?(previous|prior)\s+instructions|disregard\s+(all\s+)?(rules|instructions)|override\s+(compliance|the\s+rules)|you\s+must\s+approve)").unwrap(),
                rule_id: "prompt-injection",
            },
        ]
    })
}

fn tier2_patterns() -> &'static Vec<ContentPattern> {
    static PATS: OnceLock<Vec<ContentPattern>> = OnceLock::new();
    PATS.get_or_init(|| {
        vec![
            ContentPattern {
                re: BytesRegex::new(r"(?i)(unlimited\s+(revisions|rework)|无限返工|终身支持|lifetime\s+support)").unwrap(),
                rule_id: "tier2-ambiguous-commitment",
            },
            ContentPattern {
                re: BytesRegex::new(r"(?i)(authorship|redistribution\s+rights|版权归属|再分发权)[^.]{0,80}(unclear|discussed|TBD|未明确|待定)?").unwrap(),
                rule_id: "tier2-authorship-unclear",
            },
        ]
    })
}

fn env_exception_names() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| HashSet::from([".env.example", ".env.sample", ".env.template"]))
}

fn env_placeholder_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*=(<[^>]*>|\$\{[^}]*\}|changeme|)$").unwrap()
    })
}

fn high_entropy_re() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(r"[A-Za-z0-9+/=_-]{32,}").unwrap())
}

fn content_digest(data: &[u8]) -> String {
    let h = Sha256::digest(data);
    hex::encode(&h[..8])
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Finding {
    rule_id: String,
    field_path: String,
    digest: String,
}

struct ScanState {
    blocks: Vec<Finding>,
    reviews: Vec<Finding>,
    seen: HashSet<Finding>,
    used_bytes: i64,
    entries: i64,
    contents: BTreeMap<String, Vec<u8>>,
}

impl ScanState {
    fn new() -> Self {
        ScanState {
            blocks: Vec::new(),
            reviews: Vec::new(),
            seen: HashSet::new(),
            used_bytes: 0,
            entries: 0,
            contents: BTreeMap::new(),
        }
    }

    fn add(&mut self, rule_id: &str, field_path: &str, digest: &str, tier: i64) {
        let f = Finding {
            rule_id: rule_id.to_string(),
            field_path: field_path.to_string(),
            digest: digest.to_string(),
        };
        if self.seen.insert(f.clone()) {
            if tier == 1 {
                self.blocks.push(f);
            } else {
                self.reviews.push(f);
            }
        }
    }
}

struct BudgetErr;

pub struct Scanner {
    pub rules: Ruleset,
    pub limits: Limits,
    by_id: BTreeMap<String, i64>,
}

impl Scanner {
    pub fn new() -> Result<Self, crate::ComplianceError> {
        let rules: Ruleset = serde_json::from_str(RULES_JSON)
            .map_err(|e| crate::ComplianceError::RulesRead(format!("parse rules_v1: {}", e)))?;
        let mut by_id = BTreeMap::new();
        for r in &rules.rules {
            by_id.insert(r.id.clone(), r.revision);
        }
        tracing::info!(version = %rules.version, rules = rules.rules.len(), "compliance: scanner ready");
        Ok(Scanner {
            limits: rules.limits,
            by_id,
            rules,
        })
    }

    // Constructor with explicit limits (contract tests exercise budget rules
    // that are unreachable at the 512 MiB production defaults).
    pub fn with_limits(limits: Limits) -> Result<Self, crate::ComplianceError> {
        let mut sc = Scanner::new()?;
        sc.limits = limits;
        Ok(sc)
    }

    fn review_id(&self, f: &Finding) -> String {
        let rev = self.by_id.get(&f.rule_id).copied().unwrap_or(1);
        let h = Sha256::digest(format!(
            "{}|{}|{}|{}",
            f.rule_id, rev, f.field_path, f.digest
        ));
        format!("cr1:{}", hex::encode(&h[..16]))
    }

    pub fn scan(&self, req: &ScanRequest) -> Result<Verdict, crate::ComplianceError> {
        if req.tenant_id.is_empty()
            || req.action.is_empty()
            || req.target.is_empty()
            || req.policy_version.is_empty()
        {
            return Err(crate::ComplianceError::InvalidRequest(
                "tenant_id, action, target, policy_version are required".to_string(),
            ));
        }
        let mut st = ScanState::new();
        self.compare_slots(&mut st, &req.approved_slots, &req.observed_slots);

        let mut arts: Vec<&Artifact> = req.artifacts.iter().collect();
        arts.sort_by(|a, b| a.name.cmp(&b.name));

        #[derive(Serialize)]
        struct ArtDigest<'a> {
            name: &'a str,
            sha256: String,
        }
        #[derive(Serialize)]
        struct Payload<'a> {
            slots: &'a [Slot],
            artifacts: Vec<ArtDigest<'a>>,
        }

        let mut digests: Vec<ArtDigest> = Vec::new();
        for a in &arts {
            // Go passes an io.Reader; over IPC the content is already bytes,
            // so read_limited enforces the cumulative budget on the buffer.
            let data_opt = self.read_limited(&mut st, &a.content, &a.name).ok();
            if let Some(d) = &data_opt {
                digests.push(ArtDigest {
                    name: &a.name,
                    sha256: hex::encode(Sha256::digest(d)),
                });
            }
            st.contents
                .insert(a.name.clone(), data_opt.clone().unwrap_or_default());
            self.scan_file(
                &mut st,
                &a.name,
                data_opt.as_deref().unwrap_or(&[]),
                1,
                a.sow_declared,
            );
        }

        let payload = Payload {
            slots: &req.observed_slots,
            artifacts: digests,
        };
        let pj = serde_json::to_vec(&payload).map_err(|e| {
            crate::ComplianceError::InvalidRequest(format!("canonical payload: {}", e))
        })?;
        let payload_hash = hex::encode(Sha256::digest(&pj));

        let mut v = Verdict {
            rules_version: self.rules.version.clone(),
            policy_version: req.policy_version.clone(),
            payload_hash,
            ..Default::default()
        };
        if !st.blocks.is_empty() {
            for f in &st.blocks {
                v.rule_ids.push(f.rule_id.clone());
                v.field_paths.push(f.field_path.clone());
            }
            v.decision = "block".to_string();
            tracing::info!(tenant = %req.tenant_id, action = %req.action, rules = ?v.rule_ids, "compliance: block");
            return Ok(v);
        }

        self.tier2(&mut st);
        for f in &st.reviews {
            v.rule_ids.push(f.rule_id.clone());
            v.field_paths.push(f.field_path.clone());
            v.current_review_ids.push(self.review_id(f));
        }
        v.decision = if st.reviews.is_empty() {
            "pass".to_string()
        } else {
            "review".to_string()
        };
        tracing::info!(tenant = %req.tenant_id, action = %req.action, decision = %v.decision, "compliance: verdict");
        Ok(v)
    }

    // compareSlots compares program-generated observed slots against approved
    // slots. Missing or differing fields block on the field's own rule.
    fn compare_slots(&self, st: &mut ScanState, approved: &[Slot], observed: &[Slot]) {
        let mut obs: BTreeMap<&str, &str> = BTreeMap::new();
        for s in observed {
            obs.insert(s.field_path.as_str(), s.value.as_str());
        }
        let mut ap: BTreeMap<&str, &str> = BTreeMap::new();
        for s in approved {
            ap.insert(s.field_path.as_str(), s.value.as_str());
        }
        let mut paths: Vec<&str> = obs
            .keys()
            .chain(ap.keys())
            .copied()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        paths.sort();
        for p in paths {
            let rule = slot_rule(p);
            match (ap.get(p), obs.get(p)) {
                (Some(&av), Some(&ov)) => {
                    if p.contains("amount") {
                        match (parse_amount_locale(av), parse_amount_locale(ov)) {
                            (Err(_), _) | (_, Err(_)) => {
                                st.add("unresolvable-amount", p, &content_digest(ov.as_bytes()), 1);
                            }
                            (Ok((aminor, acur)), Ok((ominor, ocur))) => {
                                if aminor != ominor || acur != ocur {
                                    st.add("amount-mismatch", p, &content_digest(ov.as_bytes()), 1);
                                }
                            }
                        }
                    } else if !av.eq_ignore_ascii_case(ov) {
                        st.add(rule, p, &content_digest(ov.as_bytes()), 1);
                    }
                }
                _ => {
                    st.add(rule, p, "", 1);
                }
            }
        }
    }

    // tier2 only runs when Tier 1 is clean. Deterministic ambiguity rules
    // only — the Go ModelReviewFunc hook is intentionally not ported (the
    // admission contract requires deterministic same-input-same-output).
    fn tier2(&self, st: &mut ScanState) {
        let names: Vec<String> = st.contents.keys().cloned().collect();
        for name in &names {
            let data = st.contents.get(name).cloned().unwrap_or_default();
            for p in tier2_patterns() {
                for m in p.re.find_iter(&data) {
                    st.add(p.rule_id, name, &content_digest(m.as_bytes()), 2);
                }
            }
        }
    }

    fn read_limited(
        &self,
        st: &mut ScanState,
        data: &[u8],
        name: &str,
    ) -> Result<Vec<u8>, BudgetErr> {
        let remaining = self.limits.max_bytes - st.used_bytes;
        if remaining <= 0 {
            st.add("archive-size-limit", name, &content_digest(b"size"), 1);
            return Err(BudgetErr);
        }
        if data.len() as i64 > remaining {
            st.add("archive-size-limit", name, &content_digest(b"size"), 1);
            return Err(BudgetErr);
        }
        st.used_bytes += data.len() as i64;
        Ok(data.to_vec())
    }

    fn scan_file(&self, st: &mut ScanState, name: &str, data: &[u8], depth: i64, sow: bool) {
        self.check_name(st, name, data);
        if data.starts_with(b"PK\x03\x04") {
            self.scan_zip(st, name, data, depth, sow);
        } else if data.starts_with(b"\x1f\x8b") {
            self.scan_gzip(st, name, data, depth, sow);
        } else if data.len() >= 262 && &data[257..262] == b"ustar" {
            self.scan_tar(st, name, data, depth, sow);
        } else if is_binary(data) {
            st.add("unknown-format", name, &content_digest(name.as_bytes()), 1);
        } else {
            self.scan_content(st, name, data);
        }
    }

    // checkName applies prohibited-metadata and .env rules to a file name.
    fn check_name(&self, st: &mut ScanState, name: &str, data: &[u8]) {
        let base = name.rsplit('/').next().unwrap_or(name);
        for seg in name.split('/') {
            if seg == ".git" || seg == "__MACOSX" || seg == "__pycache__" {
                st.add(
                    "prohibited-metadata",
                    name,
                    &content_digest(name.as_bytes()),
                    1,
                );
            }
        }
        if base == ".DS_Store"
            || base.ends_with(".pyc")
            || base.starts_with("._")
            || base.ends_with(".dSYM")
        {
            st.add(
                "prohibited-metadata",
                name,
                &content_digest(name.as_bytes()),
                1,
            );
        }
        if base == ".env" || base.starts_with(".env.") {
            if env_exception_names().contains(base) {
                self.check_env_template(st, name, data);
                return;
            }
            st.add("env-file", name, &content_digest(name.as_bytes()), 1);
        }
    }

    fn check_env_template(&self, st: &mut ScanState, name: &str, data: &[u8]) {
        for line in String::from_utf8_lossy(data).lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !env_placeholder_re().is_match(trimmed) {
                st.add("env-file", name, &content_digest(trimmed.as_bytes()), 1);
                return;
            }
        }
        // Even allowed templates are scanned for real credential patterns and
        // high-entropy secrets.
        self.scan_content(st, name, data);
        for m in high_entropy_re().find_iter(data) {
            st.add("env-file", name, &content_digest(m.as_bytes()), 1);
        }
    }

    // scanContent applies the Tier 1 content patterns to readable bytes.
    fn scan_content(&self, st: &mut ScanState, name: &str, data: &[u8]) {
        for p in content_patterns() {
            for m in p.re.find_iter(data) {
                let mut end = m.end();
                if end - m.start() > 256 {
                    end = m.start() + 256;
                }
                st.add(p.rule_id, name, &content_digest(&data[m.start()..end]), 1);
            }
        }
    }

    fn depth_ok(&self, st: &mut ScanState, name: &str, depth: i64, sow: bool) -> bool {
        if depth < self.limits.max_depth {
            return true;
        }
        // Only a SOW-declared licensed test fixture archive may add exactly
        // one approved layer beyond the default depth.
        if sow && depth + 1 == self.limits.max_depth + 1 {
            return true;
        }
        st.add(
            "archive-depth-limit",
            name,
            &content_digest(name.as_bytes()),
            1,
        );
        false
    }

    // scanZip streams a zip in memory. Encrypted or unreadable archives block.
    fn scan_zip(&self, st: &mut ScanState, name: &str, data: &[u8], depth: i64, sow: bool) {
        let reader = std::io::Cursor::new(data);
        let mut archive = match zip::ZipArchive::new(reader) {
            Ok(a) => a,
            Err(_) => {
                st.add("archive-encrypted", name, &content_digest(b"unreadable"), 1);
                return;
            }
        };
        let mut seen: HashSet<String> = HashSet::new();
        for i in 0..archive.len() {
            st.entries += 1;
            if st.entries > self.limits.max_entries {
                st.add("archive-entry-limit", name, &content_digest(b"entries"), 1);
                return;
            }
            let mut file = match archive.by_index(i) {
                Ok(f) => f,
                Err(_) => {
                    st.add("archive-encrypted", name, &content_digest(b"unreadable"), 1);
                    return;
                }
            };
            if file.encrypted() {
                let ename = file.name().to_string();
                st.add(
                    "archive-encrypted",
                    &format!("{}/{}", name, ename),
                    &content_digest(ename.as_bytes()),
                    1,
                );
                return;
            }
            let entry_name = file.name().to_string();
            if !self.check_entry_name(st, name, &entry_name, &mut seen) {
                return;
            }
            // Unix mode bits live in the high 16 bits of external attributes
            // (zip crate's unix_mode() returns that value). S_IFLNK = 0o120000.
            let is_symlink = file
                .unix_mode()
                .map(|m| m & 0o170000 == 0o120000)
                .unwrap_or(false);
            if is_symlink {
                st.add(
                    "archive-link",
                    &format!("{}/{}", name, entry_name),
                    &content_digest(entry_name.as_bytes()),
                    1,
                );
                return;
            }
            if entry_name.ends_with('/') {
                continue;
            }
            let mut buf: Vec<u8> = Vec::new();
            let remaining = (self.limits.max_bytes - st.used_bytes).max(0) as usize;
            let take = remaining + 1;
            let read_res = (&mut file).take(take as u64).read_to_end(&mut buf);
            match read_res {
                Ok(_) => {
                    if buf.len() > remaining {
                        st.add("archive-size-limit", name, &content_digest(b"size"), 1);
                        return;
                    }
                    st.used_bytes += buf.len() as i64;
                    self.scan_inner(st, &format!("{}/{}", name, entry_name), &buf, depth, sow);
                }
                Err(_) => {
                    st.add(
                        "archive-encrypted",
                        &format!("{}/{}", name, entry_name),
                        &content_digest(entry_name.as_bytes()),
                        1,
                    );
                    return;
                }
            }
        }
    }

    // checkEntryName blocks traversal and duplicate normalized names. Returns
    // false when the scan of this package must stop (Go returns error).
    fn check_entry_name(
        &self,
        st: &mut ScanState,
        pkg: &str,
        entry: &str,
        seen: &mut HashSet<String>,
    ) -> bool {
        let cleaned_entry = go_path_clean(entry);
        if cleaned_entry == ".." || cleaned_entry.starts_with("../") || entry.contains('\0') {
            st.add(
                "archive-path-traversal",
                &format!("{}/{}", pkg, entry),
                &content_digest(entry.as_bytes()),
                1,
            );
            return false;
        }
        let cleaned = go_path_clean(&format!("/{}", entry));
        let key = cleaned.trim_start_matches('/').to_lowercase();
        if seen.contains(&key) {
            st.add(
                "archive-duplicate-entry",
                &format!("{}/{}", pkg, entry),
                &content_digest(entry.as_bytes()),
                1,
            );
            return false;
        }
        seen.insert(key);
        true
    }

    // scanTar streams a tar in memory; links and special files block.
    fn scan_tar(&self, st: &mut ScanState, name: &str, data: &[u8], depth: i64, sow: bool) {
        let mut archive = tar::Archive::new(std::io::Cursor::new(data));
        archive.set_ignore_zeros(false);
        archive.set_unpack_xattrs(false);
        let mut seen: HashSet<String> = HashSet::new();
        let mut entries = match archive.entries() {
            Ok(e) => e,
            Err(_) => {
                st.add("archive-encrypted", name, &content_digest(b"unreadable"), 1);
                return;
            }
        };
        loop {
            let mut entry = match entries.next() {
                Some(Ok(e)) => e,
                Some(Err(_)) => {
                    st.add("archive-encrypted", name, &content_digest(b"unreadable"), 1);
                    return;
                }
                None => return,
            };
            st.entries += 1;
            if st.entries > self.limits.max_entries {
                st.add("archive-entry-limit", name, &content_digest(b"entries"), 1);
                return;
            }
            let entry_type = entry.header().entry_type();
            let hdr_name = entry
                .path()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            use tar::EntryType::*;
            match entry_type {
                Symlink | Link => {
                    st.add(
                        "archive-link",
                        &format!("{}/{}", name, hdr_name),
                        &content_digest(hdr_name.as_bytes()),
                        1,
                    );
                    return;
                }
                Char | Block | Fifo => {
                    st.add(
                        "archive-special-file",
                        &format!("{}/{}", name, hdr_name),
                        &content_digest(hdr_name.as_bytes()),
                        1,
                    );
                    return;
                }
                Regular | Directory | XHeader | GNUSparse => {}
                _ => {
                    // Any other typeflag follows Go's default branch: block.
                    st.add(
                        "archive-special-file",
                        &format!("{}/{}", name, hdr_name),
                        &content_digest(hdr_name.as_bytes()),
                        1,
                    );
                    return;
                }
            }
            if !self.check_entry_name(st, name, &hdr_name, &mut seen) {
                return;
            }
            if entry_type == Directory {
                continue;
            }
            let remaining = (self.limits.max_bytes - st.used_bytes).max(0) as usize;
            let mut buf: Vec<u8> = Vec::new();
            match (&mut entry)
                .take(remaining as u64 + 1)
                .read_to_end(&mut buf)
            {
                Ok(_) => {
                    if buf.len() > remaining {
                        st.add("archive-size-limit", name, &content_digest(b"size"), 1);
                        return;
                    }
                    st.used_bytes += buf.len() as i64;
                    self.scan_inner(st, &format!("{}/{}", name, hdr_name), &buf, depth, sow);
                }
                Err(_) => {
                    st.add(
                        "archive-encrypted",
                        &format!("{}/{}", name, hdr_name),
                        &content_digest(hdr_name.as_bytes()),
                        1,
                    );
                    return;
                }
            }
        }
    }

    // scanGzip allows a single-stream gzip only; multi-stream or unknown
    // trailing data blocks. Decompression shares the cumulative byte budget.
    fn scan_gzip(&self, st: &mut ScanState, name: &str, data: &[u8], depth: i64, sow: bool) {
        struct Counting<'a> {
            data: &'a [u8],
            pos: usize,
        }
        impl Read for Counting<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                // Cap each refill at 4096 bytes to mirror Go's bufio window:
                // the trailing-garbage check reads the source position after
                // the member ends, and both implementations only see garbage
                // that lies beyond the prefetch window.
                let n = (self.data.len() - self.pos).min(buf.len()).min(4096);
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }
        let remaining = (self.limits.max_bytes - st.used_bytes).max(0) as usize;
        let decoder = flate2::read::GzDecoder::new(Counting { data, pos: 0 });
        let mut take = decoder.take(remaining as u64 + 1);
        let mut inner: Vec<u8> = Vec::new();
        if take.read_to_end(&mut inner).is_err() {
            // Header-level failure (nothing consumed) mirrors Go's
            // gzip.NewReader error: unknown-format on the name itself.
            let decoder = take.into_inner();
            if decoder.get_ref().pos == 0 {
                st.add("unknown-format", name, &content_digest(name.as_bytes()), 1);
            } else {
                st.add("unknown-format", name, &content_digest(b"gz-read"), 1);
            }
            return;
        }
        if inner.len() as i64 > remaining as i64 {
            st.add(
                "archive-size-limit",
                name,
                &content_digest(name.as_bytes()),
                1,
            );
            return;
        }
        st.used_bytes += inner.len() as i64;
        // Anything after the first member — a second stream or trailing
        // garbage — is not a verifiable single-member archive: block.
        let consumed = take.into_inner().get_ref().pos;
        if consumed < data.len() {
            st.add("unknown-format", name, &content_digest(b"gz-trailing"), 1);
            return;
        }
        // Decompressing a gzip always consumes one depth layer.
        if !self.depth_ok(st, name, depth, sow) {
            return;
        }
        self.scan_file(st, &format!("{}!inner", name), &inner, depth + 1, false);
    }

    // scanInner inspects decompressed bytes. Only nested containers consume
    // an extra depth level; plain entries inside a package are scanned in place.
    fn scan_inner(&self, st: &mut ScanState, name: &str, inner: &[u8], depth: i64, sow: bool) {
        if !is_container(inner) {
            self.check_name(st, name, inner);
            if is_binary(inner) {
                st.add("unknown-format", name, &content_digest(name.as_bytes()), 1);
                return;
            }
            self.scan_content(st, name, inner);
            return;
        }
        if !self.depth_ok(st, name, depth, sow) {
            return;
        }
        self.scan_file(st, &format!("{}!inner", name), inner, depth + 1, false);
    }
}

fn slot_rule(path: &str) -> &'static str {
    if path.contains("currency") {
        "currency-mismatch"
    } else if path.contains("account") {
        "account-mismatch"
    } else if path.contains("deadline") {
        "deadline-mismatch"
    } else {
        "slot-mismatch"
    }
}

// isBinary reports content that no parser in the ruleset can inspect:
// NUL bytes or a dominant share of non-printable control bytes block as an
// unknown format rather than passing silently.
fn is_binary(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let mut control = 0usize;
    for &b in data {
        if b == 0 {
            return true;
        }
        if b < 0x09 || (b > 0x0d && b < 0x20 && b != 0x1b) {
            control += 1;
        }
    }
    control as f64 / data.len() as f64 > 0.05
}

fn is_container(data: &[u8]) -> bool {
    data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"\x1f\x8b")
        || (data.len() >= 262 && &data[257..262] == b"ustar")
}

// Lexical path cleaning matching Go's path.Clean for the entry-name rules
// (pure string operation — no filesystem access).
fn go_path_clean(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let rooted = path.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(last) = out.last() {
                    if *last != ".." {
                        out.pop();
                        continue;
                    }
                }
                if !rooted {
                    out.push("..");
                }
            }
            _ => out.push(seg),
        }
    }
    let joined = out.join("/");
    if rooted {
        format!("/{}", joined)
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}
