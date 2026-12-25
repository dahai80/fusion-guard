// Compliance persistence (issue #62, settlement P2): scan verdicts +
// approvals for the absorbed factory-ai compliance semantics. Own physical
// DB file (compliance.db) — same split-write-path rationale as token.db /
// action.db (P1-7): compliance writes never contend with the audit WAL.
use rusqlite::{params, Connection};
use std::sync::Mutex;

#[derive(Debug, thiserror::Error)]
pub enum ComplianceStoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serde error: {0}")]
    Serde(#[from] serde_json::Error),
}

pub struct ComplianceStore {
    db: Mutex<Connection>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ApprovalRow {
    pub id: i64,
    pub policy_version: String,
    pub rules_version: String,
    // Raw ack JSON between query and decode; cleared before the row is
    // returned (never serialized out).
    #[serde(skip)]
    pub(crate) ack_json_str: String,
    pub acknowledged_review_ids: Vec<String>,
    pub valid_until: i64,
    pub created_ts: i64,
    pub updated_ts: i64,
}

pub struct ScanRow {
    pub decision: String,
    pub policy_version: String,
    pub rules_version: String,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS compliance_scan (
    tenant_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    rules_version TEXT NOT NULL,
    decision TEXT NOT NULL,
    created_ts INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, action, target, payload_hash)
);
CREATE TABLE IF NOT EXISTS compliance_approval (
    tenant_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    rules_version TEXT NOT NULL,
    acknowledged_review_ids TEXT NOT NULL DEFAULT '[]',
    valid_until INTEGER NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    decision TEXT NOT NULL DEFAULT '',
    created_ts INTEGER NOT NULL,
    updated_ts INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, action, target, payload_hash)
);
";

impl ComplianceStore {
    pub fn open(conn: Connection) -> Result<Self, ComplianceStoreError> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;",
        )?;
        conn.execute_batch(SCHEMA)?;
        tracing::info!("compliance store opened (compliance.db, SQLite WAL)");
        Ok(Self {
            db: Mutex::new(conn),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_scan(
        &self,
        tenant_id: &str,
        action: &str,
        target: &str,
        payload_hash: &str,
        policy_version: &str,
        rules_version: &str,
        decision: &str,
        created_ts: i64,
    ) -> Result<(), ComplianceStoreError> {
        let g = recover_lock!(self.db.lock(), "compliance db");
        g.execute(
            "INSERT INTO compliance_scan (tenant_id, action, target, payload_hash, policy_version, rules_version, decision, created_ts)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(tenant_id, action, target, payload_hash) DO UPDATE SET
             decision = excluded.decision, policy_version = excluded.policy_version,
             rules_version = excluded.rules_version, created_ts = excluded.created_ts",
            params![tenant_id, action, target, payload_hash, policy_version, rules_version, decision, created_ts],
        )?;
        Ok(())
    }

    pub fn get_scan(
        &self,
        tenant_id: &str,
        action: &str,
        target: &str,
        payload_hash: &str,
    ) -> Result<Option<ScanRow>, ComplianceStoreError> {
        let g = recover_lock!(self.db.lock(), "compliance db");
        let res = g.query_row(
            "SELECT decision, policy_version, rules_version FROM compliance_scan
             WHERE tenant_id = ?1 AND action = ?2 AND target = ?3 AND payload_hash = ?4",
            params![tenant_id, action, target, payload_hash],
            |r| {
                Ok(ScanRow {
                    decision: r.get(0)?,
                    policy_version: r.get(1)?,
                    rules_version: r.get(2)?,
                })
            },
        );
        match res {
            Ok(row) => Ok(Some(row)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_approval(
        &self,
        tenant_id: &str,
        action: &str,
        target: &str,
        payload_hash: &str,
        policy_version: &str,
        rules_version: &str,
        acknowledged_review_ids: &[String],
        valid_until: i64,
        actor: &str,
        decision: &str,
        now: i64,
    ) -> Result<ApprovalRow, ComplianceStoreError> {
        let ack_json = serde_json::to_string(acknowledged_review_ids)?;
        let g = recover_lock!(self.db.lock(), "compliance db");
        g.execute(
            "INSERT INTO compliance_approval (tenant_id, action, target, payload_hash, policy_version, rules_version, acknowledged_review_ids, valid_until, actor, decision, created_ts, updated_ts)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)
             ON CONFLICT(tenant_id, action, target, payload_hash) DO UPDATE SET
             acknowledged_review_ids = excluded.acknowledged_review_ids,
             policy_version = excluded.policy_version, rules_version = excluded.rules_version,
             valid_until = excluded.valid_until, actor = excluded.actor,
             decision = excluded.decision, updated_ts = excluded.updated_ts",
            params![tenant_id, action, target, payload_hash, policy_version, rules_version, ack_json, valid_until, actor, decision, now],
        )?;
        let row = g.query_row(
            "SELECT rowid, policy_version, rules_version, acknowledged_review_ids, valid_until, created_ts, updated_ts FROM compliance_approval
             WHERE tenant_id = ?1 AND action = ?2 AND target = ?3 AND payload_hash = ?4",
            params![tenant_id, action, target, payload_hash],
            |r| {
                Ok(ApprovalRow {
                    id: r.get(0)?,
                    policy_version: r.get(1)?,
                    rules_version: r.get(2)?,
                    ack_json_str: r.get(3)?,
                    acknowledged_review_ids: Vec::new(),
                    valid_until: r.get(4)?,
                    created_ts: r.get(5)?,
                    updated_ts: r.get(6)?,
                })
            },
        )?;
        drop(g);
        let mut row = row;
        row.acknowledged_review_ids = serde_json::from_str(&row.ack_json_str)?;
        row.ack_json_str = String::new();
        Ok(row)
    }

    pub fn get_approval(
        &self,
        tenant_id: &str,
        action: &str,
        target: &str,
        payload_hash: &str,
    ) -> Result<Option<ApprovalRow>, ComplianceStoreError> {
        let g = recover_lock!(self.db.lock(), "compliance db");
        let res = g.query_row(
            "SELECT rowid, policy_version, rules_version, acknowledged_review_ids, valid_until, created_ts, updated_ts FROM compliance_approval
             WHERE tenant_id = ?1 AND action = ?2 AND target = ?3 AND payload_hash = ?4",
            params![tenant_id, action, target, payload_hash],
            |r| {
                Ok(ApprovalRow {
                    id: r.get(0)?,
                    policy_version: r.get(1)?,
                    rules_version: r.get(2)?,
                    ack_json_str: r.get(3)?,
                    acknowledged_review_ids: Vec::new(),
                    valid_until: r.get(4)?,
                    created_ts: r.get(5)?,
                    updated_ts: r.get(6)?,
                })
            },
        );
        let row = match res {
            Ok(row) => row,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        drop(g);
        let mut row = row;
        row.acknowledged_review_ids = serde_json::from_str(&row.ack_json_str)?;
        row.ack_json_str = String::new();
        Ok(Some(row))
    }

    // Rules-only upgrade: a clean equivalent pass preserves the approval and
    // records the new rules version.
    pub fn update_approval_rules_version(
        &self,
        tenant_id: &str,
        action: &str,
        target: &str,
        payload_hash: &str,
        rules_version: &str,
        now: i64,
    ) -> Result<(), ComplianceStoreError> {
        let g = recover_lock!(self.db.lock(), "compliance db");
        g.execute(
            "UPDATE compliance_approval SET rules_version = ?5, updated_ts = ?6
             WHERE tenant_id = ?1 AND action = ?2 AND target = ?3 AND payload_hash = ?4 AND rules_version <> ?5",
            params![tenant_id, action, target, payload_hash, rules_version, now],
        )?;
        Ok(())
    }
}
