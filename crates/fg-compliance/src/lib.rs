pub mod admit;
pub mod amounts;
pub mod scan;

pub use admit::{admit_material, AdmitDecision};
pub use scan::{Artifact, Limits, ScanRequest, Scanner, Slot, Verdict};

#[derive(Debug, thiserror::Error)]
pub enum ComplianceError {
    #[error("compliance: invalid request: {0}")]
    InvalidRequest(String),
    #[error("compliance: read rules: {0}")]
    RulesRead(String),
}
