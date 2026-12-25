---
doc_id: fusion-guard/changelog
product: fusion-guard
class: platform
entry: service
doc_type: changelog
title: {zh: "fusion-guard 变更日志", en: "fusion-guard Changelog"}
audience: engineer
status: draft
version: 0.2.0-rc.19
updated: 2026-12-25
owner: "@dahai"
source_of_truth:
  - CHANGELOG.md
  - Cargo.toml
---
# Changelog

All notable changes to fusion-guard are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/), semver versioning.

## [Unreleased]

## [0.2.0-rc.19] — 2026-12-25 (patch)

PyO3 dict-param fix for the rc.18 compliance bindings.

### Fixed
- `py_to_value` (fg-pyo3) tried iteration before the `PyDict` cast, so every dict param (`facts`, `artifacts`, slots) became an array of its keys — `guard.admit.material` saw `facts=["restricted"]` and the restricted flag never reached the gate. Dicts now cast first, lists/tuples fall back to iteration. Found by the rc.18 live smoke (raw UDS wire correct; only the PyO3 layer mangled it).

## [0.2.0-rc.18] — 2026-12-25 (patch)

Single-authority material admission gate + deterministic compliance scan — closes issue #62 (settlement P2, `fusion-factory-platform-settlement-2026-12-25.md` §2.2).

### Added
- `fg-compliance` crate (16th): `guard.admit.material` — deterministic material-scope admission gate consolidating the Go (`businesspilot.go`) + Python (`pilot_import.py`) duplicates in fusion-console; canonical reason vocabulary (`restricted`/`no_llm`/`local_only`/`unknown_scope`); gate applies to acquisition material only, kindless legacy lines stay gated (conservative). 41 tests incl. differential fuzz (seed 42, 1000 fact-sets × 3 kinds, 0 mismatches) against an independent reference port of the Python gate.
- Full port of factory-ai `internal/compliance` scan semantics: rules_v1.json driven (25 rules, Tier 1 content blocks + Tier 2 deterministic review prompts, slots comparison with JPY 万円 and German "1.500,00 EUR" amount parsing, archive inspection for zip/tar/gzip — traversal, duplicate normalized names, symlink, special files, encrypted/unreadable entries, entry/size/depth budgets, 2000 entries/512MiB/depth-1 limits). Model review hook intentionally NOT ported (deterministic same-input-same-output constraint).
- `guard.compliance.scan` — verdict persisted server-side (`compliance.db`, own physical file per P1-7 split) so approvals only honor decisions a real scan produced; artifacts arrive base64; scan + recheck go through the slow-task semaphore (P1-7).
- `guard.compliance.approve` — binds a human approval to the exact presented verdict: block verdicts never approvable, ack ids must be a subset of presented current review ids, decision + policy/rules versions must match the persisted scan; violations → `-32012`.
- `guard.compliance.recheck` — re-runs the scan: Tier 1 always blocks first, ack reuse only for identical payload/action/target/policy version, rules-only upgrade on a clean equivalent pass.
- `guard.compliance.latest_pass` — fail-closed guard for operations-begin: `{valid, valid_until, ...}` or `-32012`.
- `GuardError::ComplianceDenied` — wire `-32012` (stable code vocabulary, documented in `docs/guides/agent-integration.md`).
- PyO3: `admit_material` / `compliance_scan` / `compliance_approve` / `compliance_recheck` / `compliance_latest_pass` on `NativeGuardClient`.
- 7 UDS integration tests (`crates/fg-ipc/tests/compliance_ipc_test.rs`): admission truth table + tenant scoping, block-not-approvable, review→approve→latest_pass with denial paths, recheck ack reuse / new-payload isolation / Tier 1 wins, cross-tenant scan denial.

## [0.2.0-rc.17] — 2026-12-15 (patch)

Guard-verified block provenance over UDS — closes issue #58 (fusion-gateway#833 companion).

### Added
- `guard.evaluate` optional `request_id` param: caller correlation id persisted on the audit row (correlation metadata only — chain hash payload unchanged, legacy rows still verify). `guard.audit` D-10 path reuses `trigger_id`.
- `guard.block_provenance {request_id, tenant_id?}` → `{blocked, code, reason, rule_id, ts}`: `guard_deny` (evaluate Block) / `high_risk_confirm_deny` (confirm rejected); tenant-scoped (P0-1), latest 20 rows; `blocked=false` = unproven (consumers fail closed).
- `request_id` threaded through `pending_actions` (`put` → `confirm_atomic`) so confirm events carry the evaluate-time correlation id.
- PyO3: `evaluate(request_id=...)` + `block_provenance()` on `NativeGuardClient`.
- `docs/guides/agent-integration.md` "Block provenance (guard-verified)" section: stable code vocabulary (`guard_deny` / `high_risk_confirm_deny` / `-32001`/`-32003`/`-32002`/`-32010` mapping, `guard_` prefix guarantee).

## [0.2.0-rc.16] — 2026-12-14 (patch)

PatchRedlineGuard + TraceSanitizer — closes issue #55.

### Added
- `fg-patch` crate (15th): `PatchRedlineGuard` validates unified diffs before `git apply` — forbidden paths (lockfiles incl. Cargo.lock, CI workflow dirs), path traversal, absolute/Windows drive paths; structured violations, hard reject. `touched_paths()` parses `+++`/`---`/`diff --git` headers with `/dev/null` deletion fallback. 12 tests.
- `fg-redact::trace`: `TraceSanitizer` (wraps `Redactor` with trace/diff-blob framing; `sanitize_trace` redacts string fields recursively over generic JSONL — compatible with the future fusion-core TraceRecord v1 schema), `SanitizeReport` (per-pattern hits via new `Redactor::redact_detailed`, verdict clean/redacted/quarantined, malformed-line counting), `QuarantineStore` (one 0600 file per quarantined record; `private_key` hits quarantine instead of in-place masking; missing store/write failure sets `quarantine_failed` so callers never store as clean). 7 tests.

### Fixed
- `private_key` redaction pattern missed the plain `-----BEGIN PRIVATE KEY-----` PEM header (`[A-Z ]+` required an algorithm word); now `[A-Z ]*` — core DLP coverage fix found by the new trace tests.
- `semantic_check_perf_baseline_under_cap` (P2-1) relaxed for debug builds (tree-sitter unoptimized 0.9-3.9s vs the 500ms release SLA) — guards the 4-grammar 27s regression, not CI machine noise.

## [0.2.0-rc.15] — 2026-12-14 (patch)

Denial-verdict contract documentation — closes issue #52.

### Added
- `docs/guides/agent-integration.md`: new section "Denials are verdicts, not failure signals" — contract confirmation companion to fusion-gateway#820-#823. Structural guard denials (path traversal, dangerous command, sensitive-data hit) must not increment harness `consecutive_failures`; gateway escalation headers (#821) must never route a guard-blocked action to a stronger model for re-approval; escalation ladders key on genuine failures only. Consistent with H8 (L4 no confirm path).

## [0.2.0-rc.14] — 2026-11-26 (patch)

English-only source batch 2 + ruff lint gate — closes issues #49 and #48.

### Changed
- English-only source remediation batch 2 (refs dahai80/fusion#9): 2342 unmarked CJK lines across 63 `.py`/`.rs` source and test files translated to English — comments, doc comments, log/error/panic/assert message literals, build.rs output strings, CLI help. Test assertions mirroring translated strings synced in the same change. Load-bearing CJK fixtures kept with `i18n: user-facing` markers (fg-redact p0_8 char-boundary test, validate_docs FORBIDDEN_ZH list). No code semantics, identifiers, or wire formats changed.

### Added
- `[tool.ruff]` config in `pyproject.toml` (issue #48): target-version py311, line-length 120, E/F/W/I rules; existing violations fixed, lint + format clean.

## [0.2.0-rc.13] — 2026-11-18 (patch)

Two-tier laya pre-check — closes issue #45.

### Added
- `fusion_guard.two_tier.TwoTierGuard`: runs fusion-mlx `/v1/laya/decide` (preset=guard) as a fast pre-check ahead of the full guard evaluation; clean + high-confidence prompts allow locally and skip the full path. Blocked dimensions, low confidence, missing answers, laya unavailability, and over-max_len prompts (1024 chars) all escalate — the pre-check only removes traffic that would certainly pass, so verdict semantics never change.
- Gate calibration (live laya): confidence floor (default 0.8, env `LAYA_GUARD_MIN_CONFIDENCE`) on the three `noul` dims only — `harm_severity` confidence is server-discounted on clean prompts (0.08-0.27) and not gated; all four scored dims must be present.
- Explicit fail-open: laya timeout/HTTP error falls through to the full evaluation with warning log + `precheck_fallback` counter — never a silent allow (issue #45 constraint).
- Measured pass-through (`stats` + `pass_through_rate()`) and zero-verdict-change validation (`validate_agreement(samples)` reports fast-allow vs full-verdict agreement rate) per issue #45 acceptance.
- 23 unit tests + 5 live integration tests (auto-skip when laya endpoint down); live sample: 0 disagreements.

## [0.2.0-rc.12] — 2026-11-16 (patch)

CI efficiency retrofit per fusion#2 checklist — closes issue #42.

### Changed
- `.github/workflows/ci.yml` + `docs.yml`: `concurrency` group `${{ github.workflow }}-${{ github.ref }}` with `cancel-in-progress` — superseded pushes no longer queue duplicate runs.
- `ci.yml`: `pull_request` `paths-ignore` for docs-only changes (`**.md`, `docs/**`, `ci/validate_docs.py`, `LICENSE`, `.gitignore`) — those are covered by `docs.yml`; docs-only PRs no longer burn a macos runner.
- Assessment (recorded in PR#43): full suite ~80s wall on macos-latest (last 5 runs 62-85s) — matrix sharding and nightly tiered gate not warranted. Dependency cache (`Swatinem/rust-cache`) and `docs.yml` path filters already present.

## [0.2.0-rc.11] — 2026-11-07 (patch)

Docs-system onboarding + validator fix. No functional code changes.

### Added
- Adopted the fusion docs-system v1.1 contract: `docs/` (product-page, get-started, api-reference, config-reference, architecture, troubleshooting, guides), `ci/validate_docs.py` (stdlib-only v1.1 validator), `.github/workflows/docs.yml` (PR-gated). Grid classification: platform x service. 12-key frontmatter added to README, README_CN, CLAUDE, AGENTS, DEPLOYMENT, UPSTREAM_BLOCKERS, CHANGELOG.
- `ci/validate_docs.py`: always skip build/vendor output dirs (`target`/`node_modules`/`dist`/`build`) — cargo doc drops vendored `.md` under `target/doc/static.files/` causing spurious FM-MISSING errors.

## [0.2.0-rc.10] — 2026-11-03 (patch)

Python client shared-secret support — closes issue #36.

### Fixed
- `NativeGuardClient` never sent `params["secret"]`: against a shared-secret-enforcing daemon (Keychain or `--insecure-secret-env`), every non-ping call was rejected (`unauthorized: secret denied`), degrading consumers (fusion-agent-studio GuardSafetyBackend) to permanent fail-closed. `UdsClient` now carries an optional shared secret and injects `params["secret"]` into all non-ping requests (`ping` stays open). `NativeGuardClient(shared_secret=...)` constructor arg, `FUSION_GUARD_SHARED_SECRET` env fallback. Secret value never logged. 211 tests, E2E verified.

## [0.2.0-rc.9] — 2026-10-30 (patch)

Registry self-check on start — closes issue #33 (config governance Phase 3.3).

### Added
- `start.sh start` verifies its own `architecture/port-registry.yaml` entry before serving (register-then-start). fusion-guard is UDS-only: registry entry carries `sock:` + `port: 0` (portless) + `supervise: false` + `boot: T1`. Unregistered socket → refuse to start; `FUSION_SKIP_REGISTRY_CHECK=1` bypass; missing registry file → warn + continue; `FUSION_REGISTRY` path override.

### Fixed
- H-C release-gate headless hang: `require_shared_secret_for_release()` read the macOS Keychain before checking the env+flag escape hatch, so headless sessions with `FUSION_GUARD_SHARED_SECRET` + `--insecure-secret-env` blocked forever inside `SecItemCopyMatching` (issue #17 class, missed on the gate path). Env-authorized now short-circuits before any Keychain I/O.

## [0.1.2] — 2026-08-28 (minor)

Cross-node cluster consumer — closes issue #4 (was upstream-blocked on fusion-multi-node#52, now MERGED via PR #54 commit fa2cb41). fusion-guard implements the **consumer** side of the multi-node contract: multi-node defines TRANSPORT + IDENTITY + KEY SCHEME; guard consumes it. Per-host by PRD design (guard is NOT a cluster broker).

### Added
- **`fg-cluster` crate** (14th crate) — cross-node transport primitives, 100% local/LAN, no cloud:
  - **Key scheme** (`key.rs`): HKDF-SHA256 from `cluster_token` (env `FUSION_GUARD_CLUSTER_TOKEN`) → 3 domain-separated MAC keys, info labels `b"fusion-multinode-audit-chain-v1"` / `b"fusion-multinode-rule-epoch-v1"` / `b"fusion-multinode-confirm-relay-v1"` (KEY_LEN=32, salt=None). `canonical_json` (sorted-keys, compact, `ensure_ascii=False`) for deterministic MAC input. `mac_payload` (HMAC-SHA256→hex), `verify_mac` (constant-time, empty→false). 7 unit tests.
  - **Federated audit-chain verify** (`verify.rs`): each record carries `seq` / `prev_hash` (= sha256 of canonical-full of prior record INCLUDING mac) / `mac` (= HMAC over record MINUS mac). Double tamper detection: field flip → MAC mismatch + next `prev_hash` breaks. Degraded records (missing chain fields) → baseline, skip chain check. `verify_chain_segment` returns `{total_records, verified_links, broken_links, baseline_records, tampered, first_broken_at}`. 4 unit tests.
  - **Multi-node HTTP client** (`client.rs`, `reqwest::blocking` — safe inside `spawn_blocking`): `GET /api/v1/audit/chain?since_seq=N`, `GET /api/v1/rules/epoch`, `POST /api/v1/rules/epoch/advance` (leader-only, non-leader→409 best-effort), `POST /api/confirm` (MAC-verified relay), `GET /api/v1/confirms?epoch=N`. Bearer `cluster_token` auth, 5s timeout, fail-closed on non-2xx.
- **`guard.cluster.*` IPC** (4 methods, `fg-ipc`):
  - `guard.cluster.audit.fetch {since_seq}` — fetch remote chain segment + local federated verify (MAC + prev_hash), returns `{node_id, fetched_at, records, verify}`.
  - `guard.cluster.epoch.sync` — reconcile local vs cluster rule epoch (local>cluster → advance cluster best-effort; local<cluster → `local_behind`; equal → `in_sync`), Checkpoint 2 SSOT extended to cluster domain.
  - `guard.cluster.confirm.relay {confirm_id, node_id, action, epoch, ts}` — relay confirm to master aggregation (builds MAC).
  - `guard.cluster.confirm.list {epoch?}` — query confirm aggregation.
  - Missing `FUSION_GUARD_CLUSTER_TOKEN` (single-node mode) → `-32011` cluster-not-configured, non-silent.
- **Integration tests** (`tests/cluster_integration.rs`, 8 tests) — std-only HTTP mock (no tokio/wiremock, avoids `reqwest::blocking` runtime-drop panic in async context): clean chain verifies, tampered record detected, epoch get/advance, confirm relay MAC interop (bidirectional self-verify), confirm list, single-node-mode `None`, HTTP-error fail-closed.

### Changed
- Workspace version 0.1.1 → 0.1.2 (all 14 crates inherit). `pyproject.toml`, `python/fusion_guard/__init__.py` synced. Workspace members + deps add `fg-cluster`.
- `fg-ipc` depends on `fg-cluster`; `handle_method` (sync, `spawn_blocking`) calls blocking client directly.

### Tests
- 172 tests pass (153 prior + 11 fg-cluster unit + 8 fg-cluster integration), clippy clean, fmt green.

## [0.1.1] — 2026-08-28 (patch)

Patch release: fusion-event audit contract + PII redaction expansion + Python wheel packaging, plus the full P0-P2 audit hardening sweep (22 fixes) that landed between v0.1.0 and this release.

### Added
- **`guard.audit` / `guard.audit_result` IPC** (issues #1/#3, PRD §6.7 / D-10) — frozen fusion-event contract:
  - `guard.audit {trigger_id, event_type, target_path, target_agent, payload, node_id, tenant_id?}` → `{decision: pass|block|challenge, reason, risk_level:int, audit_id, trigger_id}`.
  - Decision mapping: Allow/Redact/Preview → `pass`; Block → `block`; L3 `requires_approval` → `challenge`. `risk_level` = `RiskLevel::rank()` (0..3 int, not enum string).
  - `audit_id` = audit chain row primary key (Uuid); `trigger_id` echoed for request↔reply correlation.
  - `guard.audit_result {audit_id, trigger_id, decision, reason}` — challenge callback receipt (inbound stub, fusion-event not yet running).
  - `AuditEngine::audit_event` method + 4 tests (`audit_event_test.rs`). Live UDS smoke verified.
- **PII redaction expansion** (issue #2) — fg-redact 13→15 patterns: `email` + `ipv4` (+ `valid_ipv4` validator). Placed after credential patterns to preserve conn_string overlap semantics (first-to-reject wins).
- **Python wheel packaging** (issue #5) — `pyproject.toml` (maturin build-backend, `manifest-path = "crates/fg-pyo3/Cargo.toml"`, `module-name = "fusion_guard._native"`) + `python/fusion_guard/__init__.py` re-export wrapper exposing `NativeGuardClient`, `version_info`, etc.

### Changed
- Workspace version 0.1.0 → 0.1.1 (all 13 crates inherit). `Cargo.lock`, `pyproject.toml`, `python/fusion_guard/__init__.py` synced.

### P0-P2 audit hardening sweep (landed pre-v0.1.1, summarized)
- **P0 (release-blockers, G1-G9):** audit chain tamper-evidence single serialized insert path; `fg-es`/`fg-es-bridge` honest degraded Endpoint Security report (no entitlement → TCC fall back); accept-loop decouple (`conn_sem` try_acquire immediate reject, no freeze); peercred tenant binding (wire tenant forced via `tenant_bindings` + `getpeereid`); audit rotation (100MB/30d archive NDJSON + 180d retention + incremental verify with checkpoint anchor); chain coverage (dead-letter HMAC/reimport + `tcc_events` independent chain + `rule_mutations` mutation chain + `verify_all_chains` four-chain aggregate); `spawn_blocking` around handler + confirm double-lock elimination + 4 write connections `busy_timeout=5000`.
- **P1:** DLP pattern expansion 4→13 (JWT/bearer/AWS Secret/credit-card Luhn/phone/GCP/Azure/Stripe/conn-string/.env/.netrc); HKDF key separation (chain-HMAC ≠ token-AES-GCM, versioned rotation, `Arc<AtomicI64>` active version); evaluate `actions().put()` fail-closed (not warn-continue); request-semaphore independent 500ms permit timeout (distinct from 2s handler timeout) + `test-helpers` feature; `Authorizer` trait + `PeerAuthorizer` + minimal `TenantLookup` trait; `guard.audit.list` filters (since/until/event_type/level_min + cursor pagination) + notify channel trimming.
- **P2:** env-key gating (release ignores `FUSION_GUARD_TOKEN_KEY` unless `--insecure-env-key` flag or `FUSION_GUARD_ALLOW_ENV_KEY=1`); peercred three-state `PeerUid` (Resolved/SyscallFail/Unsupported) with syscall-failure → warn; UDS client connection pool (lazy connect + IO-error reconnect retry); `category_hint` param (H9 caller hint as risk floor, `max(inferred,hit,hint)`, L2 cap) + `GuardVerdict.category_hint` serde default; write-path split DB (`audit.db`/`token.db`/`action.db` separate files + own WAL + `ATTACH` confirm_atomic cross-DB transaction).

### Test status
153 tests pass (default features). +11 `feature=semantic` tests. clippy clean (0 warnings). `cargo fmt --all -- --check` green. debug + release build green.

## [0.1.0] — 2026-08-27

Initial release: zero-trust action authorization + DLP firewall daemon.

### Added
- 13-crate Cargo workspace (fg-core/fg-rules/fg-audit-engine/fg-redact/fg-tcc/fg-tcc-bridge/fg-es/fg-es-bridge/fg-peercred/fg-ipc/fg-store/fg-pyo3/fg-bin).
- UDS JSON-RPC daemon (`fusion-guard start`) at `/tmp/fusion-guard.sock`, NDJSON-framed, 2s timeout (H4), 64-conn cap, rate limit.
- Phase 1 Checkpoint 1: SQLite WAL audit store — L3+/Block sync gate (H7, fail-closed), L1-L2 async batch (E4), multi-tenant isolation.
- Phase 1 Checkpoint 2: Rule SSOT + epoch — guard is rule authority, epoch monotonic + persisted, stale-epoch → `-32003`.
- Phase 1 Checkpoint 3: Encrypted token store — AES-GCM reversible redact, Keychain or `FUSION_GUARD_TOKEN_KEY` env key, cross-restart durable.
- Phase 1 Checkpoint 4: `guard.confirm` + action_id — L4 `AbsoluteBlock` (H8, no confirm path), one-time consume (H4), 30s TTL.
- Phase 2 Checkpoint 5: Stage 2 tokenizer (shell-words MVP) + category inference (H9) + seatbelt flag (E7). Two-level校验 (regex + AST).
- Phase 5: TCC audit aggregation (H1) + Swift bridge (`fg-tcc-bridge`, sole `unsafe_code=allow`) + C stub fallback.
- Phase 7: audit chain hash tamper-evidence (PRD §13.3, single serialized insert path); Endpoint Security (`fg-es`/`fg-es-bridge`, entitlement-gated, degrade to TCC); PyO3 binding (`fg-pyo3`, UDS client wrapper, `pyo3 0.29`); tree-sitter Stage 3 semantic (PRD §7.4 R5, `feature=semantic` default off, versions locked to fusion-executor).
