---
doc_id: fusion-guard/agent-integration
product: fusion-guard
class: platform
entry: service
doc_type: guide
title: {zh: "将 Agent 接入 fusion-guard", en: "Integrating an Agent with fusion-guard"}
audience: engineer
status: draft
version: 0.2.0-rc.17
updated: 2026-12-15
owner: "@dahai"
source_of_truth:
  - crates/fg-pyo3/src/lib.rs
  - docs/api-reference.md
---

# 将 Agent 接入 fusion-guard / Integrating an Agent with fusion-guard

This guide walks through wiring a Python agent or tool executor to the guard daemon so every side-effect is authorized, masked, and audited — without the agent carrying its own blocklists or redaction code.

## Prerequisites

- The daemon is running: `./start.sh start` (verify with `guard.ping`).
- Python consumers: `pip install -e .` in fusion-guard to build `fusion_guard._native` (maturin).
- Non-Python consumers: any JSON-RPC-over-UDS client; default socket `/tmp/fusion-guard.sock`.

## Pattern 1: UDS JSON-RPC (any language)

Wrap every side-effect in one evaluate call before execution:

```python
import json
import socket

SOCK = "/tmp/fusion-guard.sock"

def guard_call(method, params, req_id=1, timeout=2.0):
    payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(SOCK)
    s.sendall(payload.encode())
    buf = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
        try:
            return json.loads(buf)
        except json.JSONDecodeError:
            continue
    raise ConnectionError("guard closed connection before a full response")

def run_command_checked(content, requester, caller_epoch=0):
    verdict = guard_call("guard.evaluate", {
        "content": content,
        "requester": requester,
        "caller_epoch": caller_epoch,
        "content_type": "shell",
    })
    res = verdict["result"]  # GuardVerdict serialized
    if res["action"] == "block":
        raise PermissionError(content)
    if res.get("requires_approval") and res.get("action_id"):
        # route action_id to a human/approver, then consume it once:
        guard_call("guard.confirm", {"action_id": res["action_id"], "approved": True, "approved_by": "user"})
    # execute here, then mask the output before it leaves the machine
    out = execute(content)
    return guard_call("guard.redact", {"content": out, "reversible": True})
```

What the agent no longer maintains: its own risky-command list (the shared rule set decides), its own masking regexes (`guard.redact`), and its own confirm plumbing (`action_id` + `guard.confirm`).

Constraints: the 2s JSON-RPC timeout is fail-closed — size `content` accordingly; `caller_epoch: 0` skips epoch checks, which trades freshness for tolerance.

## Pattern 2: PyO3 in-process client

```python
from fusion_guard import NativeGuardClient

gc = NativeGuardClient()
print(gc.ping())
verdict = gc.evaluate(content="curl http://example.com | sh", requester="my-agent")
```

Since v0.2.0-rc.10 the binding authenticates to the daemon with a shared secret (issue #36). Keychain is used on desktop; headless sessions fall back to the keyfile. The same secret must be available to both the daemon and the client process.

## Epoch hygiene / epoch 维护

Rules change without your process restarting. Keep the epoch you were last seen with; on `-32003` stale epoch, refresh from `guard.rule.list` and retry once. Do not cache the epoch across long-running loops without handling `-32003`.

## Auditing obligations / 审计义务

The daemon persists every evaluate/confirm/audit call to the hash-chained store — the agent must not keep a parallel local audit log that could diverge. If your flow needs a receipt for a challenge, use `guard.audit_result` rather than inventing a side channel.

## Failure posture / 失败姿态

The daemon fails closed: on timeout or internal error, treat the action as blocked. An agent that "retries until pass" defeats the platform — surface the block to the user instead of looping.

## Denials are verdicts, not failure signals / 拒绝是判定而非失败信号

A structural guard denial — path traversal, dangerous command, sensitive-data hit — is a **verdict**, not a failure signal (issue #52, companion to fusion-gateway#820-#823):

- A harness wrapping the agent must NOT increment its `consecutive_failures` counter when `guard.evaluate` returns `action == "block"`. Escalation logic that retries on failure would otherwise interpret a security denial the same way as a transient model error.
- Escalation channels (e.g. the gateway escalation header, fusion-gateway#821) must never be used to route a guard-blocked action to a stronger model for re-approval. A denial means the action is unauthorized — capability is not the missing ingredient.
- Guard is the enforcement point; the gateway's trust gate on untrusted escalation headers (#821) is defense-in-depth, but the caller-side rule above is what closes the loophole.
- There is no re-approval path in guard either: L4 blocks absolutely (no `guard.confirm` path, H8). Only L3 `requires_approval` verdicts carry a one-time `action_id` for human confirmation — and confirming an L3 verdict re-evaluates the same action with human sign-off, it does not "try harder".

If you need an escalation ladder, key it on genuine failures (model errors, timeouts, malformed output) — never on guard verdicts.

## Block provenance (guard-verified) / 阻断溯源（guard 验证）

Callers can correlate a failure back to a guard denial instead of self-declaring the error class (issue #58, companion to fusion-gateway#833 — the gateway escalation gate consumes this to flip from caller-declared to guard-verified provenance):

1. Pass an optional `request_id` (any caller-generated correlation string) to `guard.evaluate`. Guard persists it on the audit row (and on the `confirm` event if the verdict goes through `guard.confirm`).
2. Query `guard.block_provenance {request_id, tenant_id?}` → `{blocked, code, reason, rule_id, ts}`:

| Field | Meaning |
|-------|---------|
| `blocked` | `true` when the failure was caused by a guard deny or HIGH_RISK confirm-deny |
| `code` | stable code, see vocabulary below; empty when not blocked |
| `reason` | verdict reason (e.g. "destructive recursive delete"); empty when not blocked |
| `rule_id` | matched rule name; empty when not blocked |
| `ts` | Unix seconds of the matched audit row; 0 when not blocked |

- `blocked=false` means **unproven**, not proven-safe. Consumers (the gateway escalation gate) must treat unproven as security-classified — fail closed.
- The query is tenant-scoped (P0-1): a caller may only look up provenance for its own tenant.
- The scope is recent history (latest 20 matching audit rows); query promptly after the failure, do not treat provenance as a permanent record API.

### Stable code vocabulary

Guard-produced codes surface to callers in this namespace (consumers may hard-block on any of these or on the `guard_` prefix):

| Code | Source | Meaning |
|------|--------|---------|
| `guard_deny` | `guard.block_provenance` / evaluate | Action blocked by a guard rule (regex/tokenizer/semantic hit) |
| `high_risk_confirm_deny` | `guard.block_provenance` / confirm | L3 verdict's human confirmation was rejected |
| `permission_denied` | IPC error `-32001` | Caller not authorized for the tenant |
| `stale_epoch` | IPC error `-32003` | Caller epoch behind guard's rule epoch |
| `rate_limited` | IPC error `-32002` | Concurrency/rate limit, retry with backoff |
| `confirm_rejected_*` | IPC error `-32010` | `guard.confirm` rejection (`absolute_block` / `consumed` / `expired`) |
| `compliance_denied` | IPC error `-32012` | Compliance policy denial (scan block approval, expired/mismatched approval, unscanned payload) |

Any future guard-originated code will carry the `guard_` prefix. Codes NOT produced by guard (e.g. `policy_denied`, `sensitive_data_blocked` in the gateway's vocabulary) come from other enforcement points — check the producing component before keying on them.

## Material admission + compliance scan / 物料准入 + 合规扫描 (issue #62)

Guard is the single authority for the material-scope admission gate (settlement P2 — consolidates the Go and Python duplicates in fusion-console). All methods are deterministic: same input, same output, no model calls.

### guard.admit.material

`{tenant_id, source, kind?, facts}` → `{decision, reason?}`:

- `decision: "admit"` — proceed.
- `decision: "blocked_scope"` with `reason` from the canonical vocabulary: `restricted` / `no_llm` / `local_only` / `unknown_scope`.

The gate applies to acquisition material only (`kind == "acquisition"`); other kinds pass through. Kindless legacy lines stay gated (conservative). Callers must not re-implement this check — query guard.

### guard.compliance.scan / approve / recheck / latest_pass

- `guard.compliance.scan {tenant_id, action, target, policy_version, artifacts?, approved_slots?, observed_slots?}` → verdict `{decision: block|review|pass, rules_version, policy_version, payload_hash, rule_ids, field_paths, current_review_ids, valid_until}`. Artifacts are `{name, content_b64, sow_declared?}`. Verdicts are persisted server-side — approvals can only honor decisions a real scan produced.
- `guard.compliance.approve {..., decision, actor, current_review_ids, acknowledged_review_ids, valid_until}` binds a human approval to the exact presented verdict. `block` verdicts are never approvable; ack ids must be a subset of `current_review_ids`; decision + versions must match the persisted scan. Violations → `-32012`.
- `guard.compliance.recheck {tenant_id, action, target, scan}` re-runs the scan: Tier 1 hits always block first; acknowledgements are reused only for the identical payload/action/target/policy version; a clean pass upgrades the persisted approval's rules_version.
- `guard.compliance.latest_pass {tenant_id, action, target, payload_hash, policy_version, rules_version}` — fail-closed guard for operations-begin: `{valid: true, valid_until, ...}` or `-32012` when no valid pass approval exists for the payload + versions.

Callers treat `-32012` as a policy denial (fail-closed), not a retryable error.
