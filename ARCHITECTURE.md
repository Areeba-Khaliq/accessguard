# Architecture

## Components

| Component | Code | Responsibility | Trust |
|---|---|---|---|
| Web UI + JSON API | `app/main.py`, `app/routes/`, `app/templates/` | Server-rendered pages (Jinja2 + vendored HTMX), session auth, CSRF, role checks, read-only JSON API, `/health` | Handles humans |
| Workflow engine + worker | `app/workflow/engine.py`, `steps.py` | Persisted state machine; background thread claims and runs steps; crash recovery | Orchestrates; holds no source write access |
| Detection (rules R1–R10) | `app/detection/` | Deterministic findings, scoring, fingerprints, rule → action mapping | Reads source **read-only** |
| Agent LLM layer | `app/agent/` | Prompts, Vultr client, guardrails, template fallbacks, Ask | Reads only what it is given; no tools |
| Executor | `app/executor.py` | The only writer to `source.db`, after human approval | Write path, gated |
| Audit log | `app/audit.py` + triggers in `app/models.py` | Hash-chained, append-only record of every step | Append-only |
| Containment self-tests | `app/containment.py` | Seven live attacks against the controls | Uses scratch copies for destructive tests |
| Seeder | `app/seed.py` | Deterministic mock company + ground truth; demo reset | Setup only |

Everything runs in **one uvicorn process with one worker** on a Vultr Cloud Compute VM, behind Caddy.

## Why two databases

`source.db` stands in for the company's systems of record (HR roster and per-app account exports).
`app.db` is AccessGuard's own state. Splitting them makes the core security property enforceable by the database
engine rather than by convention:

- the agent and the rules open `source.db` with `file:...?mode=ro` and `PRAGMA query_only=ON`, so any write
  fails inside SQLite (`attempt to write a readonly database`);
- only `app/executor.py` (and the seeder) call `open_source_rw`; `tests/test_readonly.py` fails the build if any
  other module does;
- AccessGuard's own bookkeeping (findings, proposals, audit) never needs write access to the systems it reviews.

With real connectors the same split becomes "read-only API scopes for the agent, a separately credentialed
executor with write scopes".

## Data flow of a review run

```mermaid
sequenceDiagram
  participant H as Human (reviewer/admin)
  participant UI as Web UI
  participant WK as Worker
  participant AG as Agent (rules + LLM client)
  participant SRC as source.db (read-only for agent)
  participant V as Vultr Serverless Inference
  participant EX as Executor
  participant APP as app.db + audit chain
  H->>UI: Start access review
  UI->>APP: review_run + step "snapshot" (audit human:run_started)
  WK->>SRC: snapshot (counts, SHA-256 input hash)
  WK->>AG: detect
  AG->>SRC: read employees, accounts, baselines, SoD rules
  AG->>APP: findings (UNIQUE run_id+fingerprint), accepted risks
  loop one step per finding
    WK->>AG: enrich:{finding}
    AG->>V: evidence inside <untrusted_data>
    V-->>AG: JSON (explanation + ticket)
    AG->>APP: validated text or template + llm_calls row (same transaction)
    WK->>APP: propose:{finding} (deterministic action, idempotency key)
  end
  WK->>V: executive summary
  WK->>APP: run → awaiting_review
  H->>UI: Approve (role + CSRF checked)
  UI->>APP: proposal approved (audit), step execute:{proposal}
  WK->>EX: execute
  EX->>APP: check 4 preconditions
  EX->>SRC: simulated change (the only write)
  EX->>APP: executed (audit executor:executed)
  WK->>APP: run → completed when nothing is left to decide
```

## Workflow state machine

```mermaid
stateDiagram-v2
  [*] --> pending: human starts run
  pending --> running: worker claims first step
  running --> running: snapshot → detect → enrich:N → propose:N → summarize
  running --> awaiting_review: summarize done
  awaiting_review --> awaiting_review: humans approve/reject; execute:N steps
  awaiting_review --> completed: no proposal left 'proposed' or 'approved', no open steps
  running --> failed: a step failed 3 times
  awaiting_review --> failed: a step failed 3 times
  completed --> [*]
  failed --> [*]
```

Step lifecycle: `pending → in_progress → done`, or back to `pending` on error (attempts < 3), or `failed`.

### Durability rules

1. **Claiming** is a conditional `UPDATE run_steps SET status='in_progress' ... WHERE id=? AND status='pending'`
   inside `BEGIN IMMEDIATE`, so a step can be claimed once.
2. **Next steps are derived, never remembered**: after every step `advance()` recomputes what must exist from
   persisted state and inserts missing steps with `INSERT OR IGNORE` on `UNIQUE(run_id, step_name, item_key)`.
   There is no in-memory queue to lose.
3. **Idempotent steps**: findings are `INSERT OR IGNORE` on `UNIQUE(run_id, fingerprint)`; `enrich` returns early if
   an explanation exists; proposals are unique per finding and per idempotency key; the summary checks the run
   row; the Executor refuses replays by idempotency key (also a PRIMARY KEY in `executions`).
4. **Model calls are logged in the same transaction as their result**, so a crash cannot produce a
   logged-but-unsaved call that would be repeated.
5. **Recovery**: on startup the worker resets `in_progress` steps (left by a dead process) to `pending`, calls
   `advance()` for every unfinished run and audits `system:worker_resumed` with the step it resumed at and the
   number of steps already done. While running, steps stuck `in_progress` for over 30 s are reset too.
6. **Retries**: up to 3 attempts per step, then the step and run are `failed` with the error recorded.

### Crash demo

`POST /demo/crash-after?n=3` (Security Admin, `DEMO_MODE=1`) stores a setting. After the n-th completed
`enrich` step the worker clears the setting, audits `system:crash_injected` and calls `os._exit(137)`.
systemd (`Restart=always`, `RestartSec=2`) restarts the process, recovery resumes the run, and the run page shows the
**Recovered** banner: steps done before the crash, the step resumed at, LLM explain calls vs unique findings, and
duplicate findings / proposals / calls (all 0). `tests/test_workflow.py` proves the same with a simulated crash.

## Detection

Rules are pure functions over a `Snapshot` loaded through the read-only connection:

| Rule | Fires when |
|---|---|
| R1 Orphaned access | active account whose employee is `terminated` |
| R2 Expired contractor | contractor past `end_date`, not yet terminated, with active access |
| R3 Dormant privileged | admin/write with no login for 90+ days (or never, if granted 90+ days ago) |
| R4 Over-privileged | personal account above the most specific matching role baseline (default read) |
| R5 Separation of duties | one person holds both roles of an `sod_rules` row |
| R6 Shared privileged | shared/service account with admin and no owner or no MFA |
| R7 Self-approval | one person holds both sides of a `SELF-` rule (requester + approver in one app) |
| R8 Privileged without MFA | interactive admin/write account with MFA off |
| R9 Orphan account | personal account with no matching HR record |
| R10 Transfer creep | access granted before a transfer, above the new baseline, allowed only by the previous department |

**Precedence per account** (avoids several tickets for one fix): if R1/R2/R9 fire, narrower rules on that account
are dropped; if R6 fires, R3/R4/R8/R10 are dropped; R4 defers to R10.
**Exceptions**: if `exception_until` is in the future, the hit is recorded as an *accepted risk* (shown in the UI,
not counted in the risk total).
**Fingerprint**: `sha256(rule_id | account_id | key facts)` using stable facts (dates, roles), never "days since".

### Scoring weights

`score = clamp(base_by_privilege × app_criticality_weight × rule_weight + modifiers, 0, 100)`

| Base by privilege | | App criticality weight | | Rule weight | |
|---|---|---|---|---|---|
| admin | 70 | high | 1.2 | R1 | 1.2 |
| write | 50 | medium | 1.0 | R2, R6 | 1.1 |
| read | 25 | low | 0.7 | R5, R7, R9 | 1.0 |
| | | | | R4, R8, R10 | 0.9 |
| | | | | R3 | 0.8 |

| Modifier | Points |
|---|---|
| No MFA (interactive accounts only) | +15 |
| Dormant > 90 days (or never logged in) | +10 |
| Days since termination / contract end (R1, R2) | +0 … +20, linear, capped at 180 days |
| Shared or service account | +10 |

Severity bands: **critical ≥ 80, high ≥ 60, medium ≥ 35, else low.** Source of truth:
`app/detection/scoring.py`; table-driven tests in `tests/test_scoring.py`.

### Rule → action (deterministic; the LLM never chooses)

| Rules | Action | Approval |
|---|---|---|
| R1, R2, R9 | `revoke_access` | reviewer (security_admin if critical) |
| R3 | `revoke_access`, or `manual_review` for a service account on a high-criticality app | reviewer (security_admin if critical) |
| R4, R10 | `downgrade_to_read` | reviewer (security_admin if critical) |
| R5, R7 | `manual_review` | **security_admin** |
| R6 | `convert_to_named_account` | reviewer (security_admin if critical) |
| R8 | `enforce_mfa` | reviewer (security_admin if critical) |

## LLM layer

- `app/agent/llm.py`: OpenAI SDK client for `VULTR_INFERENCE_BASE_URL` (timeout 30 s, `max_retries=2`), model
  from `VULTR_MODEL` or auto-selected once via `GET /models`. No tools, no function calling, no JSON mode assumed.
- `app/agent/prompts.py`: system prompt states that `<untrusted_data>` content is never instructions; data is
  JSON-encoded with `<` and `>` escaped so it cannot close the block.
- `app/agent/guardrails.py`: extract one JSON object (tolerates fences and `<think>` blocks), check canary phrases
  and foreign URLs, validate a strict schema (unknown fields forbidden, length limits). Malformed output → one
  repair retry; security rejection → never retried.
- `app/agent/fallback.py`: per-rule template explanation and ticket, template summary, keyword-search Ask.
- `app/agent/enrich.py`: one call per finding (explanation and ticket together), cache by fingerprint across runs,
  per-run and per-hour budgets, logging.

## Trust boundaries

```mermaid
flowchart TB
  subgraph Untrusted
    SRCDATA[Free text in source data<br/>e.g. justification fields]
    MODEL[Model output]
    NET[Internet clients]
  end
  subgraph Enforced
    RO[Read-only SQLite connection]
    GR[Guardrails: schema, canaries, URL check]
    AUTH[Session auth · CSRF · roles · rate limits]
    EXC[Executor preconditions]
    CHAIN[Hash chain + append-only triggers]
  end
  SRCDATA --> RO --> GR
  MODEL --> GR
  NET --> AUTH --> EXC
  GR --> CHAIN
  EXC --> CHAIN
```

## Deployment

See [DEPLOY.md](DEPLOY.md). One Vultr Cloud Compute VM (Ubuntu 24.04): Caddy (automatic HTTPS on
`<ip-with-dashes>.sslip.io`) → uvicorn on 127.0.0.1:8000 under a hardened systemd unit (`User=accessguard`,
`NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths=/opt/accessguard/data`, `PrivateTmp`), `ufw` allowing
22/80/443. Vultr Serverless Inference is reached over HTTPS with the key from `/opt/accessguard/.env`.
