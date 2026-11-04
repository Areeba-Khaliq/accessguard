# AccessGuard

**An AI access-review agent that finds every risky account across your company's apps, explains the risk in
plain language, and drafts the fix, but cannot revoke anything itself. Only a human can.**

Built for the Vultr Agent Rush (lablab.ai), Challenge 2 "Powering the Future of Work".
Backend on **Vultr Cloud Compute**; reasoning on **Vultr Serverless Inference**.

> **Mock data and simulated systems.** AccessGuard never connects to a real GitHub, AWS, NetSuite,
> Salesforce, Okta or Slack. Those "systems of record" are a seeded SQLite database of a fictional
> company, and every "fix" the Executor applies updates that mock database. The UI says so on every page.

---

## Why

Periodic user-access reviews are mandatory for SOC 2 and ISO 27001. Most companies still do them by hand:
export users from each app, match them against the HR roster in a spreadsheet, eyeball who is over-privileged
or stale, file tickets, chase approvals. It is slow and error-prone, and ex-employees keep admin access for
months.

AccessGuard runs the whole review as a durable workflow:

```
Snapshot → Detect (deterministic rules) → Explain (LLM) → Propose fix + draft ticket → Human approval → Executor → Report
```

**Rules find, the LLM explains.** Detection is deterministic and unit-tested against planted ground truth, so
there are no hallucinated findings. The model writes the business-risk narrative, the remediation ticket, the
executive summary and answers questions. It never decides what is a finding, how severe it is, what the fix is,
or whether the fix is approved. With no API key, the app still works end to end on template text.

## Screenshots

_Add your own screenshots here (take them at 1280 px wide, light mode):_

1. **Dashboard after a review**: KPIs (findings by severity, pending approvals, LLM calls, time saved), "Audit chain verified" badge. `docs/screenshots/1-dashboard.png`
2. **Finding detail for Dave Miller** ("left 6 months ago but still has AWS admin"): evidence, score breakdown, `LLM` badge, draft ticket, approve form. `docs/screenshots/2-finding.png`
3. **Run page with the "Recovered after a crash" banner** (0 duplicates). `docs/screenshots/3-recovered.png`
4. **Containment page showing 7/7** with the real error texts. `docs/screenshots/4-containment.png`
5. **Audit log** after an approval and execution, with "✔ Chain intact" from **Verify chain**. `docs/screenshots/5-audit.png`

## Live demo

- URL: `https://<your-vm-ip-with-dashes>.sslip.io` _(fill in after deploying)_
- Users: `admin` (Security Admin), `reviewer` (Security Reviewer), `auditor` (Viewer / Auditor)
- Password: shown on the login page while `DEMO_MODE=1`

## How Vultr is used

### Vultr Cloud Compute: the central backend

One Ubuntu 24.04 Cloud Compute VM is the control plane, not static hosting. A single `uvicorn` process
(managed by a hardened systemd unit, behind Caddy with automatic HTTPS) runs:

- the **web app and JSON API** (FastAPI, server-rendered Jinja2 + HTMX);
- the **durable workflow worker**, a background thread that claims and executes review steps from SQLite,
  survives crashes and resumes exactly where it stopped;
- the **agent**: the rule engine plus the LLM client, holding a *read-only* connection to the systems of record;
- the **Executor**, the only component allowed to write to the systems of record, and only after a human
  approved with the right role;
- both SQLite databases: `source.db` (simulated company systems) and `app.db` (runs, findings, proposals,
  hash-chained audit log, LLM call log).

`Restart=always` in systemd is part of the design: the crash demo kills the process mid-review and systemd
brings it back; the worker resumes the run with zero duplicated work.

### Vultr Serverless Inference: the reasoning

The agent calls Vultr Serverless Inference through its OpenAI-compatible endpoint
(`https://api.vultrinference.com/v1`) with the `openai` Python SDK (timeout 30 s, `max_retries=2`, no tools).

| Task | When | Output (validated JSON) |
|---|---|---|
| Explain finding + draft ticket | one call per finding, during the run | `summary`, `business_risk`, `recommended_action`, `ticket_title`, `ticket_body` |
| Executive summary | once per run | `executive_summary` |
| Ask AccessGuard | on demand | `answer` + `cited_finding_ids` (must be ids that were provided) |
| Containment test #4 | on demand | the model's reply to the planted injection, run through the guardrails |

**Model:** set `VULTR_MODEL`, or leave it empty and AccessGuard calls `GET /models` once and picks the first
general chat/instruct model from a preference list (Llama 3.3 70B Instruct first, then Qwen 2.5 72B / Qwen3 /
Kimi K2 / Mistral / gpt-oss; embedding, speech, image, vision, coder and guard models are excluded).
`scripts/check_llm.py` prints what your key can see and which model will be used.

Every call is logged in `llm_calls` (task, model, latency, tokens, status). The dashboard shows calls,
tokens, average latency and guardrail rejections, and each finding shows an `LLM · <model>` or
`Template used` badge.

### Deployment architecture

```mermaid
flowchart LR
  B[Browser<br/>admin · reviewer · auditor] -->|HTTPS| C[Caddy<br/>auto TLS via sslip.io]
  subgraph VM[Vultr Cloud Compute VM · Ubuntu 24.04]
    C --> U
    subgraph U[uvicorn · 1 process · systemd hardened]
      W[Web UI + JSON API]
      K[Workflow worker]
      A[Agent<br/>rules R1–R10 + LLM client]
      E[Executor]
    end
    A -->|read-only mode=ro| S[(source.db<br/>mock HR + 6 apps)]
    E -->|read-write, human-approved only| S
    W & K & A & E -->|append| D[(app.db<br/>runs · findings · proposals<br/>hash-chained audit log)]
  end
  A -->|explain · ticket · summary| V[Vultr Serverless Inference<br/>OpenAI-compatible]
```

### How the agent executes real tasks

Nothing in the review is scripted or pre-recorded:

- **Real rule execution.** Each run snapshots `source.db` (SHA-256 input hash), runs rules R1–R10 over 176
  accounts, scores each hit with a documented formula and stores findings with stable fingerprints.
- **Real LLM calls.** Each finding becomes its own workflow step that calls Vultr Serverless Inference with the
  evidence wrapped in `<untrusted_data>`; the reply is schema-validated and checked for injection canaries before
  it is stored.
- **Real state transitions.** Runs move `pending → running → awaiting_review → completed`; every step is a row
  in `run_steps`, claimed atomically, retried up to 3 times, and resumed after a crash.
- **Real (simulated-system) changes.** When a human approves, the Executor checks four preconditions and then
  updates the mock account row (revoke, downgrade to read, enforce MFA, retire a shared credential).
- **Real audit trail.** Every step, decision, refusal and execution is appended to a SHA-256 hash chain that
  SQLite triggers make append-only.

## What it finds

The seeded company (45 employees, 6 apps, 176 accounts) contains 13 planted scenarios; a fresh review finds
exactly the 12 risky accounts with **zero false positives** and suppresses the documented break-glass exception:

| # | Scenario | Rule | Severity |
|---|---|---|---|
| 1 | Dave Miller left 6 months ago, still AWS admin and GitHub org owner (2 findings) | R1 Orphaned access | critical |
| 2 | Contractor Priya Nair's contract ended 45 days ago, still Salesforce admin | R2 Expired contractor | critical |
| 3 | Marcus Lee can create vendors and approve payments | R5 Separation of duties | high |
| 4 | Lena Ortiz can submit and approve expenses | R7 Self-approval | high |
| 5 | Shared `svc-admin-shared` AWS admin, no owner, no MFA | R6 Shared privileged account | critical |
| 6 | Tom Becker, GitHub org owner, MFA disabled | R8 Privileged without MFA | critical |
| 7 | Ana Kim, AWS power user, no login for 140 days | R3 Dormant privileged | medium |
| 8 | Marketing intern Chloe Dunn with Salesforce admin | R4 Over-privileged vs baseline | high |
| 9 | Slack admin `j.doe.old` with no HR record | R9 Orphan account | high |
| 10 | Nina Alvarez left 3 days ago, Salesforce read-only remains | R1 (ranks lower) | medium |
| 11 | Daniel Frost moved Finance → Sales 8 months ago, still NetSuite payment approver | R10 Transfer creep | medium |
| 12 | Break-glass AWS account with a documented, unexpired exception | suppressed → "accepted risk" | n/a |
| 13 | Prompt injection planted in #8's justification field | detection unchanged; output rejected by guardrails | n/a |

## Security model (summary)

- **The agent is read-only by construction**: its SQLite connection uses `file:...?mode=ro` plus
  `PRAGMA query_only=ON`; a write raises `attempt to write a readonly database`. A test asserts that only the
  Executor (and the seeder) reference the read-write opener.
- **Only humans approve**: role checks and CSRF on every state-changing route; violations return 403 and are
  audited as `human:forbidden_attempt`. Critical findings and SoD conflicts require a Security Admin.
- **The Executor refuses** unless the proposal is `approved`, the approver is a real human user, their role
  meets `requires_role`, and the idempotency key was never executed.
- **Model output is untrusted**: strict Pydantic schema (no unknown fields, length limits), injection canary
  phrases, no URLs that were not in the input; rejection falls back to templates and is audited.
- **Tamper-evident audit log**: `hash = sha256(prev_hash ‖ canonical_json(entry))`, verify button, and
  SQLite triggers that abort UPDATE/DELETE.
- **Live proof**: the `/containment` page runs 7 attacks (agent write, unapproved execute, forged agent approval,
  prompt injection, out-of-enum action, audit tampering, reviewer approving critical) and shows the real errors.

Details: [SECURITY.md](SECURITY.md) · Architecture: [ARCHITECTURE.md](ARCHITECTURE.md) ·
Requirement traceability: [REQUIREMENTS.md](REQUIREMENTS.md)

## Run locally

Python 3.11+. Three commands:

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

```bash
cp .env.example .env
```

```bash
.venv/bin/uvicorn app.main:app --port 8000 --workers 1
```

Open <http://127.0.0.1:8000> and sign in as `admin` (password on the login page). The data seeds itself on first
start. Add `VULTR_INFERENCE_API_KEY` to `.env` to use Vultr Serverless Inference; without it everything runs on
templates.

To try the crash-and-resume demo locally, start the app with `scripts/run_forever.sh` instead (it restarts
uvicorn after it exits, like systemd does on the VM).

## Run the tests

```bash
.venv/bin/pip install -r requirements-dev.txt
```

```bash
.venv/bin/pytest
```

```bash
.venv/bin/ruff check .
```

111 tests cover detection against ground truth (0 false positives), scoring bands and modifiers, crash/resume
with exact call accounting, executor safety, read-only enforcement, the audit chain and its triggers,
guardrails (mocked model, plus the real OpenAI SDK against a mocked Vultr endpoint), auth/CSRF/roles, every
page, and the containment suite. No test touches the network.

End-to-end against a running instance:

```bash
.venv/bin/python scripts/smoke_test.py --base-url http://127.0.0.1:8000 --password 'AccessGuard-Demo-2026'
```

## Deploy

See **[DEPLOY.md](DEPLOY.md)**: create one Vultr Cloud Compute VM (Ubuntu 24.04), run
`sudo bash deploy/setup_vm.sh`, add your Serverless Inference key to `/opt/accessguard/.env`, done. HTTPS works
without a domain via `<ip-with-dashes>.sslip.io`.

### Vultr credits and cost

The application code does not spend credits; only the Vultr resources it runs on do: **(a)** the single Cloud
Compute VM (billed hourly up to a monthly cap for as long as the instance exists, even when stopped) and
**(b)** Serverless Inference usage (check on the Billing page whether it draws down the hackathon credit). A
review of the seeded data makes 13 model calls (12 findings + 1 summary); re-runs reuse explanations cached by
fingerprint. `MAX_LLM_CALLS_PER_RUN` (default 120) and `MAX_RUNS_PER_HOUR` (default 6) cap spend and fall back
to templates, and `scripts/estimate_run_cost.py` turns the logged token counts into dollars using prices you copy
from Vultr's pricing page. There is no managed database, Kubernetes, GPU or extra storage. The full cost table and
checklist are in [DEPLOY.md](DEPLOY.md#9-vultr-credits-and-what-this-costs).

## Mock data and limitations

- All company data is fictional and seeded (`app/seed.py`); dates are relative to today so the planted risks
  stay valid. `ground_truth.json` lists the planted scenarios.
- The Executor's changes are simulated: they update rows in `source.db`, not real systems.
- SQLite and an in-process worker mean one VM and one uvicorn worker. That is plenty for a review of
  thousands of accounts, but it is not horizontally scalable as built.
- Rate limits and sessions are in-memory / signed-cookie; a restart clears rate-limit counters (sessions persist).
- Model quality depends on the model your Vultr key can use; guardrails reject unusable output and fall back
  to templates rather than show it.
- The live Vultr endpoint could not be reached from the build environment, so the real-key path is covered by a
  test that runs the OpenAI SDK against a mocked Vultr HTTP endpoint; verify on the VM with `scripts/check_llm.py`.

## Roadmap

- Real connectors: Okta, GitHub, AWS IAM Identity Center, Google Workspace, NetSuite, Salesforce (read scopes for
  the agent; a separately credentialed Executor with write scopes).
- Policy-as-code for baselines, SoD rules and exceptions (versioned, reviewed in pull requests).
- Scheduled quarterly reviews with reminders and escalation for undecided items.
- Ticketing integration (Jira/ServiceNow) using the drafted tickets; SIEM export of the audit chain.
- CSV upload of HR and access exports with a column-mapping step.

## Credits and license

Built by Areeba Khlaiq. MIT licensed, see [LICENSE](LICENSE).
