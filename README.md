# AccessGuard

An AI access-review agent that finds risky accounts across your company's apps, explains the risk in plain
language and drafts the fix. It cannot change any access itself: only a human can approve a fix.

Built for the Vultr Agent Rush (Challenge 2). All company systems in this project are simulated with mock data.

## How it works

```
Snapshot → Detect (rules) → Explain (LLM) → Propose fix → Human approval → Execute → Report
```

- **Rules find, the LLM explains.** Deterministic rules decide what is a risk and how severe it is. The LLM
  only writes the explanation, the ticket and the summary.
- **Read-only agent.** The agent can only propose. A separate Executor applies a fix only after a human with
  the right role approves it.
- **Audit log.** Every step is written to a tamper-evident, hash-chained log.
- **Crash-safe.** If the process dies mid-review, it resumes where it stopped without repeating work.

## Results

- Ten detection rules (orphaned and expired access, dormant admins, over-privilege, separation-of-duties and
  self-approval conflicts, shared admin accounts, missing MFA, orphan accounts, transfer privilege creep).
- On the seeded test data the rules find all 12 planted risks with no false positives, and documented
  exceptions are suppressed.
- A containment page runs seven attacks against the system (agent writes, forged approvals, prompt injection,
  out-of-enum actions, audit-log tampering, under-privileged approvals) and shows each one blocked.
- 111 automated tests (`pytest`), covering detection, scoring, the workflow, the audit chain, LLM guardrails
  and access control.

## Vultr services

- **Vultr Cloud Compute**: one VM runs the whole backend (web app, workflow worker, agent, executor, SQLite).
- **Vultr Serverless Inference**: explains each finding, drafts tickets and writes the executive summary.

## Run locally

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

```bash
cp .env.example .env
```

```bash
.venv/bin/uvicorn app.main:app --port 8000 --workers 1
```

Open http://127.0.0.1:8000 and sign in as `admin` (the password is shown on the login page).
Add `VULTR_INFERENCE_API_KEY` to `.env` to use the LLM; without it the app uses template text.

## Tests

```bash
.venv/bin/pip install -r requirements-dev.txt && .venv/bin/pytest
```

## Deploy

See [DEPLOY.md](DEPLOY.md) to deploy on a Vultr VM.

## More

[ARCHITECTURE.md](ARCHITECTURE.md) · [SECURITY.md](SECURITY.md) · [DEMO_SCRIPT.md](DEMO_SCRIPT.md)

## License

MIT. Built by Areeba Khaliq.
