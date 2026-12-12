# lablab.ai submission (copy-paste)

## Project title

AccessGuard: the access-review agent that can't revoke anything

## Short description (≤ 200 characters)

AI agent that finds risky accounts across your apps, explains the risk and drafts the fix, but is read-only: only a human can approve. Runs on Vultr.

## Long description

**Problem.** SOC 2 and ISO 27001 require periodic user-access reviews. Most companies still do them in
spreadsheets: export users from every app, match them against HR, eyeball who is over-privileged or stale, file
tickets and chase approvals. It is slow, error-prone, and ex-employees keep admin access for months.

**Solution.** AccessGuard runs the whole review as a durable, auditable workflow: it snapshots HR and six
applications, detects risky access with ten deterministic rules (orphaned and expired access, dormant admins,
over-privilege, separation-of-duties and self-approval conflicts, shared admin accounts, missing MFA, orphan
accounts, transfer privilege creep), scores each finding with a documented formula, and asks an LLM on Vultr
Serverless Inference to explain the business risk and draft a ready-to-file remediation ticket. Then it waits.
The agent is read-only by construction; only a human with the right role can approve, and only a tiny Executor
can apply an approved fix. Every step lands in a tamper-evident, hash-chained audit log, and a printable report
serves as audit evidence.

**How it works.** Rules find, the LLM explains: detection is deterministic and tested against planted ground
truth (12 of 12 risks found, zero false positives, documented exceptions suppressed), so the model can never
invent a finding, change a severity or pick an action. Source data is passed to the model inside
`<untrusted_data>` blocks; replies must match a strict schema and pass prompt-injection tripwires, otherwise
template text is used. A live containment page attacks the system seven ways (agent writes, forged approvals,
prompt injection, out-of-enum actions, audit tampering, under-privileged approvals) and shows each one blocked.
The workflow is crash-safe: kill the process mid-review and it resumes exactly where it stopped, with zero
duplicate model calls.

**Vultr usage.** A Vultr Cloud Compute VM is the central backend: one hardened process runs the web app, JSON
API, the durable workflow worker, the agent and the executor, with SQLite state and Caddy HTTPS. Vultr
Serverless Inference (OpenAI-compatible API) generates the per-finding explanations and tickets, the executive
summary and answers to "Ask AccessGuard" questions, with every call logged (model, latency, tokens) and
per-run and per-hour budgets to keep costs predictable.

**Business value.** Turns a multi-day quarterly compliance chore into minutes of focused human decisions,
catches the access that causes real breaches (ex-employees, shared admin passwords, toxic finance
permissions), and produces the evidence auditors ask for. It keeps humans accountable for every change while
the AI does the tedious analysis and writing.

## Technology tags

Vultr Cloud Compute, Vultr Serverless Inference, Python, FastAPI, HTMX, SQLite, OpenAI SDK, Caddy, systemd, LLM guardrails, Pydantic

## Category tags

Enterprise, Security, Compliance, Identity & Access Management, AI Agents, Future of Work, Human-in-the-loop

## Links

- Repository: `https://github.com/areeba-khaliq/accessguard`
- Live demo: `https://<your-vm-ip-with-dashes>.sslip.io` (users `admin` / `reviewer` / `auditor`; password shown on the login page)
- Video: `<YouTube/Loom link>`

## Slide-deck outline (8 slides)

1. **Problem**: access reviews are manual spreadsheets; ex-employees keep admin for months; SOC 2 / ISO 27001 require them anyway.
2. **Solution**: AccessGuard finds risky access, explains it, drafts the fix, and cannot act on its own. "Rules find, the LLM explains, humans decide."
3. **Demo flow**: Start review → live timeline → Dave Miller finding (evidence, risk, ticket) → approve → executor → verified audit chain.
4. **Architecture**: one Vultr Cloud Compute VM (Caddy → uvicorn: UI/API, durable worker, read-only agent, executor; two SQLite DBs) + Vultr Serverless Inference.
5. **Security model**: read-only agent connection, human-only approvals with roles, 4-precondition executor, hash-chained append-only log, prompt-injection guardrails; 7/7 live containment tests.
6. **Vultr usage**: VM as control plane (systemd restart = crash recovery demo); Serverless Inference for explanations, tickets, summary, Q&A; call log and budgets.
7. **Business value**: hours of analyst time saved per review (dashboard KPI, stated assumption), fewer stale privileges, audit-ready evidence report.
8. **Roadmap**: real connectors (Okta, GitHub, AWS IAM), policy-as-code, scheduled reviews, Jira/ServiceNow integration.

## Cover image brief

A screenshot of the **finding detail page** for "Dave Miller left 6 months ago but still has AWS admin":
critical chip and headline at the top, evidence and score breakdown visible, the **LLM** badge on *Why it
matters*, and the green **Approve fix** button in view. 1280 px wide, light mode, cropped to 16:9.
(Take this screenshot yourself from your deployed instance.)

## Final submission checklist

- [ ] GitHub repository is **public** and pushed (all commits authored by Areeba Khaliq).
- [ ] README has the live URL added; screenshots from `docs/screenshots/README.md` taken.
- [ ] Public URL works in an **incognito window** on desktop and phone; `/health` is OK; `scripts/smoke_test.py` passes against it (then **Reset demo data**).
- [ ] Demo video (≈ 3 min, follows `DEMO_SCRIPT.md`) uploaded and linked.
- [ ] Slide deck uploaded (8 slides above).
- [ ] Submitted **on lablab.ai** before the deadline (title, short and long description, tags, links, cover image).
- [ ] Optional: a short post in the Vultr Community about building on Cloud Compute + Serverless Inference.
