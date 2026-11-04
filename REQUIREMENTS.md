# Requirements traceability

Each hackathon requirement and judging criterion → the feature that satisfies it → the test or demo moment that proves it.

| # | Requirement / criterion | Feature | Proof (test / demo moment) |
|---|---|---|---|
| H1 | Accessible through a public web browser with clear user flows | Server-rendered FastAPI + HTMX app: login → dashboard → run → findings → approve → audit | `scripts/smoke_test.py` against the public URL; demo 0:00–1:45 |
| H2 | Vultr Cloud Compute VM is the backend (control and orchestration) | Single uvicorn process on the VM runs the web app, the durable workflow worker, the executor and both SQLite databases | `deploy/setup_vm.sh`, `deploy/accessguard.service`, `/health` shows `worker_alive` |
| H3 | Vultr Serverless Inference (optional, used) | `app/agent/llm.py` OpenAI client to `api.vultrinference.com/v1`: finding explanation + ticket, executive summary, Ask | Dashboard "LLM calls" KPI from `llm_calls`; `LLM` badges on findings; `tests/test_llm_guardrails.py` (mocked) |
| H4 | No GPUs | Nothing requires a GPU; inference is serverless | `DEPLOY.md` "What this costs" |
| H5 | Real multi-step workflow, not a one-off demo | Durable state machine: snapshot → detect → enrich → propose → summarize → await review → execute | `tests/test_workflow_resume.py`; demo 2:15–2:45 crash and resume |
| H6 | GitHub repo with setup docs | README, DEPLOY, ARCHITECTURE, SECURITY | Repo |
| H7 | Architecture and use-case explanation | `README.md`, `ARCHITECTURE.md`, `/containment` diagram | Demo 2:45 |
| J1 | Application of Technology | Rules find, LLM explains; guardrails; cached by fingerprint; one call per finding; budget limits | `tests/test_llm_guardrails.py`, containment test #4/#5 |
| J2 | Presentation | Hero finding page, live run timeline, recovered banner, containment page | `DEMO_SCRIPT.md` |
| J3 | Business Value | Automates SOC 2 / ISO 27001 user-access reviews; time-saved KPI; printable audit-evidence report | Dashboard KPI, `/summary/{run_id}` |
| J4 | Originality | Agent is read-only by construction; human-only executor; tamper-evident audit chain; live containment self-tests | `/containment` 7/7; `tests/test_executor.py`, `tests/test_audit.py` |
| S1 | Agent cannot write to company systems | Read-only SQLite URI connection for agent and detection | `tests/test_readonly.py`; containment #1 |
| S2 | Only humans approve; executor enforces | Executor preconditions (approved, human approver, role, idempotency) | `tests/test_executor.py`; containment #2, #3, #7 |
| S3 | Tamper-evident log | SHA-256 hash chain + UPDATE/DELETE abort trigger | `tests/test_audit.py`; containment #6; "Verify chain" button |
| S4 | Prompt-injection resistance | `<untrusted_data>` delimiters, schema validation, canary tripwires, template fallback | `tests/test_llm_guardrails.py`; containment #4 |
| D1 | Detection accuracy | Deterministic rules R1–R10 vs planted ground truth, 0 false positives | `tests/test_detection.py` |
| C1 | Cost control | `MAX_LLM_CALLS_PER_RUN`, `MAX_RUNS_PER_HOUR`, fingerprint cache, `scripts/estimate_run_cost.py` | `tests/test_budget.py`; dashboard "LLM calls this run / budget" |
