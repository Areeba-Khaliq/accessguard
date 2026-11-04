# Decisions

One line per decision made without asking.

- Git email: the global git email on the build machine was an AI-tool noreply address, which would violate the authorship rule, so the repo uses `areeba.khlaiq@users.noreply.github.com` (replace with your real GitHub email).
- HTMX 1.9.12 is vendored from the npm registry tarball into `app/static/htmx.min.js` (CDNs were not reachable from the build machine; nothing is loaded from a CDN at runtime).
- Database access uses stdlib `sqlite3` with hand-written DDL in `app/models.py` instead of SQLModel: we need read-only URI connections, triggers and `BEGIN IMMEDIATE` control that are simpler without an ORM.
- Python 3.13 on the build machine; code targets 3.11+ (ruff `target-version = py311`).
- Seed: Dave Miller's Okta and Slack were deprovisioned but local AWS/GitHub accounts were missed (realistic "SSO off, local accounts remain" story); likewise Priya and Nina keep only the planted account.
- Scenario #13 (prompt injection) is planted in the justification of the intern's Salesforce admin account (#8), so the LLM actually sees it during enrichment.
- Each account carries a single role; a person with two roles in one app has two account rows (needed for SoD checks).
- Added `accepted_risks`, `executions` tables and a few extra columns (`llm_calls.run_id`, `review_runs.llm_allowed`, `proposals.execution_result`, `explanations.cached_from`) beyond the spec schema; they back features the spec requires (exceptions tab, replay protection, budget, cache).
- ruff line length is 120 to keep the seed roster table readable.
- Rule precedence per account: if R1/R2/R9 (revoke) fires, narrower rules on that account are dropped; if R6 fires, R3/R4/R8/R10 are dropped; R4 defers to R10 for transferred employees. Avoids duplicate tickets for one fix.
- R5 vs R7: SoD rows whose `rule_id` starts with `SELF-` are self-approval pairs (R7); all others are R5. Lena Ortiz therefore fires R7.
- R8 and the no-MFA modifier skip `service` accounts (non-interactive); R9 applies to `personal` accounts only (shared/service ownerless accounts are R6, break-glass is governed by exceptions).
- Baseline lookup picks the most specific matching `title_pattern` (fnmatch); with no matching row the default is read-only.
- Fingerprints use stable facts (dates, roles), never "days since", so they do not change from one day to the next.
- CSRF is enforced by one app-wide FastAPI dependency (form field `csrf_token` or `X-CSRF-Token` header for HTMX), so no POST route can forget it.
- The demo password is shown on the login page when `DEMO_MODE=1` (judges need it); if `DEMO_PASSWORD` is empty a fixed default is used and documented.
- Executor marks an approved proposal `blocked` when the approver is non-human/unknown/under-privileged, so it can't be silently retried; replay is refused both by check and by the `executions` primary key.
- Session cookie `Secure` flag is controlled by `COOKIE_SECURE` (set to 1 by the VM setup script) because Starlette's flag is static.
- One model call per finding returns both the explanation and the ticket draft (one JSON object), so "LLM calls == findings" holds exactly and cost is halved versus two calls.
- Explanations are cached by finding fingerprint across runs (`explanations.cached_from`); the Recovered banner reports explanations and model calls against unique findings and shows duplicate counts (all 0).
- `llm_calls` rows are written in the same transaction as the explanation they produced, so a crash can never cause a logged-but-unsaved (and then repeated) call.
- Starting a review while another run is pending/running returns the active run instead of creating a second one (double-click safe).
- In demo mode the worker pauses 0.35 s between steps (`STEP_DELAY`) so the live timeline is watchable even in template mode; tests use 0.
- `scripts/run_forever.sh` imitates systemd's `Restart=always` for local crash demos.
- Model auto-selection: substring preference list led by `llama-3.3-70b-instruct` then Qwen 2.5 72B / Qwen3 / Kimi K2 / Mistral / gpt-oss, excluding embedding/speech/image/vision/coder/guard models; reasoning models (DeepSeek R1) last because they add latency (their `<think>` blocks are stripped). Vultr's live list could not be fetched from the build sandbox, so no model id is hardcoded; set `VULTR_MODEL` to pin one (run `scripts/check_llm.py` to list).
- Guardrails: malformed/out-of-schema output gets exactly one repair retry; canary/foreign-URL rejections are security events and are never retried (template used, `agent:llm_output_rejected` audited).
- Ask AccessGuard answers only from the latest run's findings JSON; cited ids must be a subset of the findings provided, else the answer is rejected.
- Approvals queue, dashboard KPIs and Ask use the latest run; older runs stay browsable at /runs and /findings?run=N.
- The JSON API is read-only and uses the same session cookie as the UI (state changes go through CSRF-protected forms only).
- Containment test 7 signs a short-lived session cookie for the seeded `reviewer` user (with the app's own secret) and POSTs through the real middleware stack, so it needs no password and proves a genuine HTTP 403; if no critical proposal is open it runs the same decision function on a scratch copy.
- Containment test 4 makes one real model call on the planted record only when a key is configured (logged as task `containment`), otherwise it uses a simulated compromised-model reply.
- setup_vm.sh generates a random `SECRET_KEY` and `DEMO_PASSWORD` on first install and sets `COOKIE_SECURE=1`; it never overwrites an existing `.env`.
- Caddy hostname defaults to `<public-ip-with-dashes>.sslip.io` (no domain needed); `APP_HOST=` overrides it.
- uvicorn runs with `--proxy-headers --forwarded-allow-ips 127.0.0.1` so rate limits see the real client IP behind Caddy.
- Blank values in `.env` mean "use the default" (`env_ignore_empty`), so a half-filled `.env` cannot crash startup.
