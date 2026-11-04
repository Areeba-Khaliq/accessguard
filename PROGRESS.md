# Progress

## Done
- P0 Setup: git identity, scaffold, venv, requirements, config, `.env.example`, LICENSE, docs skeleton, `/health`.

- P1 Data: schema for source.db/app.db, read-only + read-write connections, audit chain module, deterministic seed (45 employees, 6 apps, 176 accounts, 13 planted scenarios), ground_truth.json, reset_demo().
- P2 Detection: R1–R10, precedence, exceptions (accepted risks), scoring, deterministic rule→action mapping. 12 findings = 12 planted risks, 0 false positives, break-glass suppressed.
- P3 Trust layer: scrypt auth, signed session cookie, app-wide CSRF dependency, role checks with audited 403s, login rate limit, security headers/CSP, executor with 4 preconditions + replay protection, read-only enforcement tests, audit chain tests.
- P4 Workflow: durable engine (claim via conditional UPDATE, derived next steps, 3 attempts, 30 s stuck reset), startup recovery with `system:worker_resumed`, crash hook `POST /demo/crash-after`, run page + HTMX progress partial + Recovered banner. Verified manually: crash (exit 137) → restart → resumed at enrich:4, 12/12 explanations, 0 duplicates.
- P5 LLM: Vultr client (OpenAI SDK, timeout 30, max_retries 2, GET /models auto-selection, cached), prompts with <untrusted_data> blocks, strict schemas, canary + URL tripwires, one repair retry for malformed output, template fallbacks, call logging, budgets, Ask. Tested with a fake model and a mocked Vultr HTTP endpoint.
- P6 UI: dashboard (KPIs, time-saved assumption, chain badge, demo controls), run page, findings (filters, sort, accepted-risk tab), hero finding page (evidence, score breakdown, LLM/Template badge, proposal, decision form with disabled-reason, copyable ticket, history), approvals with bulk (non-critical only), audit log (filters, pages, HTMX verify), printable summary, Ask, JSON API, /health. Smoke test passes on a live server; Playwright check at 1280px and 390px: no console/CSP errors, no horizontal overflow.
- P7 Containment: 7 live self-tests (scratch copies for destructive ones, real in-process HTTP 403 for test 7, optional real-model call for test 4), each audited as system:containment_test; permission matrix; inline SVG architecture diagram. Verified 7/7 in the browser.
- P8 Deploy: hardened systemd unit (verified with systemd-analyze apart from the venv path), Caddyfile for sslip.io, idempotent setup_vm.sh, update.sh (bash -n + shellcheck clean), DEPLOY.md (beginner steps, troubleshooting, credits, cost table, checklist), scripts/estimate_run_cost.py, scripts/check_llm.py. Fixed: blank values in .env now fall back to defaults.
- P9 Docs: README (Vultr section, screenshots list, run/test/deploy, limitations, roadmap), ARCHITECTURE (components, flows, state machine, scoring tables), SECURITY (threat model, permission matrix), DEMO_SCRIPT, SUBMISSION, REQUIREMENTS traceability (all referenced tests verified to exist).

## In progress
- P10 Final QA

## Next
- P4 Workflow, P5 LLM, P6 UI, P7 Containment, P8 Deploy, P9 Docs, P10 QA

## Known issues
- The build sandbox could not reach api.vultrinference.com (proxy 403), so the live-key path was verified only against a mocked Vultr endpoint. On the VM run `.venv/bin/python scripts/check_llm.py` to confirm the key and model.

## Manual steps for you
- Replace the git email `areeba.khlaiq@users.noreply.github.com` with your real GitHub email: `git config user.email "you@example.com"` (history can be rewritten with `git rebase -r --root --exec 'git commit --amend --reset-author --no-edit'`).
