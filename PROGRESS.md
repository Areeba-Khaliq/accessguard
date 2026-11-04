# Progress

## Done
- P0 Setup: git identity, scaffold, venv, requirements, config, `.env.example`, LICENSE, docs skeleton, `/health`.

- P1 Data: schema for source.db/app.db, read-only + read-write connections, audit chain module, deterministic seed (45 employees, 6 apps, 176 accounts, 13 planted scenarios), ground_truth.json, reset_demo().
- P2 Detection: R1–R10, precedence, exceptions (accepted risks), scoring, deterministic rule→action mapping. 12 findings = 12 planted risks, 0 false positives, break-glass suppressed.
- P3 Trust layer: scrypt auth, signed session cookie, app-wide CSRF dependency, role checks with audited 403s, login rate limit, security headers/CSP, executor with 4 preconditions + replay protection, read-only enforcement tests, audit chain tests.
- P4 Workflow: durable engine (claim via conditional UPDATE, derived next steps, 3 attempts, 30 s stuck reset), startup recovery with `system:worker_resumed`, crash hook `POST /demo/crash-after`, run page + HTMX progress partial + Recovered banner. Verified manually: crash (exit 137) → restart → resumed at enrich:4, 12/12 explanations, 0 duplicates.

## In progress
- P5 LLM

## Next
- P4 Workflow, P5 LLM, P6 UI, P7 Containment, P8 Deploy, P9 Docs, P10 QA

## Known issues
- None yet.

## Manual steps for you
- Replace the git email `areeba.khlaiq@users.noreply.github.com` with your real GitHub email: `git config user.email "you@example.com"` (history can be rewritten with `git rebase -r --root --exec 'git commit --amend --reset-author --no-edit'`).
