# Progress

## Status: all phases P0–P10 done

| Phase | Result |
|---|---|
| P0 Setup | Repo scaffold, config, `.env.example`, LICENSE, docs skeleton, `/health` |
| P1 Data | Two databases (read-only agent connection), deterministic seed: 45 employees, 6 apps, 176 accounts, 13 planted scenarios, `data/ground_truth.json`, one-click reset |
| P2 Detection | Rules R1–R10, precedence, exceptions → accepted risks, scoring, rule → action map. 12 findings = 12 planted risks, **0 false positives**, break-glass suppressed |
| P3 Trust layer | scrypt auth, signed sessions, app-wide CSRF, roles with audited 403s, rate limits, CSP/security headers, executor with 4 preconditions + replay protection, hash-chained audit log with append-only triggers |
| P4 Workflow | Durable engine (atomic claim, derived next steps, 3 attempts, stuck-step reset), startup recovery (`system:worker_resumed`), crash hook, live run page with Recovered banner |
| P5 LLM | Vultr Serverless Inference client (auto model selection), `<untrusted_data>` prompts, strict schemas, canary/URL tripwires, one repair retry, template fallbacks, fingerprint cache, budgets, Ask |
| P6 UI | Dashboard, run, findings (+ accepted risks), hero finding page, approvals (+ bulk), audit (+ verify), printable summary, Ask, JSON API, `/health` |
| P7 Containment | 7 live self-tests, all PASS; permission matrix; architecture diagram |
| P8 Deploy | systemd unit, Caddyfile (sslip.io), idempotent `setup_vm.sh`, `update.sh`, DEPLOY.md with credits/cost section, `estimate_run_cost.py`, `check_llm.py` |
| P9 Docs | README, REQUIREMENTS (traceability), ARCHITECTURE, SECURITY, DEMO_SCRIPT, SUBMISSION, DECISIONS |
| P10 Final QA | Fresh clone → install → `cp .env.example .env` → run → smoke test PASS; 111 tests pass; ruff + shellcheck clean; crash (exit 137) → restart → resumed at `enrich:4`, 12/12 explanations, 0 duplicates |

Stretch: **Ask AccessGuard** is built. **CSV upload** and **CSV export** were not built (first items in the cut order).

## Verification commands

```bash
.venv/bin/pytest
```

```bash
.venv/bin/ruff check .
```

```bash
.venv/bin/python scripts/smoke_test.py --base-url http://127.0.0.1:8000 --password 'AccessGuard-Demo-2026'
```

## Known issues / limitations

- The build environment could not reach `api.vultrinference.com` (network policy), so the live-key path was verified
  only with the real OpenAI SDK against a mocked Vultr HTTP endpoint (`tests/test_llm_guardrails.py::test_vultr_client_against_mock_endpoint`).
  On the VM, run `scripts/check_llm.py` before recording.
- Vultr's live model list was not visible during the build; the auto-selection preference list is a best guess
  (set `VULTR_MODEL` to pin a model).
- In template mode (no key) the Recovered banner shows 0 model calls; with a key it shows explain calls equal to unique findings.
- Single process, SQLite: one VM, one uvicorn worker by design.
- The smoke test approves one real (simulated) fix; press **Reset demo data** afterwards.

## What you need to do manually

1. Set your real git email if you prefer it over `areeba.khlaiq@users.noreply.github.com`:
   `git config user.email "you@example.com"`, then optionally rewrite history with
   `git rebase -r --root --exec 'git commit --amend --reset-author --no-edit'`.
2. Push the repository to GitHub and make it public (the default branch should be `main`, which `setup_vm.sh` deploys; pass `BRANCH=` otherwise).
3. Redeem the $200 Vultr credit (Billing → gift code) and confirm Remaining Credit.
4. Create **one** Cloud Compute VM (Ubuntu 24.04, smallest plan with ≥ 1 GB RAM).
5. Get a Vultr Serverless Inference API key.
6. SSH in and run `sudo bash setup_vm.sh` (see DEPLOY.md), put the key in `/opt/accessguard/.env`, restart, run `scripts/check_llm.py`.
7. Run `scripts/smoke_test.py` against the public URL, then **Reset demo data**.
8. Take the 5 screenshots listed in README.md (save to `docs/screenshots/`) and fill in the live URL.
9. Record the 3-minute video following DEMO_SCRIPT.md.
10. Submit on lablab.ai using SUBMISSION.md (before the deadline); check the credit balance after the first run and after a day.
