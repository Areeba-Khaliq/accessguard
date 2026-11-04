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
