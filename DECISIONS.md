# Decisions

One line per decision made without asking.

- Git email: the global git email on the build machine was an AI-tool noreply address, which would violate the authorship rule, so the repo uses `areeba.khlaiq@users.noreply.github.com` (replace with your real GitHub email).
- HTMX 1.9.12 is vendored from the npm registry tarball into `app/static/htmx.min.js` (CDNs were not reachable from the build machine; nothing is loaded from a CDN at runtime).
- Database access uses stdlib `sqlite3` with hand-written DDL in `app/models.py` instead of SQLModel: we need read-only URI connections, triggers and `BEGIN IMMEDIATE` control that are simpler without an ORM.
- Python 3.13 on the build machine; code targets 3.11+ (ruff `target-version = py311`).
