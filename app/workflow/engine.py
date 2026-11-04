"""Durable, resumable review-run engine.

State lives entirely in ``app.db``: ``review_runs`` (the state machine) and ``run_steps`` (one row per
unit of work, UNIQUE(run_id, step_name, item_key)). The worker claims a pending step with a conditional
UPDATE, runs it, marks it done, then ``advance`` derives the next steps from what is already done. Because
the next steps are always *derived from persisted state*, a crash at any point resumes exactly where it
stopped, and idempotent steps guarantee nothing (findings, proposals, model calls) is duplicated.

Run states: pending → running → awaiting_review → completed (or failed after 3 attempts on a step).
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from app import audit
from app.agent.llm import LLMClient, get_llm
from app.config import Settings, get_settings
from app.db import STATE_LOCK, app_db, get_setting, open_app, set_setting, tx, utcnow
from app.workflow.steps import STEPS, StepContext

log = logging.getLogger("accessguard.worker")

MAX_ATTEMPTS = 3
STUCK_AFTER_SECONDS = 30
IDLE_POLL_SECONDS = 2.0
CRASH_SETTING = "crash_after_enrich"
WAKE = threading.Event()


class SimulatedCrash(BaseException):
    """Raised instead of ``os._exit`` in tests to kill the worker mid-run."""


def step_label(name: str, item: str) -> str:
    return f"{name}:{item}" if item else name


def start_run(created_by: str, settings: Settings | None = None) -> int:
    """Create a review run (or return the one already in flight) and wake the worker."""
    s = settings or get_settings()
    with app_db(s) as conn:
        with tx(conn):
            active = conn.execute("SELECT id FROM review_runs WHERE status IN ('pending','running') "
                                  "ORDER BY id DESC LIMIT 1").fetchone()
            if active:
                return active["id"]
            since = (datetime.now(UTC) - timedelta(hours=1)).replace(microsecond=0).isoformat()
            recent = conn.execute("SELECT COUNT(*) FROM review_runs WHERE created_at >= ?", (since,)).fetchone()[0]
            llm_allowed = recent < s.max_runs_per_hour
            run_id = conn.execute(
                "INSERT INTO review_runs(status, created_by, created_at, llm_allowed) VALUES ('pending', ?, ?, ?)",
                (created_by, utcnow(), int(llm_allowed))).lastrowid
            conn.execute("INSERT INTO run_steps(run_id, step_name, item_key, status) VALUES (?, 'snapshot', '', "
                         "'pending')", (run_id,))
            audit.append(conn, created_by, "human", "run_started", "run", run_id,
                         {"llm_mode": "vultr_inference" if s.llm_configured else "templates_only",
                          "llm_allowed": llm_allowed})
            if not llm_allowed and s.llm_configured:
                audit.append(conn, "system", "system", "llm_budget_exhausted", "run", run_id,
                             {"reason": f"MAX_RUNS_PER_HOUR={s.max_runs_per_hour} reached; templates used"})
    WAKE.set()
    return run_id


def queue_execution(conn: sqlite3.Connection, run_id: int, proposal_id: int) -> None:
    """Enqueue ``execute:{proposal_id}`` (idempotent) after a human approval."""
    conn.execute("INSERT OR IGNORE INTO run_steps(run_id, step_name, item_key, status) VALUES (?, 'execute', ?, "
                 "'pending')", (run_id, str(proposal_id)))
    WAKE.set()


def _ensure(conn: sqlite3.Connection, run_id: int, name: str, item: str = "") -> None:
    conn.execute("INSERT OR IGNORE INTO run_steps(run_id, step_name, item_key, status) VALUES (?, ?, ?, 'pending')",
                 (run_id, name, item))


def advance(conn: sqlite3.Connection, run_id: int) -> str:
    """Derive the next steps and run status from persisted state. Safe to call any number of times."""
    with tx(conn):
        run = conn.execute("SELECT * FROM review_runs WHERE id = ?", (run_id,)).fetchone()
        if run is None or run["status"] in ("completed", "failed"):
            return run["status"] if run else "missing"
        steps = {(r["step_name"], r["item_key"]): r["status"]
                 for r in conn.execute("SELECT step_name, item_key, status FROM run_steps WHERE run_id = ?", (run_id,))}
        failed = [k for k, v in steps.items() if v == "failed"]
        if failed:
            conn.execute("UPDATE review_runs SET status = 'failed', finished_at = ? WHERE id = ?", (utcnow(), run_id))
            audit.append(conn, "system", "system", "run_failed", "run", run_id,
                         {"failed_steps": [step_label(*k) for k in failed]})
            return "failed"
        if ("snapshot", "") not in steps:
            _ensure(conn, run_id, "snapshot")
        if steps.get(("snapshot", "")) == "done":
            _ensure(conn, run_id, "detect")
        if steps.get(("detect", "")) == "done":
            fids = [str(r["id"]) for r in conn.execute("SELECT id FROM findings WHERE run_id = ? ORDER BY score DESC, "
                                                       "id", (run_id,))]
            for fid in fids:
                _ensure(conn, run_id, "enrich", fid)
            for fid in fids:
                if steps.get(("enrich", fid)) == "done":
                    _ensure(conn, run_id, "propose", fid)
            if all(steps.get(("propose", fid)) == "done" for fid in fids):
                _ensure(conn, run_id, "summarize")
        status = run["status"]
        if steps.get(("summarize", "")) == "done" and status in ("pending", "running"):
            conn.execute("UPDATE review_runs SET status = 'awaiting_review' WHERE id = ?", (run_id,))
            n = conn.execute("SELECT COUNT(*) FROM proposals p JOIN findings f ON f.id = p.finding_id "
                             "WHERE f.run_id = ?", (run_id,)).fetchone()[0]
            audit.append(conn, "system", "system", "run_awaiting_review", "run", run_id, {"proposals": n})
            status = "awaiting_review"
        if status == "awaiting_review":
            open_proposals = conn.execute(
                "SELECT COUNT(*) FROM proposals p JOIN findings f ON f.id = p.finding_id WHERE f.run_id = ? "
                "AND p.status IN ('proposed','approved')", (run_id,)).fetchone()[0]
            open_steps = conn.execute("SELECT COUNT(*) FROM run_steps WHERE run_id = ? AND status IN "
                                      "('pending','in_progress')", (run_id,)).fetchone()[0]
            if open_proposals == 0 and open_steps == 0:
                conn.execute("UPDATE review_runs SET status = 'completed', finished_at = ? WHERE id = ?",
                             (utcnow(), run_id))
                audit.append(conn, "system", "system", "run_completed", "run", run_id, {})
                status = "completed"
        return status


class Engine:
    """Claims and runs steps. Used by the background ``Worker`` and directly by tests."""

    def __init__(self, settings: Settings | None = None, llm_resolver: Callable[[Settings], LLMClient | None] = get_llm,
                 exit_fn: Callable[[int], Any] = os._exit):
        self.settings = settings or get_settings()
        self.llm_resolver = llm_resolver
        self.exit_fn = exit_fn

    # ----------------------------------------------------------------- recovery
    def recover(self) -> list[dict[str, Any]]:
        """On process start: reset steps a dead worker left in progress and resume unfinished runs."""
        resumed = []
        conn = open_app(self.settings)
        try:
            with tx(conn):
                stuck = [dict(r) for r in conn.execute("SELECT * FROM run_steps WHERE status = 'in_progress'")]
                for st in stuck:
                    new = "failed" if st["attempts"] >= MAX_ATTEMPTS else "pending"
                    conn.execute("UPDATE run_steps SET status = ?, error = COALESCE(error, ?) WHERE id = ?",
                                 (new, "worker died while step was in progress", st["id"]))
            runs = [dict(r) for r in conn.execute(
                "SELECT * FROM review_runs WHERE status IN ('pending','running','awaiting_review') ORDER BY id")]
            for run in runs:
                done = conn.execute("SELECT COUNT(*) FROM run_steps WHERE run_id = ? AND status = 'done'",
                                    (run["id"],)).fetchone()[0]
                advance(conn, run["id"])
                nxt = conn.execute("SELECT step_name, item_key FROM run_steps WHERE run_id = ? AND status = 'pending'"
                                   " ORDER BY id LIMIT 1", (run["id"],)).fetchone()
                if nxt is None or done == 0:
                    continue
                info = {
                    "run_id": run["id"],
                    "resumed_at_step": step_label(nxt["step_name"], nxt["item_key"]),
                    "steps_done_before_restart": done,
                    "steps_reset": [step_label(s["step_name"], s["item_key"]) for s in stuck
                                    if s["run_id"] == run["id"]],
                    "llm_calls_before_restart": conn.execute(
                        "SELECT COUNT(*) FROM llm_calls WHERE run_id = ?", (run["id"],)).fetchone()[0],
                    "pid": os.getpid(),
                }
                audit.append(conn, "system", "system", "worker_resumed", "run", run["id"], info)
                resumed.append(info)
                log.warning("resumed run %s at %s (%s steps already done)", run["id"], info["resumed_at_step"], done)
        finally:
            conn.close()
        if resumed:
            WAKE.set()
        return resumed

    def reset_stuck(self, conn: sqlite3.Connection) -> int:
        """Return steps stuck in progress for >30 s to pending (or failed after 3 attempts)."""
        cutoff = (datetime.now(UTC) - timedelta(seconds=STUCK_AFTER_SECONDS)).replace(microsecond=0).isoformat()
        with tx(conn):
            rows = conn.execute("SELECT id, attempts FROM run_steps WHERE status = 'in_progress' AND started_at < ?",
                                (cutoff,)).fetchall()
            for r in rows:
                conn.execute("UPDATE run_steps SET status = ?, error = ? WHERE id = ?",
                             ("failed" if r["attempts"] >= MAX_ATTEMPTS else "pending", "step timed out", r["id"]))
        return len(rows)

    # ----------------------------------------------------------------- execution
    def claim(self, conn: sqlite3.Connection) -> dict[str, Any] | None:
        """Atomically claim the oldest pending step of an active run."""
        with tx(conn):
            row = conn.execute(
                "SELECT s.* FROM run_steps s JOIN review_runs r ON r.id = s.run_id WHERE s.status = 'pending' "
                "AND r.status NOT IN ('completed','failed') ORDER BY s.id LIMIT 1").fetchone()
            if row is None:
                return None
            cur = conn.execute("UPDATE run_steps SET status = 'in_progress', attempts = attempts + 1, started_at = ? "
                               "WHERE id = ? AND status = 'pending'", (utcnow(), row["id"]))
            if cur.rowcount != 1:
                return None
            conn.execute("UPDATE review_runs SET status = 'running' WHERE id = ? AND status = 'pending'",
                         (row["run_id"],))
            claimed = dict(row)
            claimed["attempts"] += 1
            return claimed

    def tick(self) -> bool:
        """Run at most one step. Returns True if a step was processed."""
        conn = open_app(self.settings)
        try:
            self.reset_stuck(conn)
            step = self.claim(conn)
            if step is None:
                return False
            run = dict(conn.execute("SELECT * FROM review_runs WHERE id = ?", (step["run_id"],)).fetchone())
            ctx = StepContext(conn, self.settings, self.llm_resolver(self.settings), run)
            try:
                result = STEPS[step["step_name"]](ctx, step["item_key"])
            except SimulatedCrash:
                raise
            except Exception as exc:  # noqa: BLE001 - recorded on the step and retried
                log.exception("step %s failed", step_label(step["step_name"], step["item_key"]))
                final = step["attempts"] >= MAX_ATTEMPTS
                with tx(conn):
                    conn.execute("UPDATE run_steps SET status = ?, error = ? WHERE id = ?",
                                 ("failed" if final else "pending", f"{type(exc).__name__}: {exc}"[:500], step["id"]))
                    if final:
                        audit.append(conn, "system", "system", "step_failed", "run", step["run_id"],
                                     {"step": step_label(step["step_name"], step["item_key"]),
                                      "error": f"{type(exc).__name__}: {exc}"[:300]})
                advance(conn, step["run_id"])
                return True
            with tx(conn):
                conn.execute("UPDATE run_steps SET status = 'done', result_json = ?, finished_at = ?, error = NULL "
                             "WHERE id = ?", (json.dumps(result, default=str), utcnow(), step["id"]))
            advance(conn, step["run_id"])
            if step["step_name"] == "enrich":
                self._maybe_crash(conn, step["run_id"])
            return True
        finally:
            conn.close()

    def _maybe_crash(self, conn: sqlite3.Connection, run_id: int) -> None:
        """Demo hook: after the n-th completed enrich step, kill the process (systemd restarts it)."""
        if not self.settings.demo_mode:
            return
        armed = get_setting(conn, CRASH_SETTING)
        if not armed:
            return
        done = conn.execute("SELECT COUNT(*) FROM run_steps WHERE run_id = ? AND step_name = 'enrich' AND "
                            "status = 'done'", (run_id,)).fetchone()[0]
        if done < int(armed):
            return
        with tx(conn):
            set_setting(conn, CRASH_SETTING, None)
            audit.append(conn, "system", "system", "crash_injected", "run", run_id,
                         {"after_enrich_steps": done, "exit_code": 137, "pid": os.getpid()})
        log.warning("demo crash hook: exiting with code 137 after %s enrich steps", done)
        self.exit_fn(137)

    def run_until_idle(self, max_steps: int = 10_000) -> int:
        """Process steps until none are pending (tests and scripts). Returns steps processed."""
        n = 0
        while n < max_steps and self.tick():
            n += 1
        return n


class Worker:
    """Background thread started in the FastAPI lifespan. Single uvicorn worker → single engine."""

    def __init__(self, settings: Settings | None = None):
        self.settings = settings or get_settings()
        self.engine = Engine(self.settings)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_beat = 0.0
        self.resumed: list[dict[str, Any]] = []

    def start(self) -> None:
        with STATE_LOCK:
            self.resumed = self.engine.recover()
        self._thread = threading.Thread(target=self._loop, name="accessguard-worker", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            self.last_beat = time.monotonic()
            did = False
            try:
                with STATE_LOCK:
                    did = self.engine.tick()
            except Exception:  # noqa: BLE001 - keep the worker alive; the step records its own error
                log.exception("worker tick failed")
            if did:
                delay = self.settings.effective_step_delay
                if delay:
                    self._stop.wait(delay)
            else:
                WAKE.wait(IDLE_POLL_SECONDS)
                WAKE.clear()

    @property
    def alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive() and time.monotonic() - self.last_beat < 300)

    def stop(self) -> None:
        self._stop.set()
        WAKE.set()
        if self._thread:
            self._thread.join(timeout=5)
