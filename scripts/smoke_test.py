#!/usr/bin/env python3
"""End-to-end smoke test against a running AccessGuard instance.

    python scripts/smoke_test.py --base-url https://203-0-113-10.sslip.io --password "$DEMO_PASSWORD"

log in → start run → wait for review → open a finding → approve → verify executed → verify audit chain.
Exits non-zero on the first failure. Note: it approves one real (simulated) fix; use "Reset demo data"
on the dashboard afterwards to return to the pristine state.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import time

import httpx

CSRF = re.compile(r'name="csrf_token" value="([^"]+)"')


class SmokeFailure(Exception):
    pass


def step(msg: str) -> None:
    print(f"[smoke] {msg}", flush=True)


def csrf(html: str) -> str:
    m = CSRF.search(html)
    if not m:
        raise SmokeFailure("no CSRF token found in page")
    return m.group(1)


def run(base: str, username: str, password: str, timeout: float) -> None:
    c = httpx.Client(base_url=base.rstrip("/"), follow_redirects=False, timeout=30)
    h = c.get("/health")
    if h.status_code != 200 or not h.json().get("db_ok"):
        raise SmokeFailure(f"/health not OK: {h.status_code} {h.text[:200]}")
    hj = h.json()
    step(f"health OK: version {hj['version']}, worker_alive={hj['worker_alive']}, "
         f"llm configured={hj['llm']['configured']}")

    r = c.post("/login", data={"username": username, "password": password, "csrf_token": csrf(c.get("/login").text),
                               "next": "/"})
    if r.status_code != 303:
        raise SmokeFailure(f"login failed ({r.status_code}); check the username/password")
    step(f"logged in as {username}")

    token = csrf(c.get("/").text)
    r = c.post("/runs", data={"csrf_token": token})
    if r.status_code != 303 or "/runs/" not in r.headers.get("location", ""):
        raise SmokeFailure(f"could not start run: {r.status_code} {r.text[:200]}")
    run_id = int(r.headers["location"].rsplit("/", 1)[1])
    step(f"started review run #{run_id}")

    deadline = time.monotonic() + timeout
    status = ""
    while time.monotonic() < deadline:
        status = c.get(f"/api/runs/{run_id}").json()["run"]["status"]
        if status in ("awaiting_review", "completed", "failed"):
            break
        time.sleep(2)
    if status not in ("awaiting_review", "completed"):
        raise SmokeFailure(f"run #{run_id} did not reach review in {timeout}s (status={status})")
    findings = c.get("/api/findings", params={"run": run_id}).json()
    step(f"run #{run_id} is {status} with {len(findings)} findings")
    if not findings:
        raise SmokeFailure("no findings")

    open_ = [f for f in findings if f["proposal_status"] == "proposed"]
    if not open_:
        raise SmokeFailure("no proposal awaiting decision (reset the demo data and retry)")
    target = next((f for f in open_ if f["rule_id"] == "R1" and f["app_key"] == "aws"), open_[0])
    page = c.get(f"/findings/{target['id']}")
    if page.status_code != 200 or "Approve fix" not in page.text:
        raise SmokeFailure(f"finding page {target['id']} did not render the decision form")
    step(f"opened finding #{target['id']}: {target['title']}")

    r = c.post(f"/findings/{target['id']}/decision", data={"csrf_token": csrf(page.text), "decision": "approve",
                                                            "note": "smoke test"})
    if r.status_code != 303:
        raise SmokeFailure(f"approval failed: {r.status_code} {r.text[:300]}")
    step("approved the proposed fix")

    deadline = time.monotonic() + 60
    pstatus = ""
    while time.monotonic() < deadline:
        pstatus = c.get(f"/api/findings/{target['id']}").json()["proposal"]["status"]
        if pstatus in ("executed", "failed", "blocked"):
            break
        time.sleep(1)
    if pstatus != "executed":
        raise SmokeFailure(f"proposal not executed (status={pstatus})")
    step("executor applied the (simulated) change")

    v = c.get("/api/audit/verify").json()
    if not v["ok"]:
        raise SmokeFailure(f"audit chain broken: {v}")
    step(f"audit chain verified: {v['count']} entries")
    print("[smoke] PASS")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", default=os.environ.get("SMOKE_BASE_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--username", default="admin")
    ap.add_argument("--password", default=os.environ.get("DEMO_PASSWORD") or "AccessGuard-Demo-2026")
    ap.add_argument("--timeout", type=float, default=300, help="seconds to wait for the run")
    args = ap.parse_args()
    try:
        run(args.base_url, args.username, args.password, args.timeout)
    except SmokeFailure as exc:
        print(f"[smoke] FAIL: {exc}", file=sys.stderr)
        return 1
    except httpx.HTTPError as exc:
        print(f"[smoke] FAIL: HTTP error {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
