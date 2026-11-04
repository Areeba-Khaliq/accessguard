#!/usr/bin/env python3
"""Token usage (and optional cost) of the last review run, from the llm_calls table.

    .venv/bin/python scripts/estimate_run_cost.py            # last run
    .venv/bin/python scripts/estimate_run_cost.py --run 3    # a specific run

Cost is printed only if INFERENCE_PRICE_PER_1M_INPUT and INFERENCE_PRICE_PER_1M_OUTPUT are set
(copy them from Vultr's pricing page). No price is hardcoded.
"""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import get_settings  # noqa: E402


def _price(name: str) -> float | None:
    raw = os.environ.get(name, "").strip() or getattr(get_settings(), name.lower(), "").strip()
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        print(f"warning: {name}={raw!r} is not a number; ignoring", file=sys.stderr)
        return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", type=int, help="run id (default: latest run)")
    ap.add_argument("--db", help="path to app.db (default: DATA_DIR/app.db)")
    args = ap.parse_args()
    db = Path(args.db) if args.db else get_settings().app_db_path
    if not db.exists():
        print(f"No database at {db}. Start the app and run a review first.")
        return 1
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    run = (conn.execute("SELECT * FROM review_runs WHERE id = ?", (args.run,)).fetchone() if args.run
           else conn.execute("SELECT * FROM review_runs ORDER BY id DESC LIMIT 1").fetchone())
    if run is None:
        print("No review run found.")
        return 1
    findings = conn.execute("SELECT COUNT(*) FROM findings WHERE run_id = ?", (run["id"],)).fetchone()[0]
    rows = conn.execute("SELECT task, status, COUNT(*) AS n, COALESCE(SUM(prompt_tokens),0) AS pt, "
                        "COALESCE(SUM(completion_tokens),0) AS ct, COALESCE(AVG(latency_ms),0) AS lat "
                        "FROM llm_calls WHERE run_id = ? GROUP BY task, status ORDER BY task", (run["id"],)).fetchall()
    calls = sum(r["n"] for r in rows)
    pt = sum(r["pt"] for r in rows)
    ct = sum(r["ct"] for r in rows)
    models = [r[0] for r in conn.execute("SELECT DISTINCT model FROM llm_calls WHERE run_id = ? AND model IS NOT NULL",
                                         (run["id"],))]
    print(f"Run #{run['id']} ({run['status']}), {findings} findings, model(s): {', '.join(models) or 'none'}")
    print(f"  model calls:        {calls}")
    for r in rows:
        print(f"    {r['task']:<16} {r['status']:<9} {r['n']:>4} calls  {r['pt']:>8} in  {r['ct']:>7} out  "
              f"{int(r['lat']):>6} ms avg")
    print(f"  prompt tokens:      {pt}")
    print(f"  completion tokens:  {ct}")
    other = conn.execute("SELECT COUNT(*), COALESCE(SUM(prompt_tokens),0), COALESCE(SUM(completion_tokens),0) "
                         "FROM llm_calls WHERE run_id IS NULL").fetchone()
    if other[0]:
        print(f"  (outside runs: {other[0]} Ask/containment calls, {other[1]} in + {other[2]} out tokens)")
    pin, pout = _price("INFERENCE_PRICE_PER_1M_INPUT"), _price("INFERENCE_PRICE_PER_1M_OUTPUT")
    if pin is not None and pout is not None:
        cost = pt / 1_000_000 * pin + ct / 1_000_000 * pout
        print(f"  estimated cost:     ${cost:.4f}  (at ${pin}/1M input, ${pout}/1M output tokens)")
    else:
        print("  estimated cost:     set INFERENCE_PRICE_PER_1M_INPUT and INFERENCE_PRICE_PER_1M_OUTPUT "
              "(from Vultr's pricing page) to see a dollar figure")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
