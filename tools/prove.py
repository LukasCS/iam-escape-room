"""Measures again every number the README states, by running the whole room once.

    python tools/prove.py

It runs tools/see_it_run.py with --record into a temporary file and prints:
the number of checks passed, how many levels were escaped before the fix and stopped
after it, how many scanner findings there were before and after, and how long the two
terraform applies took. Exit code 0 means every check passed.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "run.json"
        t0 = time.monotonic()
        proc = subprocess.run([sys.executable, str(ROOT / "tools" / "see_it_run.py"), "--record", str(out)])
        total = time.monotonic() - t0
        if not out.exists():
            print("the run did not finish; see the output above")
            return 1
        run = json.loads(out.read_text(encoding="utf-8"))
    steps = run["steps"]
    passed = sum(s["ok"] for s in steps)
    escaped = sum(1 for s in steps if s["check"].startswith("exploit") and "escapes" in s["check"] and s["ok"])
    stopped = sum(1 for s in steps if s["check"].startswith("exploit") and "stopped" in s["check"] and s["ok"])
    applies = [s["detail"].split(",")[0] for s in steps if s["check"].startswith("terraform") and s["detail"]]
    print()
    print(f"checks passed:            {passed} of {len(steps)}")
    print(f"levels escaped (broken):  {escaped} of 6")
    print(f"levels stopped (fixed):   {stopped} of 6")
    print(f"scanner findings before:  {len(run['scan_before'])}")
    print(f"scanner findings after:   {len(run['scan_after_fix'])}")
    print(f"terraform apply broken:   {applies[0] if applies else 'n/a'}")
    print(f"terraform apply fixed:    {applies[1] if len(applies) > 1 else 'n/a'}")
    print(f"whole run:                {total:.1f} s")
    print(f"versions:                 {run['versions']}")
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
