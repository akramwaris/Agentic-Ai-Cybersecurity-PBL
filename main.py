"""Run the whole project in order (Tasks 01-16, 18, 19) from the project folder.

Usage (virtual environment active):
    python main.py                 run everything in order
    python main.py --from 5        start at task 05
    python main.py --only 3 7      run only tasks 03 and 07
    python main.py --keep-going    do not stop when a task fails
    python main.py --dashboard     start the Streamlit dashboard (Task 17) after the tasks
Each task writes its tables to outputs/taskNN/, charts to figures/taskNN/ and a log to logs/run_all.log.
Task 17 is the dashboard: start it with  streamlit run task17_dashboard.py
"""
import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOG = ROOT / "logs" / "run_all.log"


def task_number(path: Path) -> int:
    return int(path.name[4:6])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--from", dest="start", type=int, default=1)
    ap.add_argument("--only", type=int, nargs="*")
    ap.add_argument("--keep-going", action="store_true")
    ap.add_argument("--dashboard", action="store_true")
    a = ap.parse_args()

    scripts = [p for p in sorted(ROOT.glob("task[0-9][0-9]_*.py")) if task_number(p) != 17]
    scripts = [p for p in scripts if (task_number(p) in a.only if a.only else task_number(p) >= a.start)]
    LOG.parent.mkdir(exist_ok=True)
    env = dict(os.environ, MPLBACKEND="Agg", PYTHONIOENCODING="utf-8")
    failed = []
    with LOG.open("a", encoding="utf-8") as log:
        for p in scripts:
            t0 = time.time()
            print(f"[{task_number(p):02d}] {p.name} ...", end=" ", flush=True)
            r = subprocess.run([sys.executable, str(p)], cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
            dt = time.time() - t0
            ok = r.returncode == 0
            print(f"{'ok' if ok else 'FAILED'} ({dt:.0f}s)")
            log.write(f"===== {p.name} exit={r.returncode} {dt:.0f}s =====\n{r.stdout[-3000:]}\n{r.stderr[-3000:]}\n")
            if not ok:
                failed.append(p.name)
                print(r.stderr[-1500:])
                if not a.keep_going:
                    break
    print("\nFailed tasks:", failed or "none")
    if a.dashboard and not failed:
        subprocess.run([sys.executable, "-m", "streamlit", "run", str(ROOT / "task17_dashboard.py")], cwd=ROOT)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
