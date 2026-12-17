"""Execute the task notebooks in order and save their outputs inside the notebooks (executed notebooks are a submission requirement).

Usage (virtual environment active, project folder):
    python execute_notebooks.py                  all notebooks
    python execute_notebooks.py --from 5 --to 8  only tasks 05 to 08
    python execute_notebooks.py --keep-going     continue after a failure
If the kernel is not found, run once:  python -m ipykernel install --user --name python3
"""
import argparse
import sys
import time
from pathlib import Path

import nbformat
from nbclient import NotebookClient

ROOT = Path(__file__).resolve().parent


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="start", type=int, default=1)
    ap.add_argument("--to", dest="end", type=int, default=99)
    ap.add_argument("--keep-going", action="store_true")
    a = ap.parse_args()
    failed = []
    for path in sorted(ROOT.glob("task[0-9][0-9]_*.ipynb")):
        n = int(path.name[4:6])
        if not (a.start <= n <= a.end):
            continue
        t0 = time.time()
        print(f"[{n:02d}] {path.name} ...", end=" ", flush=True)
        nb = nbformat.read(path, as_version=4)
        # Notebooks have no __file__. Scripts that start themselves as a subprocess (Task 13's MCP server) need it.
        code = "\n".join(c.source for c in nb.cells if c.cell_type == "code")
        if "__file__" in code and "__file__ =" not in code and "in globals()" not in code:
            nb.cells.insert(0, nbformat.v4.new_code_cell(
                "# notebook support: some tasks start the .py file as a subprocess and need __file__\n"
                f"from pathlib import Path\n__file__ = str(Path.cwd() / '{path.stem}.py')"))
        try:
            NotebookClient(nb, timeout=900, kernel_name="python3", resources={"metadata": {"path": str(ROOT)}}).execute()
            nbformat.write(nb, path)
            n_out = sum(1 for c in nb.cells if c.cell_type == "code" and c.get("outputs"))
            print(f"ok ({time.time() - t0:.0f}s, {n_out} cells with output)")
        except Exception as e:                            # save what ran, report the error
            nbformat.write(nb, path)
            failed.append(path.name)
            print(f"FAILED ({time.time() - t0:.0f}s): {str(e)[-600:]}")
            if not a.keep_going:
                break
    print("\nFailed notebooks:", failed or "none")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
