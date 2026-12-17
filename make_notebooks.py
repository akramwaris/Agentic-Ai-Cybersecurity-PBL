"""Create a Jupyter notebook for every taskNN_*.py that has none yet (cells are split at '# %%').

Usage:  python make_notebooks.py            (only missing notebooks; the Task 17 dashboard is excluded)
        python make_notebooks.py --force    (rebuild all notebooks from the scripts)
Then run  python execute_notebooks.py  to execute them and save the outputs inside the notebooks.
"""
import re
import sys
from pathlib import Path

import nbformat

ROOT = Path(__file__).resolve().parent


def convert(py: Path) -> nbformat.NotebookNode:
    text = py.read_text(encoding="utf-8")
    parts = re.split(r"(?m)^# %%(.*)$", text)           # [before, header1, body1, header2, body2, ...]
    cells = []
    before = parts[0].strip()
    if before:
        cells.append(nbformat.v4.new_code_cell(before))
    for header, body in zip(parts[1::2], parts[2::2]):
        body = body.strip("\n")
        if header.strip().startswith("[markdown]"):
            md = "\n".join(line[2:] if line.startswith("# ") else line.lstrip("#") for line in body.splitlines())
            cells.append(nbformat.v4.new_markdown_cell(md.strip()))
        else:
            first = f"# {header.strip()}\n" if header.strip() else ""
            if (first + body).strip():
                cells.append(nbformat.v4.new_code_cell(first + body))
    nb = nbformat.v4.new_notebook(cells=cells)
    nb.metadata["kernelspec"] = {"display_name": "Python 3", "language": "python", "name": "python3"}
    return nb


def main() -> None:
    force = "--force" in sys.argv
    for py in sorted(ROOT.glob("task[0-9][0-9]_*.py")):
        if py.name.startswith("task17_"):
            continue                                      # Streamlit app, not a notebook
        out = py.with_suffix(".ipynb")
        if out.exists() and not force:
            continue
        nbformat.write(convert(py), out)
        print("created", out.name)


if __name__ == "__main__":
    main()
