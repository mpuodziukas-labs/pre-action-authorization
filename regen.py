"""Rewrites the README block under 'python3 evaluate.py printed:' from the live evaluate.py output. Idempotent."""
import pathlib
import re

import evaluate

readme = pathlib.Path(__file__).resolve().parent / "README.md"
table, failed = evaluate.run()
if failed:
    raise SystemExit("regen: evaluate.py has failed cases, README left unchanged")
text = readme.read_text()
pat = r"(`python3 evaluate\.py` printed:\n\n```text\n)\| bypass class \|.*?(\n```)"
new, n = re.subn(pat, lambda m: m.group(1) + table + m.group(2), text, count=1, flags=re.S)
if n != 1:
    raise SystemExit("regen: results block not found in README.md")
readme.write_text(new)
