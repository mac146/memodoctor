"""Save a real memdoctor report as an SVG image for the README.

    python demo/seed.py redis://localhost:6390/0 --yes-flush
    python demo/screenshot.py redis://localhost:6390/0 docs/demo.svg
"""
import sys

from rich.console import Console

from memdoctor.cli import render
from memdoctor.scan import scan

url, out = sys.argv[1], sys.argv[2]
if url.startswith(("postgres://", "postgresql://")):
    from memdoctor.pg import scan_pg as scan  # noqa: F811

console = Console(record=True, width=110, force_terminal=True)
render(scan(url), console)
console.save_svg(out, title="memdoctor scan")
print(f"saved {out}")
