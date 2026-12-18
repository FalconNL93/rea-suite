"""Binary Refinery behind the suite's own interface: one unit over one file, its items listed
or written out. `rea-suite unpack` runs this file with the interpreter of Binary Refinery's own
environment (a uv tool, common/uv-tools.txt), because refinery's packages are not in the
suite's.

  python -I refinery_run.py list <unit> <file>
  python -I refinery_run.py extract <unit> <file> <out> --budget BYTES [pattern ...]

`list` prints a JSON list of {path, size}. `extract` writes each item under <out> and ends with
a line `files N`. Refinery's own `dump` unit is not used: it writes where an item's path says,
and the path comes from the target. Here every path goes through containers.target(), an item
with an unsafe path is skipped and said, and the bytes written are counted against the budget.
The units read the target as data; none runs it.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Started as a file with -I, the suite's own package is not on the path: put there by hand.
if "rea_suite" not in sys.modules:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rea_suite import containers
from rea_suite.text import printable

# The units `rea-suite unpack` routes to: NSIS scripts, Inno Setup, AutoIt, Nuitka onefile.
UNITS = ("xtnsis", "xtinno", "a3x", "xtnuitka")
# The last line when the items are larger than the budget; unpack_tools.py knows it by this text.
OVER_BUDGET = "stopped: more than the budget"


def unit(name: str):
    import refinery

    return getattr(refinery, name)


def listing(name: str, data: bytes) -> list[dict]:
    return [{"path": bytes(chunk).decode("utf-8", "replace"), "size": None} for chunk in data | unit(name)(list=True)]  # fmt: skip


def extract(name: str, data: bytes, out: Path, budget: int, patterns: list[str]) -> int:
    files = written = 0
    for chunk in data | unit(name)(*patterns):
        path = str(chunk.meta["path"]).replace("\\", "/").strip("/")
        try:
            target = containers.target(out, path)
        except ValueError as exc:
            print(f"skipped: {exc}", file=sys.stderr)
            continue
        written += len(chunk)
        if written > budget:
            raise SystemExit(OVER_BUDGET)
        if target.exists():
            print(f"skipped: {printable(path)} is there already", file=sys.stderr)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(chunk)
        files += 1
    return files


def main(argv: list[str] | None = None) -> int:
    top = argparse.ArgumentParser(prog="refinery_run.py", description=__doc__.splitlines()[0])
    top.add_argument("action", choices=("list", "extract"))
    top.add_argument("unit", choices=UNITS)
    top.add_argument("file", type=Path)
    top.add_argument("out", type=Path, nargs="?")
    top.add_argument("--budget", type=int, default=0)
    top.add_argument("patterns", nargs="*")
    args = top.parse_args(argv)
    data = args.file.read_bytes()
    if args.action == "list":
        print(json.dumps(listing(args.unit, data)))
    else:
        print(f"files {extract(args.unit, data, args.out, args.budget, args.patterns)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
