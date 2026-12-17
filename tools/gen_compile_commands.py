#!/usr/bin/env python3
"""Build compile_commands.json from a make dry run.

Run through `make compile-commands`: the dry run prints the exact command
lines of both targets, so the database carries the real flags per file
(including -DGORGONA_SERVER / -DGORGONA_CLIENT and the version from tags).
common/*.c appear in both binaries; the first entry wins.
"""

import json
import os
import shlex
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    try:
        dry = subprocess.run(
            ["make", "-Bn", "gorgonad", "gorgona"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f"make dry run failed: {exc}")

    entries = {}
    for line in dry.splitlines():
        if not line.startswith("gcc") and not line.startswith("cc"):
            continue
        args = shlex.split(line)
        if "-c" not in args:
            continue
        src = args[args.index("-c") + 1]
        if not src.endswith(".c"):
            continue
        path = os.path.join(ROOT, src)
        entries.setdefault(path, args)

    if not entries:
        sys.exit("no compile commands parsed from the make dry run")

    db = [{"directory": ROOT, "file": path, "arguments": args}
          for path, args in sorted(entries.items())]
    out = os.path.join(ROOT, "compile_commands.json")
    try:
        with open(out, "w") as fh:
            json.dump(db, fh, indent=1)
            fh.write("\n")
    except OSError as exc:
        sys.exit(f"cannot write {out}: {exc}")
    print(f">> {out}: {len(db)} entries")


if __name__ == "__main__":
    main()
