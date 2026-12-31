#!/usr/bin/env python3
"""Checks that a change to a version branch of this fork must pass before it lands.

They are the core of upstream's CI: the lints of the pre-commit hook, then the
workspace build, clippy and the full test suite, all through the flake, so that
unchanged derivations come from the Nix store. Needs only Nix and Python.

The output of a build goes to a file. When a build fails, the end of what the failing
test printed is shown, or else the end of the build's output. If ROBO_CI_KEEP names a
file, the whole output is left there as .xz, with the logs of the test's servers.
"""

from __future__ import annotations

import lzma
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NIX = ("nix", "--extra-experimental-features", "nix-command flakes")
# Nix shows only the last 25 lines of a failed build, and lets only trusted users ask for
# more (--log-lines) or read the log later, so take the logs while it builds.
BUILD = (*NIX, "build", "--no-link", "--print-build-logs")
LINT = (*NIX, "develop", "--ignore-environment", ".#lint", "--command")

STEPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("lint rules", (*LINT, "ast-grep", "test", "--config", "sgconfig.yml")),
    ("lint", (*LINT, "./misc/git-hooks/pre-commit")),
    ("build", (*BUILD, ".#ci.workspaceBuild")),
    ("clippy", (*BUILD, ".#ci.workspaceClippy")),
    ("tests", (*BUILD, ".#ci.ciTestAll")),
)


# The end of the output is all that is kept of a run: about 32 KB.
SHOWN_BYTES = 24_000
# A larger file is not kept.
MAX_KEPT_BYTES = 8 * 1024 * 1024


def failed_test_output(log: str) -> str | None:
    """What the first failed test printed, from the output of fm-run-test, which has the
    logs of the test's servers after it."""
    start = re.search(r"^(\S+> )## FAILED .*$", log, re.MULTILINE)
    if start is None:
        return None
    # Other derivations can build at the same time: keep to the lines of this one.
    prefix = start[1]
    lines = [start[0].removeprefix(prefix)]
    for line in log[start.end() + 1 :].splitlines():
        if not line.startswith(prefix.rstrip()):
            continue
        line = line.removeprefix(prefix.rstrip()).removeprefix(" ")
        if line.startswith(("## LOG ", "## FAIL END ")):
            break
        lines.append(line)
    return "\n".join(lines).rstrip()


def end_of(text: str, size: int) -> str:
    data = text.encode()
    if len(data) <= size:
        return text
    end = data[-size:].decode(errors="ignore")
    # Start with a whole line, if there is one.
    return "[...]\n" + (end.partition("\n")[2] or end)


def report_failed_build(log: bytes) -> None:
    text = log.decode(errors="replace")
    test_output = failed_test_output(text)
    if test_output is None:
        print(end_of(text, SHOWN_BYTES), flush=True)
    else:
        print(end_of(text, SHOWN_BYTES // 4))
        print("==> what the failed test printed:")
        print(end_of(test_output, SHOWN_BYTES * 3 // 4), flush=True)
    if keep := os.environ.get("ROBO_CI_KEEP"):
        packed = lzma.compress(log)
        if len(packed) <= MAX_KEPT_BYTES:
            Path(keep).write_bytes(packed)
        else:
            print(f"output not kept: {len(packed)} bytes compressed", flush=True)


def run_step(cmd: tuple[str, ...]) -> int:
    if cmd[: len(BUILD)] != BUILD:
        return subprocess.run(cmd, cwd=ROOT).returncode
    with tempfile.TemporaryFile() as output:
        code = subprocess.run(cmd, cwd=ROOT, stdout=output, stderr=subprocess.STDOUT).returncode
        if code != 0:
            output.seek(0)
            report_failed_build(output.read())
    return code


def main() -> int:
    for name, cmd in STEPS:
        print(f"==> {name}: {' '.join(cmd)}", flush=True)
        start = time.monotonic()
        code = run_step(cmd)
        took = f"{time.monotonic() - start:.0f}s"
        if code != 0:
            print(f"[FAIL] {name} (exit {code}, {took})", flush=True)
            return 1
        print(f"[PASS] {name} ({took})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
