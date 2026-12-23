#!/usr/bin/env python3
"""Checks that a change to a version branch of this fork must pass before it lands.

They are the core of upstream's CI: the lints of the pre-commit hook, then the
workspace build, clippy and the full test suite, all through the flake, so that
unchanged derivations come from the Nix store. Needs only Nix and Python.
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NIX = ("nix", "--extra-experimental-features", "nix-command flakes")
# The last lines of a failed build's log are printed; the whole log is too long.
BUILD = (*NIX, "build", "--no-link", "--log-lines", "300")
LINT = (*NIX, "develop", "--ignore-environment", ".#lint", "--command")

STEPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("lint rules", (*LINT, "ast-grep", "test", "--config", "sgconfig.yml")),
    ("lint", (*LINT, "./misc/git-hooks/pre-commit")),
    ("build", (*BUILD, ".#ci.workspaceBuild")),
    ("clippy", (*BUILD, ".#ci.workspaceClippy")),
    ("tests", (*BUILD, ".#ci.ciTestAll")),
)


def main() -> int:
    for name, cmd in STEPS:
        print(f"==> {name}: {' '.join(cmd)}", flush=True)
        start = time.monotonic()
        code = subprocess.run(cmd, cwd=ROOT).returncode
        took = f"{time.monotonic() - start:.0f}s"
        if code != 0:
            print(f"[FAIL] {name} (exit {code}, {took})", flush=True)
            return 1
        print(f"[PASS] {name} ({took})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
