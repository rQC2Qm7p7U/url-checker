#!/usr/bin/env python3
"""Unified verification runner for URL Checker (Python unittest + Node extension tests)."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent


def _run_step(label: str, cmd: list[str]) -> int:
    print(f"\n==> {label}")
    print(f"    $ {' '.join(cmd)}")
    proc = subprocess.run(cmd, cwd=str(ROOT_DIR))
    return proc.returncode


def main() -> int:
    py_rc = _run_step(
        "Python test suite (strict ResourceWarning)",
        [
            sys.executable,
            "-B",
            "-W",
            "error::ResourceWarning",
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests",
            "-v",
        ],
    )
    if py_rc != 0:
        return py_rc

    node_bin = shutil.which("node")
    if not node_bin:
        print("\n[!] Node.js not found on PATH; skipping Chrome extension tests.", file=sys.stderr)
        return 1

    js_rc = _run_step(
        "Chrome Extension MV3 test suite (Node)",
        [node_bin, "--test", "tests/test_extension.mjs"],
    )
    if js_rc != 0:
        return js_rc

    print("\n[OK] All verification checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
