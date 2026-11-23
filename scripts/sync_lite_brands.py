#!/usr/bin/env python3
"""Generate and validate chrome_extension/bg/lite_brands.js from backend/brands.json.

Usage:
    python3 -B scripts/sync_lite_brands.py
    python3 -B scripts/sync_lite_brands.py --check
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
BRANDS_JSON_PATH = ROOT_DIR / "backend" / "brands.json"
LITE_BRANDS_JS_PATH = ROOT_DIR / "chrome_extension" / "bg" / "lite_brands.js"


def load_brands_source(source_path: Path = BRANDS_JSON_PATH) -> dict[str, Any]:
    raw = json.loads(source_path.read_text(encoding="utf-8"))
    raw_brands = raw.get("brands") or {}
    brands: dict[str, list[str]] = {}
    for brand, domains in sorted(raw_brands.items()):
        key = str(brand).strip().lower()
        if not key or not isinstance(domains, list):
            continue
        cleaned = sorted({str(d).strip().lower().rstrip(".") for d in domains if str(d).strip()})
        if cleaned:
            brands[key] = cleaned

    raw_hosts = raw.get("exact_trusted_hosts") or []
    exact_trusted_hosts = sorted(
        {str(h).strip().lower().rstrip(".") for h in raw_hosts if str(h).strip()}
    )

    raw_revoked = raw.get("revoked_domains") or {}
    revoked_domains: dict[str, Any] = {}
    if isinstance(raw_revoked, dict):
        for dom, meta in sorted(raw_revoked.items()):
            d = str(dom).strip().lower().rstrip(".")
            if d:
                revoked_domains[d] = meta

    return {
        "brands": brands,
        "exact_trusted_hosts": exact_trusted_hosts,
        "revoked_domains": revoked_domains,
        "generated_from_count": len(brands),
    }


def render_lite_brands_js(source_path: Path = BRANDS_JSON_PATH) -> str:
    payload = load_brands_source(source_path)
    serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return (
        "/* Auto-generated from backend/brands.json by scripts/sync_lite_brands.py. Do not edit manually. */\n"
        "(function (root) {\n"
        '  "use strict";\n\n'
        f"  const LITE_BRANDS = {serialized};\n\n"
        "  root.UrlCheckerLiteBrands = LITE_BRANDS;\n"
        '  if (typeof module !== "undefined" && module.exports) {\n'
        "    module.exports = LITE_BRANDS;\n"
        "  }\n"
        '})(typeof globalThis !== "undefined" ? globalThis : self);\n'
    )


def check_lite_brands(
    source_path: Path = BRANDS_JSON_PATH,
    target_path: Path = LITE_BRANDS_JS_PATH,
) -> tuple[bool, str]:
    if not source_path.is_file():
        return False, f"Missing source file: {source_path}"
    if not target_path.is_file():
        return (
            False,
            f"Missing generated file: {target_path}. Run: python3 -B scripts/sync_lite_brands.py",
        )
    expected = render_lite_brands_js(source_path)
    actual = target_path.read_text(encoding="utf-8")
    if actual != expected:
        return (
            False,
            f"{target_path.name} is out of sync with {source_path.name}. "
            "Run: python3 -B scripts/sync_lite_brands.py",
        )
    return True, "ok"


def sync_lite_brands(
    source_path: Path = BRANDS_JSON_PATH,
    target_path: Path = LITE_BRANDS_JS_PATH,
) -> int:
    rendered = render_lite_brands_js(source_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_text(rendered, encoding="utf-8")
    return len(rendered.encode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Sync backend/brands.json into chrome_extension/bg/lite_brands.js."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify chrome_extension/bg/lite_brands.js is up to date without modifying it.",
    )
    args = parser.parse_args()

    if args.check:
        ok, msg = check_lite_brands()
        if not ok:
            print(f"[!] {msg}", file=sys.stderr)
            return 1
        data = load_brands_source()
        print(
            f"[OK] lite_brands.js is in sync "
            f"({len(data['brands'])} brands, {len(data['exact_trusted_hosts'])} trusted hosts)."
        )
        return 0

    size_bytes = sync_lite_brands()
    data = load_brands_source()
    print(
        f"[OK] Generated {LITE_BRANDS_JS_PATH.relative_to(ROOT_DIR)} "
        f"({size_bytes / 1024:.1f} KiB, {len(data['brands'])} brands, "
        f"{len(data['exact_trusted_hosts'])} trusted hosts)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
