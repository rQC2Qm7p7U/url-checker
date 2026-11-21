#!/usr/bin/env python3
"""
Ежедневная сверка финансовых организаций из backend/brands.json с официальными открытыми реестрами:
- FDIC BankFind Suite API (США, без ключа)
- GLEIF LEI API (глобально, CC0, без ключа)
- MISP Warninglists bank-website (только как кандидаты на ручное ревью)

Примеры:
  python3 scripts/sync_brands.py                          # безопасный dry-run отчёт
  python3 scripts/sync_brands.py --apply --report out.md  # авто-снятие доверия при отзыве лицензии + отчёт
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.brand_registry_sync import format_sync_report_markdown, run_brand_registry_sync


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync backend/brands.json against official financial registries.")
    parser.add_argument(
        "--brands",
        type=Path,
        default=ROOT_DIR / "backend" / "brands.json",
        help="Path to brands.json (default: backend/brands.json)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply automatic trust revocations to brands.json (new domains are never auto-trusted).",
    )
    parser.add_argument(
        "--skip-misp",
        action="store_true",
        help="Skip fetching candidate bank domains from MISP bank-website warninglist.",
    )
    parser.add_argument(
        "--max-candidates",
        type=int,
        default=25,
        help="Maximum number of candidate domains to include in the review report (default: 25).",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Optional path to write Markdown report.",
    )
    args = parser.parse_args()

    report = run_brand_registry_sync(
        args.brands,
        apply_changes=args.apply,
        include_misp_candidates=not args.skip_misp,
        max_candidates=max(1, args.max_candidates),
    )
    md = format_sync_report_markdown(report)
    print(md)

    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(md, encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
