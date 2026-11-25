#!/usr/bin/env python3
"""
Безопасная синхронизация и проверка базы эталонных фавиконок (backend/favicon_hashes.json)
с автоматическим отсевом HTML Soft-404, проверкой энтропии dHash64 и защитой от межбрендовых коллизий.

Примеры:
  python3 -B scripts/sync_favicons.py --check               # оффлайн-проверка схемы и отсутствия коллизий
  python3 -B scripts/sync_favicons.py --dry-run             # безопасный dry-run (по умолчанию без записи на диск)
  python3 -B scripts/sync_favicons.py --apply               # атомарное сохранение при 0 коллизий
"""

from __future__ import annotations

import argparse
import copy
import datetime
import json
import sys
import urllib.request
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.analyzers.favicon_analyzer import (
    DHASH_MAX_HAMMING_DISTANCE,
    MAX_FAVICON_BYTES,
    FaviconDigest,
    compute_favicon_digest,
    decode_data_image_uri,
    extract_best_favicon_candidate,
    hamming_distance_hex64,
    validate_favicon_hashes_data,
)
from backend.common.atomic_io import atomic_write_json
from backend.common.ssrf_http import build_ssrf_safe_opener
from backend.version import APP_VERSION

_SAFE_FAVICON_OPENER = build_ssrf_safe_opener(
    https_only=True,
    https_error_message="Синхронизация фавиконок допускает только HTTPS-соединения и редиректы.",
)


@dataclass
class FaviconSyncOutcome:
    brand: str
    domain: str
    favicon_url: str = ""
    added_sha256: bool = False
    added_mmh3: bool = False
    added_dhash64: bool = False
    skipped_collision: str = ""
    error: str = ""


@dataclass
class FaviconSyncReport:
    checked_at: str = ""
    applied: bool = False
    outcomes: list[FaviconSyncOutcome] = field(default_factory=list)
    validation_errors: list[str] = field(default_factory=list)


def _decompress_sync_bytes(raw: bytes, content_encoding: str, max_bytes: int) -> bytes:
    enc = (content_encoding or "").lower().strip()
    if not raw or not enc or enc == "identity":
        return raw[:max_bytes]
    if "gzip" in enc:
        try:
            return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, max_bytes)
        except zlib.error:
            return b""
    if "deflate" in enc:
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                return zlib.decompressobj(wbits).decompress(raw, max_bytes)
            except zlib.error:
                continue
        return b""
    return raw[:max_bytes]


def default_http_get_bytes(url: str, *, timeout: float = 6.0, max_bytes: int = MAX_FAVICON_BYTES) -> bytes:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"URLChecker-FaviconSync/{APP_VERSION}",
            "Accept": "image/x-icon,image/png,image/svg+xml,image/*;q=0.9,text/html;q=0.5,*/*;q=0.1",
            "Accept-Encoding": "gzip, deflate, identity",
        },
        method="GET",
    )
    with _SAFE_FAVICON_OPENER.open(req, timeout=timeout) as resp:
        enc = resp.headers.get("Content-Encoding", "")
        raw = resp.read(max_bytes)
        return _decompress_sync_bytes(raw, enc, max_bytes)


def _load_brands_map(brands_path: Path) -> dict[str, set[str]]:
    raw = json.loads(brands_path.read_text(encoding="utf-8"))
    return {
        str(k).strip().lower(): {str(d).strip().lower() for d in v if str(d).strip()}
        for k, v in (raw.get("brands") or {}).items()
        if isinstance(v, list)
    }


def _find_digest_collision(
    brand: str,
    digest: FaviconDigest,
    db_data: dict[str, Any],
) -> str:
    ig = db_data.get("ignored_generic") or {}
    if digest.sha256 in set(ig.get("sha256", [])):
        return f"sha256 matches ignored_generic ({digest.sha256[:16]}...)"
    if digest.mmh3 in set(ig.get("mmh3", [])):
        return f"mmh3 matches ignored_generic ({digest.mmh3})"
    if digest.dhash64 and digest.valid_entropy:
        for ig_dh in ig.get("dhash64", []):
            dist = hamming_distance_hex64(digest.dhash64, ig_dh)
            if dist <= DHASH_MAX_HAMMING_DISTANCE:
                return f"dhash64 within {dist} bits of ignored_generic ({ig_dh})"

    for other_brand, entry in (db_data.get("brands") or {}).items():
        if other_brand == brand or not isinstance(entry, dict):
            continue
        if digest.sha256 in set(entry.get("sha256", [])):
            return f"sha256 collides with brand '{other_brand}'"
        if digest.mmh3 in set(entry.get("mmh3", [])):
            return f"mmh3 ({digest.mmh3}) collides with brand '{other_brand}'"
        if digest.dhash64 and digest.valid_entropy:
            for other_dh in entry.get("dhash64", []):
                dist = hamming_distance_hex64(digest.dhash64, other_dh)
                if dist <= DHASH_MAX_HAMMING_DISTANCE:
                    return f"dhash64 ({digest.dhash64}) within {dist} bits of '{other_brand}' ({other_dh})"
    return ""


def run_favicon_sync(
    *,
    favicon_db_path: Path,
    brands_path: Path,
    apply_changes: bool = False,
    target_brands: Optional[list[str]] = None,
    timeout: float = 6.0,
    http_get_bytes: Callable[..., bytes] = default_http_get_bytes,
) -> FaviconSyncReport:
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    brands_map = _load_brands_map(brands_path)
    raw_db = json.loads(favicon_db_path.read_text(encoding="utf-8"))
    working_db = copy.deepcopy(raw_db)

    initial_errors = validate_favicon_hashes_data(working_db, brands_map)
    if initial_errors:
        return FaviconSyncReport(
            checked_at=now_iso,
            applied=False,
            validation_errors=initial_errors,
        )

    brands_section = working_db.setdefault("brands", {})
    selected_brands = (
        [b.strip().lower() for b in target_brands if b.strip()]
        if target_brands
        else sorted(brands_section.keys())
    )

    outcomes: list[FaviconSyncOutcome] = []
    any_modified = False

    for brand in selected_brands:
        domains = sorted(brands_map.get(brand, set()))
        if not domains:
            outcomes.append(FaviconSyncOutcome(brand=brand, domain="", error="Brand not in brands.json"))
            continue

        primary_domain = domains[0]
        page_url = f"https://{primary_domain}/"
        outcome = FaviconSyncOutcome(brand=brand, domain=primary_domain)

        try:
            icon_bytes: Optional[bytes] = None
            try:
                html_bytes = http_get_bytes(page_url, timeout=timeout, max_bytes=262_144)
                html_text = html_bytes.decode("utf-8", errors="ignore")
                cand = extract_best_favicon_candidate(html_text, page_url)
            except Exception:
                cand = extract_best_favicon_candidate("", page_url)

            if cand is not None:
                outcome.favicon_url = cand.url_or_data[:140]
                if cand.is_data_uri:
                    icon_bytes = decode_data_image_uri(cand.url_or_data)
                else:
                    icon_bytes = http_get_bytes(cand.url_or_data, timeout=timeout, max_bytes=MAX_FAVICON_BYTES)

            digest = compute_favicon_digest(icon_bytes or b"")
            if digest is None:
                outcome.error = "Invalid or non-image response (Soft-404 / empty)"
                outcomes.append(outcome)
                continue

            collision = _find_digest_collision(brand, digest, working_db)
            if collision:
                outcome.skipped_collision = collision
                outcomes.append(outcome)
                continue

            entry = brands_section.setdefault(brand, {"sha256": [], "mmh3": [], "dhash64": []})
            if digest.sha256 not in entry["sha256"]:
                entry["sha256"].append(digest.sha256)
                outcome.added_sha256 = True
                any_modified = True
            if digest.mmh3 not in entry["mmh3"]:
                entry["mmh3"].append(digest.mmh3)
                outcome.added_mmh3 = True
                any_modified = True
            if digest.dhash64 and digest.valid_entropy:
                if all(
                    hamming_distance_hex64(digest.dhash64, existing_dh) > 0
                    for existing_dh in entry["dhash64"]
                ):
                    entry["dhash64"].append(digest.dhash64)
                    outcome.added_dhash64 = True
                    any_modified = True

            outcomes.append(outcome)
        except Exception as exc:
            outcome.error = str(exc)[:160]
            outcomes.append(outcome)

    final_errors = validate_favicon_hashes_data(working_db, brands_map)
    applied = False
    if apply_changes and any_modified and not final_errors:
        working_db["updated_at"] = now_iso
        atomic_write_json(favicon_db_path, working_db, mode=0o644)
        applied = True

    return FaviconSyncReport(
        checked_at=now_iso,
        applied=applied,
        outcomes=outcomes,
        validation_errors=final_errors,
    )


def format_favicon_sync_markdown(report: FaviconSyncReport) -> str:
    mode_str = "APPLIED" if report.applied else "DRY-RUN"
    lines = [
        f"# Favicon Hash Sync Report ({mode_str})",
        f"- Checked at: `{report.checked_at}`",
        f"- Validation errors: `{len(report.validation_errors)}`",
    ]
    if report.validation_errors:
        lines.append("\n## Validation Errors")
        for err in report.validation_errors:
            lines.append(f"- [FAIL] {err}")

    if report.outcomes:
        lines.append("\n## Brand Outcomes")
        for item in report.outcomes:
            if item.skipped_collision:
                lines.append(f"- `{item.brand}` ({item.domain}): SKIPPED COLLISION — {item.skipped_collision}")
            elif item.error:
                lines.append(f"- `{item.brand}` ({item.domain}): ERROR — {item.error}")
            else:
                flags = []
                if item.added_sha256:
                    flags.append("+sha256")
                if item.added_mmh3:
                    flags.append("+mmh3")
                if item.added_dhash64:
                    flags.append("+dhash64")
                delta = ", ".join(flags) if flags else "up-to-date"
                lines.append(f"- `{item.brand}` ({item.domain}): OK ({delta})")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate or sync backend/favicon_hashes.json safely.")
    parser.add_argument(
        "--db",
        type=Path,
        default=ROOT_DIR / "backend" / "favicon_hashes.json",
        help="Path to favicon_hashes.json",
    )
    parser.add_argument(
        "--brands-file",
        type=Path,
        default=ROOT_DIR / "backend" / "brands.json",
        help="Path to brands.json",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Offline schema, brand membership, and inter-brand collision check only.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Fetch and check candidate hashes without modifying favicon_hashes.json (default).",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Atomically write updated hashes to favicon_hashes.json if 0 collisions.",
    )
    parser.add_argument(
        "--brand",
        action="append",
        default=None,
        help="Specific brand key(s) to sync (can be repeated).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=6.0,
        help="Per-request HTTPS timeout in seconds (default: 6.0).",
    )
    args = parser.parse_args()

    if args.check:
        brands_map = _load_brands_map(args.brands_file)
        raw_db = json.loads(args.db.read_text(encoding="utf-8"))
        errors = validate_favicon_hashes_data(raw_db, brands_map)
        if errors:
            for err in errors:
                print(f"[FAIL] {err}", file=sys.stderr)
            return 1
        print(f"[OK] {args.db.name} schema valid ({len(raw_db.get('brands', {}))} brands, 0 collisions).")
        return 0

    apply_mode = bool(args.apply and not args.dry_run)
    report = run_favicon_sync(
        favicon_db_path=args.db,
        brands_path=args.brands_file,
        apply_changes=apply_mode,
        target_brands=args.brand,
        timeout=args.timeout,
    )
    print(format_favicon_sync_markdown(report), end="")
    return 1 if report.validation_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
