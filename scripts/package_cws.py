#!/usr/bin/env python3
"""Chrome Web Store security preflight validator and clean ZIP packager.

Usage:
    python3 -B scripts/package_cws.py
    python3 -B scripts/package_cws.py --check-only
    python3 -B scripts/package_cws.py --output dist/custom.zip
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
EXT_DIR = ROOT_DIR / "chrome_extension"
DEFAULT_DIST_DIR = ROOT_DIR / "dist"

ALLOWED_EXTENSIONS = {".json", ".js", ".html", ".css", ".png", ".svg"}
EXCLUDED_NAMES = {
    ".DS_Store",
    "Thumbs.db",
    "README.md",
    "CHROMEWEBSTORE.md",
    "PRIVACY_POLICY.md",
    "CHANGELOG.md",
    "package.json",
    "package-lock.json",
    "tsconfig.json",
}
EXCLUDED_SUFFIXES = {".map", ".sh", ".py", ".pyc", ".log", ".bak", ".tmp", ".zip"}

FORBIDDEN_JS_PATTERNS = [
    (re.compile(r"\beval\s*\("), "eval() is prohibited in MV3 extension code"),
    (re.compile(r"\bnew\s+Function\s*\("), "new Function() is prohibited in MV3 extension code"),
    (re.compile(r"\.innerHTML\s*="), "innerHTML assignment is disallowed (XSS risk)"),
    (re.compile(r"\.insertAdjacentHTML\s*\("), "insertAdjacentHTML() is disallowed (XSS risk)"),
    (re.compile(r"\bdocument\.write\s*\("), "document.write() is disallowed"),
    (re.compile(r"\bchrome\.storage\.sync\b"), "chrome.storage.sync transmits data off-device (undisclosed)"),
]

FORBIDDEN_HTML_PATTERNS = [
    (re.compile(r"<script(?![^>]*\bsrc=)[^>]*>", re.IGNORECASE), "Inline <script> block found"),
    (re.compile(r"<style\b[^>]*>", re.IGNORECASE), "Inline <style> block found (breaks style-src 'self')"),
    (re.compile(r"\sstyle\s*=", re.IGNORECASE), "Inline style= attribute found"),
    (re.compile(r"\son[a-z]+\s*=", re.IGNORECASE), "Inline event handler (on*=) found"),
]

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def read_png_dimensions(png_path: Path) -> tuple[int, int]:
    data = png_path.read_bytes()
    if len(data) < 24 or data[:8] != PNG_SIGNATURE or data[12:16] != b"IHDR":
        raise ValueError(f"{png_path.name} is not a valid PNG file")
    width, height = struct.unpack(">II", data[16:24])
    return width, height


def collect_extension_files(ext_dir: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(ext_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ext_dir)
        if any(part.startswith(".") for part in rel.parts):
            continue
        if path.name in EXCLUDED_NAMES or path.suffix.lower() in EXCLUDED_SUFFIXES:
            continue
        files.append(path)
    return files


def validate_extension(ext_dir: Path = EXT_DIR) -> tuple[dict, list[str]]:
    errors: list[str] = []
    manifest_path = ext_dir / "manifest.json"
    if not manifest_path.is_file():
        return {}, [f"Missing manifest.json in {ext_dir}"]

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return {}, [f"Invalid JSON in manifest.json: {exc}"]

    if manifest.get("manifest_version") != 3:
        errors.append("manifest_version must be 3")

    name = str(manifest.get("name", ""))
    if not name:
        errors.append("manifest.name is required")
    elif len(name) > 75:
        errors.append(f"manifest.name exceeds 75 chars ({len(name)})")

    desc = str(manifest.get("description", ""))
    if not desc:
        errors.append("manifest.description is required")
    elif len(desc) > 132:
        errors.append(f"manifest.description exceeds CWS 132-char limit ({len(desc)})")

    version = str(manifest.get("version", ""))
    if not re.fullmatch(r"\d+(\.\d+){0,3}", version):
        errors.append(f"manifest.version is not valid Chrome format: {version!r}")

    if not manifest.get("minimum_chrome_version"):
        errors.append("manifest.minimum_chrome_version should be set (e.g. '109')")

    # Strict CSP check
    csp = manifest.get("content_security_policy", {}).get("extension_pages", "")
    if not csp:
        errors.append("manifest.content_security_policy.extension_pages must be explicitly declared")
    else:
        for required_directive in ("script-src 'self'", "object-src 'none'", "style-src 'self'"):
            if required_directive not in csp:
                errors.append(f"CSP missing required directive: {required_directive}")
        for forbidden_token in ("unsafe-inline", "unsafe-eval", "http://", "https://"):
            if forbidden_token in csp:
                errors.append(f"CSP contains forbidden token: {forbidden_token}")

    # Least-privilege & privacy checks
    if manifest.get("web_accessible_resources"):
        errors.append("web_accessible_resources should be omitted to prevent extension fingerprinting")

    for hp in manifest.get("host_permissions", []):
        if hp in ("<all_urls>", "*://*/*", "http://*/*", "https://*/*"):
            errors.append(f"Broad host_permission {hp!r} should be optional_host_permissions")

    # Icon validation
    icon_maps = [manifest.get("icons", {})]
    action_icons = manifest.get("action", {}).get("default_icon")
    if isinstance(action_icons, dict):
        icon_maps.append(action_icons)

    checked_icons: set[tuple[str, str]] = set()
    for icon_map in icon_maps:
        if not isinstance(icon_map, dict):
            continue
        for size_str, rel_path in icon_map.items():
            key = (str(size_str), str(rel_path))
            if key in checked_icons:
                continue
            checked_icons.add(key)
            icon_file = ext_dir / rel_path
            if not icon_file.is_file():
                errors.append(f"Missing icon file for size {size_str}: {rel_path}")
                continue
            try:
                w, h = read_png_dimensions(icon_file)
                expected = int(size_str)
                if w != expected or h != expected:
                    errors.append(
                        f"Icon {rel_path} dimensions are {w}x{h}, expected {expected}x{expected}"
                    )
            except Exception as exc:
                errors.append(f"Invalid icon {rel_path}: {exc}")

    # Static file hygiene checks
    files = collect_extension_files(ext_dir)
    for path in files:
        rel = path.relative_to(ext_dir)
        suffix = path.suffix.lower()
        if suffix not in ALLOWED_EXTENSIONS:
            errors.append(f"Unexpected file type in extension directory: {rel}")
            continue
        if suffix == ".html":
            text = path.read_text(encoding="utf-8")
            for pattern, msg in FORBIDDEN_HTML_PATTERNS:
                if pattern.search(text):
                    errors.append(f"{rel}: {msg}")
        elif suffix == ".js":
            text = path.read_text(encoding="utf-8")
            for pattern, msg in FORBIDDEN_JS_PATTERNS:
                if pattern.search(text):
                    errors.append(f"{rel}: {msg}")

    # Lite brands sync check (single source of truth: backend/brands.json -> bg/lite_brands.js)
    brands_src = ROOT_DIR / "backend" / "brands.json"
    lite_brands_target = ext_dir / "bg" / "lite_brands.js"
    if brands_src.is_file():
        try:
            from scripts.sync_lite_brands import check_lite_brands
        except ImportError:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            from sync_lite_brands import check_lite_brands
        in_sync, sync_msg = check_lite_brands(brands_src, lite_brands_target)
        if not in_sync:
            errors.append(sync_msg)

    return manifest, errors


def build_cws_zip(ext_dir: Path = EXT_DIR, output_path: Path | None = None) -> tuple[Path, str, int]:
    manifest, errors = validate_extension(ext_dir)
    if errors:
        raise RuntimeError("CWS preflight validation failed:\n  - " + "\n  - ".join(errors))

    version = manifest["version"]
    if output_path is None:
        DEFAULT_DIST_DIR.mkdir(parents=True, exist_ok=True)
        output_path = DEFAULT_DIST_DIR / f"url-checker-v{version}-cws.zip"
    else:
        output_path.parent.mkdir(parents=True, exist_ok=True)

    files = collect_extension_files(ext_dir)
    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for file_path in files:
            arcname = file_path.relative_to(ext_dir).as_posix()
            info = zipfile.ZipInfo(filename=arcname, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, file_path.read_bytes())

    digest = hashlib.sha256(output_path.read_bytes()).hexdigest()
    return output_path, digest, len(files)


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate and package URL Checker for Chrome Web Store.")
    parser.add_argument("--check-only", action="store_true", help="Run preflight checks without writing ZIP")
    parser.add_argument("--output", type=Path, default=None, help="Custom output ZIP path")
    args = parser.parse_args()

    manifest, errors = validate_extension(EXT_DIR)
    if errors:
        print("❌ Chrome Web Store preflight check FAILED:", file=sys.stderr)
        for err in errors:
            print(f"   - {err}", file=sys.stderr)
        return 1

    print(
        f"✅ CWS preflight passed: {manifest['name']} v{manifest['version']} "
        f"(description: {len(manifest['description'])}/132 chars)"
    )

    if args.check_only:
        return 0

    out_path, sha256, count = build_cws_zip(EXT_DIR, args.output)
    size_kb = out_path.stat().st_size / 1024
    print(f"📦 Packaged {count} files -> {out_path} ({size_kb:.1f} KiB)")
    print(f"🔒 SHA-256: {sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
