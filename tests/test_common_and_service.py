from __future__ import annotations

import ast
import os
import stat
import tempfile
import unittest
from pathlib import Path

import tests.helpers  # noqa: F401  (sets isolated URL_CHECKER_DATA_DIR before backend imports)

from backend.app_service import ScannerService
from backend.common.atomic_io import atomic_write_json, atomic_write_text
from backend.common.cache import TTLLRUCache
from backend.reputation.quota import CalendarBucketSpec, PersistentQuotaLimiter
from backend.storage import ScanStorage


class TestCommonInfrastructureAndArchitecture(unittest.TestCase):
    def test_atomic_write_text_and_json_permissions_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            txt_path = base / "secret.txt"
            atomic_write_text(txt_path, "top-secret-token", mode=0o600)
            self.assertEqual(txt_path.read_text(encoding="utf-8"), "top-secret-token")
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(txt_path.stat().st_mode), 0o600)

            json_path = base / "state.json"
            atomic_write_json(json_path, {"ok": True, "count": 3}, mode=0o600)
            self.assertIn('"count": 3', json_path.read_text(encoding="utf-8"))

            leftover_tmps = [p for p in base.iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftover_tmps, [])

    def test_ttl_lru_cache_eviction_expiry_and_none_values(self) -> None:
        cache: TTLLRUCache[str, int | None] = TTLLRUCache(max_entries=2, ttl_seconds=60.0)
        cache.put("a", None, now=1000.0)
        cache.put("b", 42, now=1001.0)

        hit_a, val_a = cache.get("a", now=1010.0)
        self.assertTrue(hit_a)
        self.assertIsNone(val_a)

        # Adding "c" should evict "b" because "a" was just refreshed
        cache.put("c", 99, now=1011.0)
        self.assertIn("a", cache)
        self.assertIn("c", cache)
        self.assertNotIn("b", cache)
        self.assertEqual(len(cache), 2)

        # Expired entry returns miss
        hit_expired, _ = cache.get("a", now=1070.0)
        self.assertFalse(hit_expired)
        self.assertNotIn("a", cache)

    def test_persistent_quota_limiter_generic_buckets_and_cooldown(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            q_file = Path(tmpdir) / "custom_quota.json"
            limiter = PersistentQuotaLimiter(
                file_path=q_file,
                per_minute_limit=2,
                buckets=(
                    CalendarBucketSpec("hour", 3, "%Y-%m-%dT%H", "hourly_limit"),
                    CalendarBucketSpec("day", 5, "%Y-%m-%d", "daily_limit"),
                ),
            )
            t0 = 1_760_000_000.0
            self.assertEqual(limiter.try_acquire(now=t0), (True, ""))
            self.assertEqual(limiter.try_acquire(now=t0 + 1), (True, ""))
            self.assertEqual(limiter.try_acquire(now=t0 + 2), (False, "minute_limit"))

            # After minute window passes, 3rd call hits hourly cap on 4th
            self.assertEqual(limiter.try_acquire(now=t0 + 65), (True, ""))
            self.assertEqual(limiter.try_acquire(now=t0 + 66), (False, "hourly_limit"))

            limiter.note_rate_limited(retry_after_seconds=30.0, now=t0 + 66)
            ok_cd, reason_cd = limiter.try_acquire(now=t0 + 70)
            self.assertFalse(ok_cd)
            self.assertTrue(reason_cd.startswith("cooldown_"))

    def test_scanner_service_dependency_injection_with_isolated_storage(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with ScanStorage(db_path=Path(tmpdir) / "isolated.db") as store:
                svc = ScannerService(storage=store)
                self.assertEqual(svc.list_history(limit=10), [])
                self.assertEqual(svc.clear_history(), {"deleted": 0})
                self.assertIsNone(svc.get_scan_by_id("non-existent"))
                self.assertGreaterEqual(len(svc.list_demos()), 5)

    def test_scanner_service_get_health_includes_python_version(self) -> None:
        import platform

        with tempfile.TemporaryDirectory() as tmpdir:
            with ScanStorage(db_path=Path(tmpdir) / "health.db") as store:
                svc = ScannerService(storage=store)
                health = svc.get_health(mode="native-messaging")
                caps = health.get("capabilities", {})
                self.assertIsInstance(caps.get("python_version"), str)
                self.assertTrue(len(caps["python_version"]) > 0)
                self.assertEqual(caps["python_version"], platform.python_version())

    def test_backend_has_no_circular_imports(self) -> None:
        backend_dir = Path(__file__).resolve().parent.parent / "backend"
        edges: dict[str, set[str]] = {}
        for py_file in sorted(backend_dir.rglob("*.py")):
            rel = py_file.relative_to(backend_dir.parent)
            mod = ".".join(rel.with_suffix("").parts)
            if mod.endswith(".__init__"):
                mod = mod[: -len(".__init__")]
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            imps: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("backend"):
                    imps.add(node.module)
            edges[mod] = imps

        cycles = [
            (a, b)
            for a, bs in edges.items()
            for b in bs
            if b in edges and a in edges[b] and a < b
        ]
        self.assertEqual(cycles, [], f"Circular imports detected: {cycles}")


if __name__ == "__main__":
    unittest.main()
