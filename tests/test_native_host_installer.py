from __future__ import annotations

import io
import json
import os
import shlex
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import install_native_host as installer

VALID_EXT_ID = "a" * 32
OTHER_EXT_ID = "b" * 32


class NativeHostInstallerTest(unittest.TestCase):
    def _create_stub_launcher(self, directory: Path, *, fail: bool = False) -> Path:
        launcher = directory / "native_host.sh"
        if fail:
            content = (
                "#!/bin/sh\n"
                "echo 'Simulated fatal startup error: missing module xyz' >&2\n"
                "exit 1\n"
            )
        else:
            stub_py = directory / "stub_host.py"
            stub_py.write_text(
                "import json, struct, sys\n"
                "raw_len = sys.stdin.buffer.read(4)\n"
                "if len(raw_len) < 4:\n"
                "    sys.exit(2)\n"
                "n = struct.unpack('<I', raw_len)[0]\n"
                "req = json.loads(sys.stdin.buffer.read(n).decode('utf-8'))\n"
                "resp = {'id': req.get('id'), 'ok': True, 'data': {'version': '3.7.0-test', 'mode': 'native-messaging'}}\n"
                "body = json.dumps(resp).encode('utf-8')\n"
                "sys.stdout.buffer.write(struct.pack('<I', len(body)) + body)\n"
                "sys.stdout.buffer.flush()\n",
                encoding="utf-8",
            )
            content = (
                "#!/bin/sh\n"
                f"cd {shlex.quote(str(directory))} || exit 1\n"
                f"exec {shlex.quote(sys.executable)} -B {shlex.quote(str(stub_py))}\n"
            )
        launcher.write_text(content, encoding="utf-8")
        os.chmod(launcher, 0o755)
        return launcher

    def _write_manifest(self, manifest_dir: Path, launcher: Path, ext_id: str) -> Path:
        manifest_dir.mkdir(parents=True, exist_ok=True)
        manifest = installer.build_native_manifest(ext_id, launcher)
        manifest_path = manifest_dir / f"{installer.HOST_NAME}.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        return manifest_path

    def test_doctor_passes_with_valid_launcher_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            launcher = self._create_stub_launcher(root, fail=False)
            manifest_dir = root / "NativeMessagingHosts"
            self._write_manifest(manifest_dir, launcher, VALID_EXT_ID)
            data_dir = root / "data"
            data_dir.mkdir(mode=0o700)
            os.chmod(data_dir, 0o700)
            db_path = data_dir / "scans_history.db"
            db_path.write_bytes(b"")

            report = installer.run_doctor(
                expected_extension_id=VALID_EXT_ID,
                launcher_path=launcher,
                manifest_dirs=[manifest_dir],
                data_dir=data_dir,
                db_path=db_path,
                timeout_sec=5.0,
            )

            self.assertTrue(report["ok"], msg=json.dumps(report, ensure_ascii=False, indent=2))
            self.assertEqual(report["exit_code"], 0)
            checks_by_id = {c["id"]: c for c in report["checks"]}
            self.assertEqual(checks_by_id["python_runtime"]["status"], "ok")
            self.assertEqual(checks_by_id["launcher"]["status"], "ok")
            self.assertEqual(checks_by_id["manifests"]["status"], "ok")
            self.assertEqual(checks_by_id["data_dir"]["status"], "ok")
            self.assertEqual(checks_by_id["handshake"]["status"], "ok")
            self.assertEqual(checks_by_id["handshake"]["details"].get("engine_version"), "3.7.0-test")

    def test_doctor_fails_on_broken_launcher_and_captures_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            launcher = self._create_stub_launcher(root, fail=True)
            manifest_dir = root / "NativeMessagingHosts"
            self._write_manifest(manifest_dir, launcher, VALID_EXT_ID)
            data_dir = root / "data"
            data_dir.mkdir(mode=0o700)
            os.chmod(data_dir, 0o700)

            report = installer.run_doctor(
                expected_extension_id=VALID_EXT_ID,
                launcher_path=launcher,
                manifest_dirs=[manifest_dir],
                data_dir=data_dir,
                db_path=data_dir / "scans_history.db",
                timeout_sec=5.0,
            )

            self.assertFalse(report["ok"])
            self.assertEqual(report["exit_code"], 1)
            checks_by_id = {c["id"]: c for c in report["checks"]}
            handshake = checks_by_id["handshake"]
            self.assertEqual(handshake["status"], "fail")
            self.assertIn("missing module xyz", handshake["details"].get("stderr_tail", ""))
            self.assertEqual(handshake["details"].get("returncode"), 1)

    def test_doctor_fails_when_extension_id_mismatches_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            launcher = self._create_stub_launcher(root, fail=False)
            manifest_dir = root / "NativeMessagingHosts"
            self._write_manifest(manifest_dir, launcher, VALID_EXT_ID)
            data_dir = root / "data"
            data_dir.mkdir(mode=0o700)
            os.chmod(data_dir, 0o700)

            report = installer.run_doctor(
                expected_extension_id=OTHER_EXT_ID,
                launcher_path=launcher,
                manifest_dirs=[manifest_dir],
                data_dir=data_dir,
                db_path=data_dir / "scans_history.db",
            )

            self.assertFalse(report["ok"])
            self.assertEqual(report["exit_code"], 1)
            checks_by_id = {c["id"]: c for c in report["checks"]}
            self.assertEqual(checks_by_id["manifests"]["status"], "fail")
            self.assertIn(OTHER_EXT_ID, checks_by_id["manifests"]["summary"])

    def test_cli_doctor_json_outputs_valid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            launcher = self._create_stub_launcher(root, fail=False)
            manifest_dir = root / "NativeMessagingHosts"
            self._write_manifest(manifest_dir, launcher, VALID_EXT_ID)
            data_dir = root / "data"
            data_dir.mkdir(mode=0o700)
            os.chmod(data_dir, 0o700)

            buf = io.StringIO()
            with (
                mock.patch.object(installer, "get_launcher_path", return_value=launcher),
                mock.patch.object(installer, "get_browser_native_host_dirs", return_value=[manifest_dir]),
                mock.patch("backend.storage.DATA_DIR", data_dir),
                mock.patch("backend.storage.DB_PATH", data_dir / "scans_history.db"),
                redirect_stdout(buf),
            ):
                rc = installer.main(["--doctor", VALID_EXT_ID, "--json"])

            self.assertEqual(rc, 0, msg=buf.getvalue())
            parsed = json.loads(buf.getvalue())
            self.assertTrue(parsed["ok"])
            self.assertEqual(parsed["exit_code"], 0)
            self.assertEqual(len(parsed["checks"]), 6)

    def test_detect_installed_extension_id_multi_browser_brave_and_edge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ext_dir = root / "chrome_extension"
            ext_dir.mkdir()

            chrome_root = root / "Google/Chrome"
            (chrome_root / "Default").mkdir(parents=True)
            (chrome_root / "Default/Preferences").write_text("{}", encoding="utf-8")

            brave_root = root / "BraveSoftware/Brave-Browser"
            (brave_root / "Profile 1").mkdir(parents=True)
            brave_prefs = {
                "extensions": {
                    "settings": {
                        OTHER_EXT_ID: {
                            "manifest": {"name": installer.EXPECTED_EXTENSION_NAME},
                        }
                    }
                }
            }
            (brave_root / "Profile 1/Secure Preferences").write_text(
                json.dumps(brave_prefs), encoding="utf-8"
            )

            edge_root = root / "Microsoft Edge"
            (edge_root / "Default").mkdir(parents=True)
            edge_prefs = {
                "extensions": {
                    "settings": {
                        VALID_EXT_ID: {
                            "path": str(ext_dir),
                            "manifest": {"name": "Unpacked Dev Copy"},
                        }
                    }
                }
            }
            (edge_root / "Default/Preferences").write_text(json.dumps(edge_prefs), encoding="utf-8")

            # Unpacked match in Edge takes priority over CWS match in Brave
            found_unpacked = installer.detect_installed_extension_id(
                browser_roots=[chrome_root, brave_root, edge_root],
                extension_dir=ext_dir,
            )
            self.assertEqual(found_unpacked, VALID_EXT_ID)

            # Without Edge, CWS match in Brave is returned
            found_cws = installer.detect_installed_extension_id(
                browser_roots=[chrome_root, brave_root],
                extension_dir=ext_dir,
            )
            self.assertEqual(found_cws, OTHER_EXT_ID)

    def test_non_interactive_exits_with_code_1_without_calling_input(self) -> None:
        buf = io.StringIO()
        with (
            mock.patch.object(installer, "detect_installed_extension_id", return_value=None),
            mock.patch("builtins.input", side_effect=AssertionError("input() must not be called")),
            redirect_stdout(buf),
        ):
            rc = installer.main(["--non-interactive"])

        self.assertEqual(rc, 1)
        self.assertIn("--non-interactive", buf.getvalue())

    def test_install_macos_command_is_executable(self) -> None:
        cmd_file = installer.PROJECT_DIR / "scripts/install_macos.command"
        self.assertTrue(cmd_file.is_file())
        if os.name != "nt":
            mode = cmd_file.stat().st_mode
            self.assertTrue(bool(mode & stat.S_IXUSR), "install_macos.command must be executable")


if __name__ == "__main__":
    unittest.main()
