import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from release_preflight.cli import ConfigError, main, run_checks, validate, read_rules

class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.file = self.root / "build.txt"
        self.file.write_bytes(b"release")
        self.digest = hashlib.sha256(b"release").hexdigest()

    def config(self, **kwargs):
        return {"schema": 1, **kwargs}

    def test_success(self):
        result = run_checks(self.root, self.config(environment={"required": ["TOKEN"]},
                            artifact=[{"path": "build.txt", "sha256": self.digest}]), {"TOKEN": "secret"})
        self.assertEqual([r.status for r in result], ["pass", "pass"])
        self.assertNotIn("secret", repr(result))

    def test_required_missing_and_optional_empty(self):
        result = run_checks(self.root, self.config(environment={"required": ["X"], "optional": ["Y"]}), {"Y": "  "})
        self.assertEqual([r.status for r in result], ["fail", "warn"])

    def test_digest_mismatch(self):
        result = run_checks(self.root, self.config(artifact=[{"path": "build.txt", "sha256": "0"*64}]))
        self.assertEqual(result[0].detail, "SHA-256 mismatch")

    def test_paths_and_size(self):
        result = run_checks(self.root, self.config(artifact=[{"path": "missing.txt", "optional": True},
            {"path": "missing2.txt"}, {"path": "build.txt", "min_bytes": 8}]))
        self.assertEqual([r.status for r in result], ["warn", "fail", "fail"])

    def test_directory(self):
        (self.root / "dir").mkdir()
        result = run_checks(self.root, self.config(artifact=[{"path": "dir"}]))
        self.assertEqual(result[0].detail, "not a regular file")

    def test_disk_thresholds(self):
        from collections import namedtuple
        stats = namedtuple("Stats", "total used free")
        cfg = self.config(disk={"min_free_mib": 5, "warn_free_mib": 10})
        for free, expected in [(4, "fail"), (5, "warn"), (10, "pass")]:
            with self.subTest(free=free), patch("release_preflight.cli.shutil.disk_usage",
                                                return_value=stats(100, 10, free*1024*1024)):
                self.assertEqual(run_checks(self.root, cfg)[0].status, expected)

    def test_disk_failure(self):
        with patch("release_preflight.cli.shutil.disk_usage", side_effect=OSError):
            self.assertEqual(run_checks(self.root, self.config(disk={"min_free_mib": 1}))[0].status, "fail")

    def test_invalid_config(self):
        cases = [{}, {"schema": 2}, {"schema": True}, self.config(x={}),
                 self.config(environment={}), self.config(environment={"required": ["X", "x"]}),
                 self.config(environment={"required": ["a-b"]}), self.config(disk={"min_free_mib": True}),
                 self.config(disk={"min_free_mib": 5, "warn_free_mib": 2}),
                 self.config(artifact=[{"path": "a", "min_bytes": 5, "max_bytes": 2}]),
                 self.config(artifact=[{"path": "a", "sha256": "bad"}]),
                 self.config(artifact=[{"path": "a", "optional": "yes"}]),
                 self.config(artifact=[{"path": "a"}, {"path": "A"}])]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(ConfigError):
                validate(case, self.root.resolve())

    def test_traversal_rejected(self):
        for path in ["../private", "/tmp/foo", "C:/private", "a/../b", "a\\b", "a//b"]:
            with self.subTest(path=path), self.assertRaises(ConfigError):
                validate(self.config(artifact=[{"path": path}]), self.root.resolve())

    def test_symlink_rejected(self):
        try:
            (self.root / "link").symlink_to(self.file)
        except (OSError, NotImplementedError):
            self.skipTest("symlink unsupported")
        with self.assertRaises(ConfigError):
            validate(self.config(artifact=[{"path": "link"}]), self.root.resolve())

    def test_config_read_failure(self):
        p = self.root / "rules.toml"
        p.write_bytes(b"not valid toml")
        with self.assertRaises(ConfigError):
            read_rules(p)
        p.write_bytes(b" " * (256*1024+1))
        with self.assertRaises(ConfigError):
            read_rules(p)

    def test_cli_json_and_exit_codes(self):
        p = self.root / "rules.toml"
        p.write_text('schema=1\n[[artifact]]\npath="missing"\noptional=true\n', encoding="utf-8")
        args = ["--workspace", str(self.root), "--config", str(p), "--format", "json"]
        for strict, code in [(False, 0), (True, 1)]:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(args + (["--strict"] if strict else [])), code)
                result = json.loads(out.getvalue())
                self.assertEqual(result["success"], not strict)
                self.assertEqual(result["counts"], {"pass": 0, "warn": 1, "fail": 0})
        p.write_text('schema=99', encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(args), 2)
            self.assertIn("error", json.loads(out.getvalue()))

if __name__ == "__main__":
    unittest.main()
