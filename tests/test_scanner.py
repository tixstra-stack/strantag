import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from strantag.scanner import check_file, scan
from strantag.cli import main


class ScannerTests(unittest.TestCase):
    def test_secret_redacted(self):
        token = "ghp_" + "a" * 36
        result = check_file("config.py", f'token = "{token}"')
        self.assertEqual(result[0].rule, "ST002")
        self.assertNotIn(token, repr(result))

    def test_private_key(self):
        self.assertEqual(check_file("key.pem", "-----BEGIN RSA PRIVATE KEY-----")[0].rule, "ST001")

    def test_password(self):
        self.assertEqual(check_file("app.py", 'password = "' + "q" * 14 + '"')[0].rule, "ST003")

    def test_placeholder(self):
        self.assertEqual(check_file("config.py", 'api_key = "your_api_key_here"'), [])

    def test_dependencies(self):
        findings = check_file("requirements.txt", "requests\nflask==3.0.0\n# comment\n")
        self.assertEqual([(f.rule, f.line) for f in findings], [("ST004", 1)])

    def test_docker(self):
        findings = check_file("Dockerfile", "FROM python:latest\nUSER root\n")
        self.assertEqual([f.rule for f in findings], ["ST005", "ST006"])

    def test_walk_and_exclude(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "requirements.txt").write_text("requests\n")
            (root / "node_modules").mkdir()
            (root / "node_modules" / "config.py").write_text('password = "' + "q" * 14 + '"')
            (root / "ignore.py").write_text('password = "' + "q" * 14 + '"')
            result = scan(root, ("ignore.py",))
            self.assertEqual(result.scanned, 1)
            self.assertEqual(len(result.findings), 1)

    def test_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            try:
                (root / "link.py").symlink_to(root / "missing.py")
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks unavailable")
            self.assertEqual(scan(root).scanned, 0)

    def test_cli_json_and_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "requirements.txt").write_text("requests\n")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                status = main([directory, "--format", "json", "--fail-on", "low"])
            self.assertEqual(status, 1)
            self.assertEqual(json.loads(stdout.getvalue())["findings"][0]["rule"], "ST004")

    def test_invalid_path(self):
        with tempfile.TemporaryDirectory() as directory:
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(Path(directory) / "missing")]), 2)


if __name__ == "__main__":
    unittest.main()
