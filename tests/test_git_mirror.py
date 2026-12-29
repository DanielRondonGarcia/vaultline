import base64
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from src.control_plane.infrastructure.git_mirror import GitSource, Budget, BackupError, acquire


class MirrorTests(unittest.TestCase):
    def test_provider_and_credentials(self):
        for provider, name, expected in [
            ("github", "org/repo", "https://github.com/org/repo.git"),
            ("azure", "org/My Project/repo", "https://dev.azure.com/org/My%20Project/_git/repo"),
        ]:
            source = GitSource(provider, name)
            self.assertEqual(source.url, expected)
            env = source.environment("private-value")
            self.assertIn("http." + expected + ".extraHeader", env.values())
            self.assertIn("Authorization: Basic " + base64.b64encode(b"vaultline:private-value").decode(), env.values())
            self.assertNotIn("private-value", str(env))
        for name in ["org/..", "org/foo?x", "org/foo/bar", "org/%2e", "org/evil@host"]:
            with self.assertRaises(ValueError):
                GitSource("github", name)
        with self.assertRaises(ValueError):
            GitSource("other", "org/repo")

    def test_clone_url_boundaries(self):
        from src.control_plane.infrastructure.git_transfer import destination
        origin = GitSource("github", "owner/site")
        self.assertEqual(destination(origin, "github", "https://github.com/org/app.git").url,
                         "https://github.com/org/app.git")
        for provider, bad in [
            ("github", "https://github.com/owner/site.git"),
            ("github", "https://github.com.other.test/x/y"),
            ("github", "https://pat@github.com/org/repo.git"),
            ("azure", "https://org:token@dev.azure.com/org/p/_git/r"),
            ("azure", "https://dev.azure.com/org/p/_git/r?token=x"),
            ("azure", "https://dev.azure.com/org/p/_git/%2Fescape"),
        ]:
            with self.assertRaises(ValueError):
                destination(origin, provider, bad)

    def test_limits_and_failure_cleanup(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            budget = Budget(root, 5, 1)
            (root / "large").write_bytes(b"123")
            with self.assertRaisesRegex(BackupError, "quota"):
                budget.check()
            with self.assertRaisesRegex(BackupError, "timeout"):
                Budget(root, 0.1, 1000).run([sys.executable, "-c", "import time; time.sleep(5)"], {})
            source = GitSource("github", "org/repo")
            mirror = root / (source.key + ".git")
            mirror.mkdir()
            index = mirror / "pack.idx"
            index.write_bytes(b"index")
            index.chmod(0o444)
            with patch.object(Budget, "run", side_effect=BackupError("git")), self.assertRaisesRegex(BackupError, "git"):
                acquire(source, "", Budget(root, 10, 1000000))
            self.assertEqual(list(root.iterdir()), [root / "large"])
