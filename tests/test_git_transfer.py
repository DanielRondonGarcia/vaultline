"""Local-only Git and LFS integration; no cloud credentials or host configuration."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from src.control_plane.infrastructure.git_mirror import Budget, GitSource
from src.control_plane.infrastructure.git_transfer import GitTransfer, Occupied, destination


class GitTransferTests(unittest.TestCase):
    def test_both_clouds_and_canonical_names(self):
        self.assertEqual(destination(GitSource("github", "org/site"), "azure", "team/Project One/repo").url,
                         "https://dev.azure.com/team/Project%20One/_git/repo")
        self.assertEqual(destination(GitSource("azure", "org/prj/site"), "github", "owner/site").url,
                         "https://github.com/owner/site.git")
        for provider, source, other in [("github", "team/site", "team/new"), ("azure", "org/p/site", "org/p/new")]:
            origin = GitSource(provider, source)
            self.assertEqual(destination(origin, provider, other).provider, provider)
            with self.assertRaises(ValueError):
                destination(origin, provider, source.upper())
        for provider, target in [("github", "org/site"), ("azure", "https://evil"), ("azure", "org/../x")]:
            with self.assertRaises(ValueError):
                destination(GitSource("github", "org/site"), provider, target)

    @unittest.skipUnless(shutil.which("git-lfs"), "Git LFS required")
    def test_portable_refs_and_lfs_without_access_to_origin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                       GIT_ALLOW_PROTOCOL="file", GIT_TERMINAL_PROMPT="0")
            def git(*args, cwd=root):
                return subprocess.check_output(["git", *args], env=env, cwd=cwd).strip()

            git("init", "-b", "main")
            git("lfs", "install", "--local")
            git("lfs", "track", "*.bin")
            (root / "asset.bin").write_bytes(b"offline asset")
            git("add", ".")
            git("-c", "user.name=Lab", "-c", "user.email=test@example.org", "commit", "-m", "data")
            git("branch", "release")
            git("tag", "v1")
            git("update-ref", "refs/pull/1/head", "HEAD")
            head = git("rev-parse", "HEAD")
            for provider in ("azure", "github"):
                stage = root / provider
                stage.mkdir()
                bare = stage / "snapshot.git"
                git("clone", "--mirror", str(root), str(bare))
                git("lfs", "fetch", "--all", "origin", cwd=bare)
                git("remote", "set-url", "origin", "https://unavailable.invalid", cwd=bare)
                remote = root / (provider + ".git")
                git("init", "--bare", str(remote))
                target = GitSource(provider, "org/project/api" if provider == "azure" else "org/site")
                target.url = remote.as_uri()
                local = target.environment("")
                local.update(GIT_ALLOW_PROTOCOL="file", GIT_CONFIG_COUNT="0")
                transfer = GitTransfer(Budget(stage, 45, 10**8), bare, target, local)
                info = transfer.validate()
                self.assertEqual((info["branches"], info["tags"]), (2, 1))
                self.assertEqual(git("ls-remote", remote.as_uri()), b"")
                transfer.publish()
                self.assertEqual(git("rev-parse", "refs/heads/release", cwd=remote), head)
                self.assertEqual(git("rev-parse", "refs/tags/v1", cwd=remote), head)
                self.assertNotIn(b"refs/pull", git("show-ref", cwd=remote))
                self.assertIn(b"offline asset", [file.read_bytes() for file in (remote / "lfs").rglob("*") if file.is_file()])
                before = git("show-ref", cwd=remote)
                with self.assertRaises(Occupied):
                    transfer.publish()
                self.assertEqual(before, git("show-ref", cwd=remote))
