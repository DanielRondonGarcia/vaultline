import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from src.control_plane.infrastructure.git_mirror import GitSource, Budget, BackupError
from src.control_plane.infrastructure.git_snapshot import snapshot, snapshot_id
from src.control_plane.infrastructure.git_recovery import GitRecovery


class SnapshotTests(unittest.TestCase):
    def test_rejects_false_success(self):
        for output in [b"", b"{}", b'{"message_type":"summary","snapshot_id":""}']:
            with self.assertRaises(BackupError):
                snapshot_id(output)

    @unittest.skipUnless(all(shutil.which(c) for c in ("git", "git-lfs", "restic")), "Git/LFS/Restic required")
    def test_incremental_mirror_and_point_in_time_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            checkout = root / "repo"
            checkout.mkdir()
            cache = root / "cache"
            cache.mkdir()
            repo = str(root / "restic")
            env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                       RESTIC_REPOSITORY=repo, RESTIC_PASSWORD="local-test")
            def run(*args, cwd=checkout):
                return subprocess.check_output(args, cwd=cwd, env=env, text=True).strip()

            run("git", "init", "-b", "master")
            run("git", "lfs", "install", "--local")
            run("git", "lfs", "track", "*.bin")
            (checkout / "data.bin").write_bytes(b"real large file content")
            run("git", "add", ".")
            run("git", "-c", "user.name=test", "-c", "user.email=test@example.org", "commit", "-m", "initial")
            run("git", "branch", "old")
            run("git", "tag", "v1")
            head = run("git", "rev-parse", "HEAD")
            run("restic", "init")
            source = GitSource("github", "org/repo")
            source.url = checkout.as_uri()
            environment = source.environment("not-a-real-token")
            environment.update(GIT_ALLOW_PROTOCOL="file", GIT_CONFIG_COUNT="0")
            destination = {"RESTIC_REPOSITORY": repo, "RESTIC_PASSWORD": "local-test"}
            with patch.object(source, "environment", return_value=environment):
                first = snapshot(source, "", Budget(cache, 60, 10**8), destination)
                run("git", "branch", "-D", "old")
                run("git", "branch", "-m", "main")
                second = snapshot(source, "", Budget(cache, 60, 10**8), destination)
            self.assertNotEqual(first, second)
            current = cache / (source.key + ".git")
            self.assertNotIn("refs/heads/old", run("git", "show-ref", cwd=current))
            restore = root / "restore"
            run("restic", "restore", first, "--target", str(restore))
            mirror = next(restore.rglob(source.key + ".git"))
            self.assertEqual(run("git", "rev-parse", "refs/heads/old", cwd=mirror), head)
            self.assertEqual(run("git", "rev-parse", "refs/tags/v1", cwd=mirror), head)
            objects = [p.read_bytes() for p in (mirror / "lfs/objects").rglob("*") if p.is_file()]
            self.assertIn(b"real large file content", objects)
            self.assertNotIn("not-a-real-token", (mirror / "config").read_text())
            latest = root / "latest"
            run("restic", "restore", second, "--target", str(latest))
            refreshed = next(latest.rglob(source.key + ".git"))
            self.assertEqual(run("git", "symbolic-ref", "HEAD", cwd=refreshed), "refs/heads/main")
            clone = root / "clone"
            run("git", "clone", str(refreshed), str(clone))
            self.assertEqual(run("git", "rev-parse", "HEAD", cwd=clone), head)
            self.assertTrue((clone / "data.bin").is_file())
            reader = GitRecovery(source, Budget(cache, 60, 10**8), destination)
            for kind in ("code", "mirror"):
                with tempfile.TemporaryDirectory(dir=cache) as directory:
                    stage = Path(directory)
                    _, bare = reader.restore("latest", stage)
                    with zipfile.ZipFile(reader.archive(stage, bare, "demo", kind)) as archive:
                        if kind == "code":
                            self.assertEqual(archive.read("data.bin"), b"real large file content")
                        else:
                            blobs = [n for n in archive.namelist() if n.startswith("demo.git/lfs/objects/")]
                            self.assertEqual(archive.read(blobs[0]), b"real large file content")
