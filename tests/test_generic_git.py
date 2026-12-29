import base64
import json
import unittest
from pathlib import Path

from src.control_plane.infrastructure.git_mirror import GitSource
from src.control_plane.infrastructure.git_transfer import destination


class GenericGitTests(unittest.TestCase):
    def test_https_requires_exact_credential_binding(self):
        url = "https://scm.example.org:8443/scm/repo/team/site.git"
        source = GitSource("generic", url)
        from src.control_plane.infrastructure.git_access import access
        value = json.dumps(dict(url=url, username="bot", password="test token"))
        with access(source, value) as env:
            self.assertIn("Authorization: Basic " + base64.b64encode(b"bot:test token").decode(), env.values())
            self.assertIn("http." + url + ".extraHeader", env.values())
            self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "https")
        with self.assertRaises(ValueError), access(GitSource("generic", url + "2"), value):
            self.fail()
        with self.assertRaises(ValueError):
            destination(source, "generic", url.replace("scm.", "SCM."))
        self.assertEqual(destination(source, "generic", url[:-4]).url, url[:-4])
        self.assertEqual(destination(GitSource("github", "org/repo"), "generic", url).url, url)

    def test_ssh_pins_host_and_discards_private_material(self):
        url = "ssh://git@scm.example.org:2222/scm/repo/team/site"
        source = GitSource("generic", url)
        from src.control_plane.infrastructure.git_access import access
        fields = dict(url=url, private_key="-----BEGIN OPENSSH PRIVATE KEY-----\nfixture\n-----END OPENSSH PRIVATE KEY-----",
                      host_key="ssh-ed25519 QUJD")
        with access(source, json.dumps(fields)) as env:
            self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "ssh")
            self.assertNotIn("fixture", str(env))
            self.assertIn("StrictHostKeyChecking=yes", env["GIT_SSH_COMMAND"])
            self.assertIn("IdentityAgent=none", env["GIT_SSH_COMMAND"])
            key = Path(env["GIT_SSH_COMMAND"].split(" -i ")[1].strip("'"))
            self.assertIn("fixture", key.read_text())
        self.assertFalse(key.exists())
        for hostile in ("", "ssh-ed25519 AAAA\n* ssh-ed25519 BBBB"):
            with self.assertRaises(ValueError), access(source, json.dumps(dict(fields, host_key=hostile))):
                self.fail()

    def test_only_explicit_safe_urls(self):
        for url in ("http://host/a", "file:///data", "git@host:repo", "https://user:pwd@host/a",
                    "https://host/a?token=t", "https://host/%2e%2e/a", "ssh://-oX@host/a",
                    "ssh://user@host/../x", "ssh://host/a", "ssh://u@host:0/a", "https://h/a\n"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                GitSource("generic", url)

    def test_ssh_paths_are_not_hosted_provider_slugs(self):
        base = "ssh://git@scm.example.org/team/"
        source = GitSource("generic", base + "deploy.git")
        for name in ("deploy", "Deploy.git"):
            self.assertEqual(destination(source, "generic", base + name).url, base + name)
        with self.assertRaises(ValueError):
            destination(source, "generic", "ssh://git@SCM.example.org:22/team/deploy.git")
