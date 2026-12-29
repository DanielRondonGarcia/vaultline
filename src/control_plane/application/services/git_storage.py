"""Resolve existing Vaultline profiles without launching a worker runtime."""
import re
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from src.control_plane.domain.models import BackupTargetRecord
from src.control_plane.infrastructure.git_mirror import child_environment
from src.native_file_filter import scoped_forget_argv
from src.restic_retention import RETENTION_FIELDS, build_restic_forget_command


class GitStorage:
    def __init__(self, service, cache, fallback):
        self.service = service
        self.cache = cache
        self.fallback = fallback

    def options(self):
        if not self.service:
            return [], []
        profiles = [{"id": p.id, "name": p.name} for p in self.service.list_storage_profiles()
                    if p.backend_type in ("rclone", "local")]
        policies = [{"id": p.id, "name": p.name} for p in self.service.list_retention_policies()]
        return profiles, policies

    def resolve(self, profile_id, key):
        if not profile_id:
            if not self.fallback:
                raise ValueError("Git storage profile required")
            return None
        cp = self.service
        profile = cp._require_storage_profile(profile_id)
        if (profile.backend_type not in ("rclone", "local") or profile.runtime_volumes
                or "RESTIC_PASSWORD" in profile.environment or "RESTIC_REPOSITORY" in profile.secret_refs):
            raise ValueError("Incompatible Git storage profile")
        # Only use target metadata to reuse repository precedence and secret resolution.
        target = BackupTargetRecord(name="git-" + key, worker_id="", storage_profile_id=profile_id)
        env, _, _ = cp._resolve_runtime_dependencies(target)
        repository = env.get("RESTIC_REPOSITORY", "")
        password = env.get("RESTIC_PASSWORD")
        if not password or not repository:
            raise ValueError("Missing Restic repository or password secret")
        config = None
        if profile.backend_type == "rclone":
            config = env.get("RCLONE_CONF_CONTENT", "")
            cp._validate_single_rclone_profile_content(config)
            remote = cp._extract_rclone_remote_name_from_content(config)
            if (not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_. -]*", remote)
                    or not repository.startswith("rclone:" + remote + ":")
                    or re.search(r"(?im)^\s*(?:ssh|.*command|.*command_args|.*command_options)\s*=", config)):
                raise ValueError("Invalid Git rclone profile")
        else:
            path = Path(repository)
            if not path.is_absolute() or path.resolve().is_relative_to(self.cache) or self.cache.is_relative_to(path.resolve()):
                raise ValueError("Invalid local Git profile")
        return repository, password, config

    def retention(self, policy_id, key):
        if not policy_id:
            return None
        policy = self.service._require_retention_policy(policy_id)
        rules = {field: getattr(policy, field) for field in RETENTION_FIELDS}
        if not any(rules.values()):
            raise ValueError("Retention requires a positive keep rule")
        cmd = build_restic_forget_command(**rules, prune=policy.prune)
        return scoped_forget_argv(cmd, "git:" + key) + ["--host", "vaultline-git", "--no-cache"]

    @contextmanager
    def destination(self, profile_id, key):
        resolved = self.resolve(profile_id, key)
        if resolved is None:
            yield self.fallback
            return
        repository, password, config = resolved
        with TemporaryDirectory(prefix="git-storage-") as folder:
            secret = Path(folder) / "password"
            secret.write_text(password, encoding="utf-8")
            env = {"RESTIC_REPOSITORY": repository, "RESTIC_PASSWORD_FILE": str(secret)}
            if config:
                conf = Path(folder) / "rclone.conf"
                conf.write_text(config, encoding="utf-8")
                env["RCLONE_CONFIG"] = str(conf)
            yield env

    @staticmethod
    def forget(budget, destination, command):
        env = child_environment()
        env.update(destination, GOMAXPROCS="2")
        budget.run(command, env)
