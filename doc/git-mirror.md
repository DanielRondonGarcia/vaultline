# Git acquisition

The Control Plane image includes Git and Git LFS. Only HTTPS GitHub.com
(owner/repository) and Azure DevOps Services (organization/project/repository)
are accepted. Supply repository names, not URLs, and canonical names without
a transport suffix. Azure project names may include spaces. GitHub public
repositories need no token. Use read-only repository access for private sources.

Each URL has a separate bare cache. A first clone captures advertised refs;
later runs fetch and prune refs and download LFS objects for all refs. Submodule
repositories require separate entries. No checkout, platform metadata or
remote restore is performed. A failed acquisition discards the affected cache,
not previously stored snapshots. Use a private, dedicated, quota-limited volume:
periodic logical-size checks are not a filesystem hard limit.

## Recovery

Initialize a dedicated Restic repository before enabling backups. A successful
run returns the Restic snapshot ID. With the same Restic destination and
password file, restore into a new empty directory:

```sh
restic snapshots --host vaultline-git
restic restore "$SNAPSHOT_ID" --target /recovery
git -C /recovery/<mirror-name>.git fsck --full
```

Replace the example mirror name with the restored directory name (the
SHA-256 of the canonical source URL plus `.git`). Use `git show-ref` there to
inspect refs; LFS objects are under `lfs/objects`. Do not fetch before checking
the recovered state. Run retention separately on this dedicated repository;
the acquisition process never forgets or prunes snapshots.
