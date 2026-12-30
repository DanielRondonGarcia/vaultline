# Git acquisition

## Configure the Control Plane

With the standard SQLite deployment, administrators can open **Backups Git**
and select **Agregar repositorio** without a configuration file or a worker.
Select an existing local or rclone Storage profile with a Restic password and
an initialized repository accessible to the Control Plane. Git data lives
beside the SQLite file in `<database filename>.git-backups/`. The supplied
Compose deployment uses `/data/control_plane.db.git-backups/catalog/` and
`/data/control_plane.db.git-backups/cache/` on the existing state volume.
Keep this directory private and writable. The catalog is created on first
save and the mirror cache on demand. Use a single Control Plane instance.

To disable the Git service set `CONTROL_PLANE_GIT_ENABLED=false` and restart.
An explicit `CONTROL_PLANE_GIT_CONFIG` replaces the defaults, never merges
catalogs, and is still required in memory-only mode. To retain a custom
catalog keep its configuration and mounts. For example, set
`CONTROL_PLANE_GIT_CONFIG=/etc/vaultline/git.json` on the Control Plane only.
Mount the configuration and secret files read-only. Mount a private writable
cache and a separate durable Restic volume (local or mounted storage). Example:

```json
{
  "cache": "/var/cache/vaultline-git",
  "repository": "/backups/git",
  "password_file": "/run/secrets/restic-password",
  "max_cache_bytes": 10737418240,
  "timeout_seconds": 1800,
  "sources": [
    {"id":"site","provider":"github","repository":"example/site","token_file":"/run/secrets/github","cron":"0 1 * * *"},
    {"id":"api","provider":"azure","repository":"example/My Project/api","token_file":"/run/secrets/azure","cron":"30 1 * * *"}
  ]
}
```

For a **new empty** destination, run once inside the configured container:
`restic -r /backups/git --password-file /run/secrets/restic-password init`.
Use dedicated read-only PATs in plain text files (GitHub repository contents
read; Azure Code read). Omit token_file only for public GitHub. Restart after
configuration edits; credentials are reread per run. Unsetting the configuration
returns SQLite to its default catalog. This lane does not require Worker Agent, Docker socket,
worker storage profiles or database migrations.

## Storage profiles and retention

Select an existing **Storage** profile and **Retention** policy per repository.
Static JSON sources also accept `storage_profile_id` and `retention_policy_id`.
For profile-only installations omit both top-level `repository` and `password_file`.
Existing entries without a profile continue to use the configured local repository.
No selected policy means no automatic forget. A policy starts applying on the
next successful backup for the same Git URL and source ID at that destination.

Use a pre-initialized Restic repository accessible from the Control Plane.
Local paths refer to its filesystem, not a worker. For rclone use
`rclone:remote:path`, a matching single-remote rclone.conf file secret and
a Restic password secret on the profile or in Settings. Settings base paths
use a stable git-<URL hash> suffix. Worker mounts and plaintext profile passwords
are not supported. File secrets are staged privately for each operation.

Retention uses the existing keep rules with host `vaultline-git` and the
canonical Git URL hash plus the source ID. Reusing an ID for the same URL
resumes that history. URL-only snapshots from earlier releases are never
forgotten by this policy. They are visible when exactly one entry owns the
URL; for ambiguous aliases use the manual Restic recovery procedure.
Prune performs repository-wide garbage collection; schedule it
accordingly. A retention error keeps the confirmed snapshot ID visible.

## Run and monitor

### Administrator catalog with an explicit configuration file

To enable UI management alongside file-managed sources, add these fields to the
top level of the configuration and restart the Control Plane:

```json
{
  "catalog_dir": "/var/lib/vaultline/git-catalog",
  "credentials": {
    "github-read": {"provider": "github", "token_file": "/run/secrets/github"},
    "azure-read": {"provider": "azure", "token_file": "/run/secrets/azure"}
  }
}
```

Mount a dedicated, persistent, writable directory for the catalog outside
the cache and Restic repository. Reserve `git-sources.json` for this single
instance. Keep the main configuration and token mounts read-only. Set
`"sources": []` for a purely UI-managed catalog; entries in `sources` are
always deployment-managed. The combined maximum is 100. Without `catalog_dir`,
the existing file-based deployment continues unchanged.

Admin-only GET/POST `/api/v1/git-backups/catalog` lists aliases and managed
items or applies a create/update/delete action. The UI cannot supply paths
or tokens. Removing an entry stops future runs, not existing snapshots or
cached data. Editing an entry resets its displayed last-run state.

Open **Backups Git** (`#/gitbackups`) and choose **Agregar repositorio**.
Enter a unique ID, provider, repository name, credential alias and optional
five-field cron. Use **Guardar** to apply immediately. **Ejecutar** starts one
backup without changing the schedule. The view refreshes active runs every
three seconds while visible. Use **Actualizar** to see runs started elsewhere.
Viewers can filter and inspect snapshots; operators can also start runs.
Only administrators can edit or remove catalog entries.

Using a signed-in Control Plane session:

- Viewer: `GET /api/v1/git-backups` lists the last state per ID, timestamp,
  snapshot ID on success or sanitized error. Status is in memory, not history.
- Operator: `POST /api/v1/git-backups/site/run` with JSON `{}` returns 202
  (queued), 409 if already active, or 404 for an unknown ID. Poll the GET
  endpoint for completion. The run endpoint accepts only configured source IDs.
- Optional five-field cron uses the scheduler timezone. Omit for manual-only.
  Use a scheduler interval of 60 seconds or less. The queue is process-local;
  shutdown cancels pending operations. Missed runs are not replayed.

One repository runs at a time, up to 100 configured IDs and one job per ID.
The example shows default aggregate cache and per-run time budgets. Leave
space for temporary packs. If the cache fills, stop this lane and clear only
its disposable mirrors or raise the quota. Keep credentials and snapshots
outside the cache. The local destination is independent of existing worker
storage and retention policies. Do not share its cache between instances.

The Control Plane image includes Git and Git LFS. For GitHub use
`owner/repo` or `https://github.com/owner/repo.git`. For Azure use
`org/project/repo` or `https://org@dev.azure.com/org/My%20Project/_git/repo`.
The organization prefix is optional. Only the provider's own HTTPS host is
accepted. URL passwords, query strings and fragments are rejected. The catalog
stores the normalized name so either format uses the same history.
Public GitHub needs no token. For managed sources choose a provider secret
(the cloud catalog returns `secret:<id>` as its alias). Existing file aliases
and GitHub/Azure restoration PATs remain selectable. No token file is needed.

With one GitHub or Azure DevOps secret, the backup and restore forms use it
automatically. Existing backups retain their selection, including anonymous
GitHub access. Choose **GitHub público · sin token** to opt out for a public
source. Multiple credentials keep the selector visible; generic Git secrets
remain bound to their exact URL. Use **+ Crear secreto** when none exists.
**Probar conexión** (admin POST `/api/v1/git-backups/check` with `provider`,
`repository`, `credential`) probes read access without saving a source.
It does not verify LFS, write access or Restic. Use **Validar destino** for recovery.

Each URL has a separate bare cache. A first clone captures advertised refs;
later runs fetch and prune refs and download LFS objects for all refs. Submodule
repositories require separate entries. No checkout, platform metadata or
remote restore is performed during backup. A failed acquisition discards the affected cache,
not previously stored snapshots. Use a private, dedicated, quota-limited volume:
periodic logical-size checks are not a filesystem hard limit.

## Recovery

### Git recovery within or across providers

Create an **empty** GitHub or Azure Repos Git repository first. Do not
initialize it with a README, license or .gitignore. Either provider is
supported regardless of the source. Choose a different repository. Vaultline
does not create provider projects or repositories, overwrite existing refs,
or modify the source. Review the destination visibility and disable unwanted
CI triggers before restoring code.

The Control Plane restores a temporary mirror from Restic and prepares a clean
bare repository with branches and tags. It transfers reachable Git history
and LFS objects, not pull-request refs, issues, permissions or provider settings.
No worker, checkout or connection to the original remote is required. The
original HEAD branch is sent first; verify the default branch in the destination
SCM afterwards. The server can apply its own default-branch policy.

Every reference is create-only. If an upload is interrupted, protected refs
are rejected or the destination changes concurrently, inspect the remote before
retrying. LFS uploads or some refs may already exist. Vaultline never rolls
back by deleting remote data. A successful push requires matching remote refs.

Only administrators can initiate this workflow. In **Secretos → Crear secreto**
choose **Git · GitHub** or **Git · Azure DevOps**.
Then open **Backups Git → Historial y copias**, select a snapshot or the
latest copy, and click **Restaurar**. Choose GitHub or Azure DevOps.
History shows 25 snapshots per page with one set of actions for the selection.
The first page defaults to latest; other pages select their first snapshot by ID.
Provide the owner or organization, Azure project when applicable, repository
name and credential. Check the verified snapshot, branch count and tag count
before typing the exact displayed path and publishing. Use one encrypted provider secret
(`git:github` or `git:azure`) for both operations when appropriate. Permissions
are enforced by the server: grant only read for backup-only credentials and
write/LFS access when publishing. Never put tokens in repository URLs. An administrator with this permission can export source code
to any empty repository permitted by that PAT.

1. POST JSON `{"provider":"azure","repository":"org/project/repo","secret_id":"..."}`
   to `/api/v1/git-backups/{id}/snapshots/{ref}/cross-check`. For GitHub use
   `github` and `owner/repo`. The endpoint resolves latest or a full snapshot
   ID, checks the restored repository, checks remote emptiness and runs a Git
   dry run. It does not upload objects or guarantee branch-policy acceptance.
2. Confirm the exact destination within five minutes. POST
   `{"ticket":"...","confirm":"org/project/repo"}` to the same base using
   the returned full snapshot ID and `cross-restore` instead of `cross-check`.
   Use the same storage selector for both requests. This rechecks the destination
   and consumes the one-time validation. Never retry automatically after a
   timeout. The operation shares the bounded recovery lane with other Git jobs.

In **Backups Git**, select **Historial y copias**. Choose the current storage
or **Destino local anterior** if migrating from a local deployment. Use the
top row for the latest copy or a dated row for a specific version. **Código
ZIP** exports files and **Mirror ZIP + LFS** exports the bare repository.
The old local restore remains available via API only. Viewers only see dates
and IDs. If a profile is changed to another profile,
select the previous profile again to access its repository.

Use `GET /api/v1/git-backups/{id}/snapshots?offset=0` for 25 rows at a time.
The Control Plane resolves `latest` within the selected repository and Git
source tag, never across the whole Restic store. Use a full snapshot ID for
a repeatable selection. Append `?storage=legacy` to read the original local
destination after assigning a profile. Changing profiles does not move data.

Operators and administrators can append `/{snapshot}/code` or
`/{snapshot}/mirror` to the snapshots endpoint to download a ZIP.
Code is a Git archive of HEAD (including Git archive attributes); backed-up
LFS pointers are materialized. Mirror includes Git refs, history and LFS objects.
For a local restore POST an empty JSON object to `/{snapshot}/restore`.
Find the returned directory under `<cache>/restored/` on the Control Plane.
This never overwrites a previous restore, changes the working mirror or pushes
to a provider. Copy the result to a safe location before clearing the cache.

One recovery or backup runs at a time. A busy request returns 409.
ZIP files are staged under the shared cache quota and transferred in bounded
chunks. Temporary exports are removed after the transfer; local restores
remain until the operator removes them. Allow space for both mirror and ZIP.
Restic snapshot metadata is capped at 8 MiB per source; exceeding this limit
fails closed rather than returning an incomplete history.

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
the recovered state. Without a selected policy, manage retention separately.

### Generic Git transport

Use a full HTTPS clone URL (no embedded credentials), or an explicit
`ssh://git@scm.example.org:2222/team/project.git` URL. Path segments accept
letters, digits, underscores, dots, hyphens and tildes. SCP-style paths, HTTP,
queries, fragments, local paths and credential-bearing HTTPS URLs are rejected.
Use a trusted host. HTTPS requires a certificate trusted by the Control Plane.
SSH requires OpenSSH, a dedicated non-interactive private key and a verified
server public key (algorithm and base64 only). The temporary key and pinned
known-hosts file live outside the mirror; no agent or user SSH config is used.

For provider `generic`, the catalog's `repository` is the full clone URL and
`credential` is a Vaultline secret ID, not a file alias. Use a generic secret
scoped to `git:generic` for either operation on that exact URL. Existing
generic read and write scopes retain their original restrictions.
The encrypted JSON contains the exact `url` and either `username` and `password`
(HTTPS) or `private_key` and `host_key` (SSH). No credentials in URLs.
Changing a URL requires a matching secret. An unavailable or rotated secret
does not prevent access to existing snapshots. For the cross-check API use
the full target URL as `repository`, and repeat it exactly in `confirm`.
Only trusted Git and LFS services should be configured; constrain outbound
network access on the Control Plane. LFS requires compatible server support.

1. In **Secretos → Crear secreto**, choose **Git · Otro · Git genérico**. Paste the exact clone URL.
   For HTTPS enter a username and password/token. For SSH the username belongs
   in the URL; supply the server public key and a dedicated private key.
2. In **Backups Git → Agregar repositorio**, select **Otro · Git genérico**,
   enter that URL, select the read secret, storage profile and retention.
3. In **Historial y copias → Restaurar**, select **Otro · Git genérico**,
   enter a different, empty destination and select its write secret. Validate
   and confirm the full URL. The same history, ZIP options and recovery checks
   apply irrespective of the origin. No worker is involved.
