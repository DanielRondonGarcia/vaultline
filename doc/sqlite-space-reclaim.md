# Reclaim Control Plane SQLite space with an offline conversion

An existing Control Plane SQLite database only shrinks after a one-time, opt-in
offline conversion: `python -m src.control_plane.sqlite_reclaim` preflights the
database and prepares a compacted, validated `auto_vacuum=INCREMENTAL` (mode 2)
candidate copy. The command never replaces the original, never promotes
anything, and never touches running services — promotion of the candidate stays
a manual operator step. After a database is in mode 2, the runtime reclaims
space in bounded batches (covered by the runtime side of this feature; that
documentation links here).

## Quick path

1. **Back up first** — take and verify a backup of the SQLite file before any
   step below; the conversion reads the original without writing it, but the
   backup is your recovery point.
2. **Stop every Control Plane process** — the tool cannot prove the service is
   stopped, and `--offline-confirmed` does not prove it either; only you
   control that. Keep everything stopped until promotion is done.
3. **Preflight** (read-only, metadata only):
   `python -m src.control_plane.sqlite_reclaim preflight --source /path/control_plane.db`
   Preflight runs identity markers, PRAGMAs and sidecar checks only — no
   integrity_check and no table scans — so it is safe to run repeatedly, even
   on huge installations. Full content checks happen in prepare.
4. **Prepare the candidate** (explicit, fully offline required):
   `python -m src.control_plane.sqlite_reclaim prepare --source /path/control_plane.db --destination /path/control_plane.incremental.db --offline-confirmed`
   After the offline confirmation and a successful disk-space check, prepare
   performs the full source validation (`integrity_check`, identity/replay
   metadata reads) that preflight deliberately skipped
5. **Verify and promote manually** — the tool validates the candidate
   (`auto_vacuum=2`, `integrity_check` ok, identity/replay metadata equal,
   source bytes unchanged) and publishes it with an atomic no-overwrite link;
   the final rename/move onto the live path is your manual step, described
   below.

## Plan headroom

| Topic | Decision |
|---|---|
| Free-space estimate | Conservative: source file size × **1.5** (`RECLAIM_HEADROOM_FACTOR`). The check refuses to start below this floor. |
| Stage location | The candidate is staged inside the destination directory and published atomically; the estimated headroom covers staging plus the copy. |
| Promotion window | A short maintenance window; conversion of a multi-GB file is I/O bound (a streaming read of the source plus the copy). |

## What the tool accepts and refuses

| Check | Behavior |
|---|---|
| Source identity | Requires the real Control Plane markers: the `schema_meta` table (with the row `key='schema_version'`) and the `dvb_auth_schema` marker table (major 2). Supported legacy databases without the newest nonce tables are accepted. |
| Source file type | Must be a regular file; symbolic links, directories and devices are refused — pass the real file path. |
| Hot sidecars | Any ambiguous `-wal`/`-shm`/`-journal` sidecar content is refused with instructions; the tool **never removes sidecar files** and never deletes your data. Resolve them yourself after stopping all processes. |
| WAL journal mode | Sources still in WAL journal mode are refused (no safe offline proof for that lifecycle): checkpoint (`PRAGMA wal_checkpoint(TRUNCATE)`) and switch the file to `journal_mode=DELETE` from one temporary writable connection, then retry. |
| Destination | Explicit, must not exist (no overwrite, even on a collision after the preflight), must not be the original, must be on an existing directory, and needs the headroom above free. |
| Permissions | On POSIX the candidate is chmodded to `0600` before publication; on Windows keep/verify restrictive ACLs when you promote it. |
| Staging reservation | The staging file is reserved **atomically, empty and private** (`O_CREAT\|O_EXCL`, POSIX `0600`, inside the destination directory), so no private SQLite contents ever exist under default umask/ACL modes during the copy; `VACUUM INTO` then fills the already-reserved empty file and a non-empty reservation is refused (fail closed). |
| Publishing | `os.link` atomic create-only publish; on filesystems without hard links the run fails while keeping the **already-validated, private staging file** for your inspection — never promote it onto an existing file. Nothing is ever written under the destination name after a failed publish. |

## Rejected-file recovery

- Wrong type or identity, WAL/sidecar refusal, low space, or collision: the
  original is untouched (the tool re-reads its SHA-256 before every publish),
  nothing is published under the destination name, and the reserved staging
  scratch (`.sqlite-reclaim-staging-*`) is deleted automatically — except on a
  **publish collision** (hard links unsupported or the destination appeared
  during the run), where the already-validated, private staging copy is kept
  in place for your inspection: never rename it onto an existing file.
- Fix the reported problem (see the table) and rerun; every step is idempotent.

## Manual promotion (operator action only)

The tool never replaces data and no command in this document is run for you.
With every Control Plane process still stopped, keep the original safe and move
the candidate into place, for example on POSIX:

```text
mv /path/control_plane.db /path/control_plane.db.pre-reclaim
mv /path/control_plane.incremental.db /path/control_plane.db
```

or with a rename/move of your choice on Windows. Only after the promoted file
is verified (`PRAGMA integrity_check` → `ok`, `PRAGMA auto_vacuum` → `2`)
should the pre-reclaim copy be archived or removed per your backup policy.

## Validation you can re-run

```text
python -m src.control_plane.sqlite_reclaim preflight --source /path/control_plane.incremental.db
```

plus, at the SQLite level: `PRAGMA integrity_check`, `PRAGMA auto_vacuum`
(expect `2`), `PRAGMA freelist_count` (expect `0`), and the `schema_meta`
`schema_version` row. The tool prints file sizes, pragma facts and paths only;
it never prints table rows, credential material or database payloads.

## What changes inside the database

- Schema, tables, rows, stored keys and encrypted values are unchanged content;
  encryption/material outside the file (session key files, secret-codec keys
  and their key versions) is untouched.
- Access is decided by the same file permissions story as before: candidate
  `0600` on POSIX / your ACLs on Windows; nothing is made more readable.
- A VACUUM rebuild can renumber implicit ROWIDs and reset autoincrement
  counters beyond the maximum stored id; Control Plane tables use explicit
  TEXT primary keys, but audit any external tooling that relies on raw ROWID
  continuity before promoting.

## Checklist

- [ ] Backup taken and verified.
- [ ] Every Control Plane process stopped (and kept stopped until promotion).
- [ ] `preflight` reports `preflight: ready`.
- [ ] `prepare` succeeded and printed the candidate facts (`auto_vacuum 2
      (INCREMENTAL)`, source unchanged).
- [ ] Candidate verified again (`integrity_check` ok), permissions kept.
- [ ] Manual promotion done; old file archived; mode-2 database now reclaimed
      by the runtime in bounded batches.

## Next step

- Runtime bounded reclaim: see the runtime side of this feature (links back
  here).
- SQLite background: [VACUUM INTO](https://sqlite.org/lang_vacuum.html) and
  [auto_vacuum pragma](https://sqlite.org/pragma.html#pragma_auto_vacuum).
