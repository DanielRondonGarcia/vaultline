# Manual backup versions (issue #45)
Branch: `feat/manual-backup-versions` from `origin/master`; delivery: `ask-on-risk` (local only).
Test runner: `.venv/Scripts/python.exe -m unittest`; initial worker slice forecast: under 400 authored changed lines.

## Specs

S1. Add a **Manual backups** workflow entirely in the Control Plane UI. For a logical backup target representing a device or system, an authorized operator can upload an exported file or paste configuration text to save as a file. Preserve uploaded bytes and allow an optional change-ticket reference and note.

S2. The Control Plane validates access and coordinates bounded, temporary handling of the submission. A worker writes an actual Restic snapshot using the target storage profile and rclone-backed repository. Publish the version only after Restic confirms the snapshot ID. Reuse target retention policies without overwriting previous versions. Do not store the configuration permanently in the Control Plane database or include it in job payloads, logs, email, or audit records.

S3. Show version history by target, with uploader, timestamp, and change metadata. Let authorized users download the exact file from a selected snapshot. Where teams require isolated access, scope downloads to the authorized target and use separate repositories at the storage access boundary; do not rely on tags to isolate repository credentials.

S4. From the Control Plane UI, upload two different exports to one target. Both appear as separate Restic-backed versions after confirmation, and downloading the older version returns its original bytes.

S5. Paste configuration text and download it as a file from its version history.

S6. A failed backup does not appear as an available version. An unauthorized user cannot submit to or download from a target, and configuration contents are not included in operational records or notifications.

S7. Bulk import of historical exports, visual diffs, and restoring configuration directly to a device are out of scope for the first version.

## Tasks

- T1 — S1–S4, S6 (worker write boundary only) — parent inline — done — `372a6ce5b58f05659e25a7da1a0bcd156a939343`. Risk: item 2 (configuration content must not enter process arguments, logs or exception details).

## Log

- L1: Necesito que empeice a implementar este feat https://github.com/DanielRondonGarcia/vaultline/issues/45
- L2: Begin with the isolated worker-side Restic write boundary and prove recoverability of its output with real Restic/rclone. Do not expose a runnable UI or job yet. Remaining feature work: authorized target and staging/dispatch integration, metadata and confirmation lifecycle, target-scoped downloads and retention, then Control Plane UI and end-to-end acceptance checks.
- L3: RED: `.venv/Scripts/python.exe -m unittest tests.test_manual_backup_runtime -v` exited 1 (adapter missing). GREEN: same command exited 0 (5 tests, including two real Restic 0.18.1/rclone 1.73.3 cases). Independent verification in scratch passed 5 focused tests and 28 boundary assertions; no blockers. Runtime behavior: only binary stdin carries the export; a full snapshot ID is returned only after successful Restic confirmation. Rollback boundary: remove `manual_backup_runtime.py` and its test; no existing workflow calls the adapter yet.
- L4: Windows CPython 3.12.13 full suite exited 1 (1773 tests, 3 failures, 41 skipped). Replaying all three failures in an unmodified archive of `ec5aec02` reproduced them: pinned runtime mismatch, f-string diagnostic mismatch, and a `SyntaxWarning` polluting relay stderr. WSL setup job-2 failed before tests because argument conversion erased the scratch path; job-3 built CPython 3.11.17 but the local compiler lacked the OpenSSL and libffi development headers. Job-4 verified the SHA-256 of the GitHub Actions Ubuntu 24.04 asset, and the pinned CPython 3.11.17 runtime/startup checker and all 5 focused tests passed. Its full suite exited 1 (1773 tests, 2 failures, 33 skipped): two pre-existing relay tests strip the environment and the relocated shared Python binary could not load libpython without LD_LIBRARY_PATH (exit 127). Job-5 changes the binary's search path only inside the scratch copy to use its sibling lib directory, tests startup with an empty environment, and reruns the two relay cases followed by the suite.
- L5: Job-5 exited 0: pinned runtime and Control Plane startup check passed, both relay tests passed, and `python -m unittest discover tests` passed (1773 tests, 33 skipped). Both new source files in the verified scratch copy were compared byte-for-byte with the working tree before staging. Staged whitespace checks passed. Only the first worker unit is complete; the Control Plane workflow and full issue acceptance are not implemented.
