# Bound worker nonce retention
Branch: `fix/worker-nonce-retention` · base `36ecc58` (release `4.3.0`) · delivery: local only.
Checks: signed-worker authentication, isolated SQLite maintenance batches, CI-equivalent test suite, independent replay-safety verification.

## Specs
- S1: “porfa, ajsuta el sistema para ello” — refers to the immediately preceding proposal: “Primero corregiría la acumulación: conservar los registros recientes necesarios para la protección contra reenvíos y eliminar los vencidos por lotes. Después mediría cuánto espacio quedó libre dentro de SQLite y planificaría la compactación para devolverlo al disco.”

## Tasks
- T1 · S1 · Context backstop writer; bounded nonce-retention policy, runtime integration, tests and operational notes · done · `d83ceb1` · Risk: item 2 (signed-request replay protection; deletes expired security records).

## Log
- L1: porfa, ajsuta el sistema para ello
- Read-only incident evidence: the deployed 4.3.0 code writes one nonce per signed worker request and removes them only on worker deletion; the oldest and newest rowids span about 141 million, while stored job logs after prune are about 45 MiB. This is not a production change or a command to compact the database.
- Technical decisions: bound history without indexing or scanning the legacy table at startup. Preserve the full replay window, including timestamps accepted at the future edge, and fail closed for timestamps whose nonce evidence was retired. Limit write transactions and automatically handle existing and new rows. SQLite will reuse pages; no automatic VACUUM. Separate linked worktree preserves the user's branch and untracked work. Engram mirror pending; the provider was unavailable.
- Evidence: worker observed RED and GREEN at normal and fractional cutoff boundaries. Parent: 100 focused tests, 12 subtests, `git diff --check` clean. Independent isolated probes verified inclusive signing skew, floor and rollback safety across instances, concurrent claims, legacy startup with 200k rows, batching limits and continued progress. Verifier used Python 3.14 because the original venv was temporarily unavailable in its process; the parent and writer ran the focused tests on Windows Python 3.12. Full suite: 1,677 passed, 40 skipped, 3 failed; all three (relay stderr warning and two pinned Python checks) were reproduced on base `36ecc58`.
- Runtime and safety tests are one deployable slice despite exceeding the advisory review size. Before rollout, monitor lock contention and maintenance logs. Older versions do not honor the persisted replay floor; see the downgrade warning in the deployment guide.
- Release follow-up (PR #42): CI installs only runtime dependencies and uses `python -m unittest discover tests`. The initial nonce suite failed to import without pytest; with pytest present, local unittest discovered zero tests (exit 5). Converted all 21 cases to unittest, preserving their names and assertions without changing production code, the workflow or dependencies. Parent confirmed 21 discovered tests passed via unittest; worker confirmed pytest also runs all 21 with 7 passing subtests.
