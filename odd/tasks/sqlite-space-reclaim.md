# Reclaim SQLite disk space automatically
Branch: `feat/sqlite-space-reclaim` · base `4f3f413` (nonce retention integrated) · separate local feature.
Checks: `python -m unittest discover tests`, isolated SQLite files and independent data-safety verification.

## Specs
- S1: “pero eso lo debería de hacer el sistema automaticamente”; “Implementar compactación automática segura”.
- S2: “Las bases existentes requieren una conversión inicial programada; después Vaultline devuelve espacio al disco por lotes.”

## Tasks
- T1 · S1–S2 · parallel disjoint writers, runtime bounded reclaim and offline conversion; independent seam verification · done · `24cfc36` offline converter, `9067614` runtime reclaim · Risk: item 1 (SQLite format conversion and reclaim).

## Log
- L1: pero eso lo debería de hacer el sistema automaticamente
- L2: Implementar compactación automática segura
- Agreed boundary: no inline production rebuild. New Control Plane SQLite files are prepared for incremental mode; existing SQLite files are left untouched at boot and get a one-time, opt-in maintenance conversion. No automatic overwrite, promotion or server deployment; runtime returns free SQLite pages to disk in bounded batches. In-memory backend is unchanged.
- Evidence: SQLite official docs (`sqlite.org/pragma.html#pragma_auto_vacuum`, `sqlite.org/lang_vacuum.html`) and isolated probe confirmed read-only `VACUUM INTO` after selecting incremental mode leaves source mode NONE and produces a shrinking INCREMENTAL copy; fetching all results from `incremental_vacuum(5)` drained exactly five free pages and shrank the actual file. Engram mirror pending (provider unavailable).
- Evidence: both focused writers observed RED before implementation and GREEN; final parent run discovered 68 focused tests on Windows (67 passed, symbolic-link case skipped). All 17 CLI tests passed on Ubuntu/WSL, including the POSIX 0600 staging and symlink checks. Independent Windows verification checked logical payload equality, source byte identity, auth floor, bounded transactions, and observed an actual 4,198,400-byte file reduction in the default pass on an isolated converted database. Full suite ran 1,764 tests (1,720 passed, 41 skipped, 3 failed); the same three failures reproduced on `4f3f413` (relay stderr warning and two pinned-Python checks).
- Delivery boundary: offline converter and runtime reclaim are separate local commits, each with its tests and operator docs. Both exceed the advisory size due to isolated file/permission and production-safety checks. Original implementation authorization excluded publishing and production maintenance. The owner later authorized one PR and a release; production deployment and database conversion remain excluded.
- Release follow-up (PR #43): both Linux CI runs failed on partial `incremental_vacuum` progress (1 vs 5, 770 vs 1024 pages, 746 vs 4 coordinator batches). The runtime now refills partial progress inside one bounded transaction per sub-batch, exits on no progress, and rolls back a failed sub-batch. Deterministic tests reproduced all three failure classes before the fix. Final local checks: Ubuntu with real requirements, 47 passed; Windows, 46 passed and one symlink-privilege skip. Independent targeted verification confirmed atomic rollback and the existing page/acquisition limits. The failing WSL setup attempt was isolated and replaced by a clean temporary environment.
- Release follow-up 2: GitHub CPython 3.11 correctly reclaimed the requested pages but returned no Python rows for its zero-column pragma. Removed the private cursor-row metric, while still draining the cursor for execution; tests continue to assert exact page and file effects and bounded attempts. An empty-result mock requires draining to produce progress. Final focused Windows run: 48 tests discovered, 47 passed and one POSIX-only case skipped; that POSIX case passed in the earlier Ubuntu run.
