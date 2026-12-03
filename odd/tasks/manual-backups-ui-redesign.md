# Manual backups UI redesign
Branch: `feat/manual-backup-versions`; delivery: local only (no publishing); verify focused UI checks plus the pinned CPython 3.11.17 WSL suite before deploying to local Docker.

## Specs

S1. “aqui toca mejorar la UI, es enredado, primero la lista de los tarjets, osea los manuales, y alli seleccionado si cambia a modo de presentación de ese solo item, historial de cambios, versiones, descripciones, etc y cargar o ver versiones o nueva version”

S2. The manual backups page shows the targets list first (“ Targets manuales”); selecting one switches to a single-target view showing its history of changes, versions, descriptions/ticket/note, and the actions to view versions, upload a new version, and manage it.

S3. Existing behaviors are preserved: no configuration content, repository identities, snapshot IDs or job logs rendered in the UI; roles (admin management, operator/viewer members); disabled targets read-only history; 16 MiB client-side ceiling; download links to the authorized per-version route.

## Tasks

- T1 — S1–S3 (list-first navigation with routes `#/manualbackups` and `#/manualbackups/:targetId`, single-target detail view rendering history/tickets/notes, upload and management panels inside the detail, back navigation) — parent with delegated writer — done — `7eaf500`. Risk: item 3 (consumes the existing manual-backup API surfaces; existing menus/roles pinned).

- T2 — S1–S3 (full pinned suite and local Docker deployment) — parent — done — deployment verified against `7eaf500`.

## Log

- L1: aqui toca mejorar la UI, es enredado, primero la lista de los tarjets, osea los manuales, y alli seleccionado si cambia a modo de presentación de ese solo item, historial de cambios, versiones, descripciones, etc y cargar o ver versiones o nueva version
- L2: Chosen UX: default page = targets list (plus "Crear target manual" collapsed). "Historial" opens `#/manualbackups/:id` showing only that target: header (status/version count), upload panel (archivo/texto), ticket/note table, admin management accordion. List rows keep admin metadata columns. Back returns to the list. Keep `loadPageData`/history/hash integration and all existing invariants.
- L3: Delegated to a background writer (T1, S1–S3) with test-first detail-route checks; parent owns review, WSL pin suite and Docker rebuild afterwards.
- L4: T1 implemented by the delegated writer: list-first default, `#/manualbackups/:id` detail route integrated with hash routing, upload/management/history reused verbatim, scoped empty states, disabled read-only; doc updated. RED observed (6 failing detail-route cases) then GREEN. Writer initially broke a test_ui_states extraction span by growing the manual block (Windows CreateProcess 32K limit on `node --eval`), root-caused and fixed by relocating the manual block; advisory: keep Node scripts file-based as growth continues.
- L5: Independent verification: authorized combined suite 247/250 with only pre-existing restic sandbox failures (reproduced at clean baseline); 21/21 own probes pass covering S1–S3 invariants. Follow-up added two durable regression tests (list-first default; deep-link detail with two newest-first downloads; back navigation restores the list). UI suite 26/26 OK twice.
- L6: The pinned WSL verification passed (job-51: 2,157 tests, 33 skipped, exit 0), and the tested source, tests, and docs were compared byte-for-byte before the `7eaf500` work-unit commit. This is the separate local delivery boundary for the redesign; no push or PR.
- L7: Local Docker rebuilt and recreated both services without deleting volumes (job-52); Control Plane, worker, and Redis were healthy. The running Control Plane HTML matched the verified checkout byte-for-byte and `7eaf500` after line-ending normalization. `/healthz` returned `{"ok": true}`. Anonymous `/` redirects to login, so deployed asset verification used the running container; UI behaviors were checked through the independent authenticated test fixture.
