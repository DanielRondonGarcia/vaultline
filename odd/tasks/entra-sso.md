# Entra ID SSO (#47)
Branch: feat/iam-entra-sso, baseline 29d0d8c. Delivery: ask-on-risk, ~390 authored lines. Runner: Python unittest / pytest.
## Specs
S1. “bien, ahora sí, implementa el IAM con SSO de Entra ID, manteniendo la autenticación local”
S2. “Allow administrators to configure the tenant and application and map Entra groups to the existing admin, operator and viewer roles.”
S3. “Validate the identity and tenant before granting access. Deny access if no authorized role is mapped. Preserve per-target restrictions, including manual backup permissions.”
S4. “Document setup, callback configuration, sign-out and recovery. Keep credentials and tokens out of logs.”
S5. “Test local-only and hybrid sign-in, unauthorized users, invalid or expired responses, and role-based access. Distinguish isolated test results from verification against a real tenant.”
## Tasks
- T1 S1-S5 — inline, single coupled authentication flow; mapping delegated for unfamiliar auth; independent verification required (risk 2, 5). Done: db422d6, 357 changed lines. Native review disabled.
## Log
L1. bien, ahora sí, implementa el IAM con SSO de Entra ID, manteniendo la autenticación local
L2. S2-S5 from issue #47. Deployment-based configuration; no live tenant access. RDD disabled globally.
L3. RED: missing Entra flow. GREEN: 361 tests, 299 subtests (test_entra_sso, user management/reset, dispatch, manual target API/service, UI states). Both Compose config -q checks and git diff --check passed. Synthetic keys and loopback only. No real tenant, production, or full suite.
L4. Required odd-verify gpt-5.6-sol unavailable (unknown model). Await user approval for gpt-6.2-sol medium before independent verification and commit.
L5. “sí, dale, usa gpt-6.2-sol para la verificación”
L6. Independent isolated checks passed S1-S3/S5. S4 parser rejection leaked callback query before path assignment. Regression RED, corrected request-line redaction, 362 tests and 299 subtests passed. Independent S4 recheck passed (505, 303 and successful signed callbacks). No real tenant, browser, or full suite.
