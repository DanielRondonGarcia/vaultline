# Entra SSO administration (#47)
Branch: feat/iam-entra-sso. Baseline ba7eae2. Delivery: ask-on-risk (~390 lines). Runner: pytest, browser.
## Specs
S1. “aqui en los ajustes debe de estar todo el apartado de parametrización del SSO” — Settings tab, admin access, encrypted persistence, preserve local login.
S2. “incluso con los roles predefinidos para el mismo” — map Entra app role values or group IDs to viewer, operator and admin with inline explanations.
S3. “agregar o dejar alli doc basica de como hacerlo, ejemplo de otra app:” — inline steps, callback and worked example, consistent with the supplied Settings and Entra screenshots.
## Tasks
- T1 S1-S3 — inline coupled configuration API and form, mapping delegated, independent auth verification required. Done 1be9ad9 (375 lines), independent verification passed. Risk 1, 2, 4.
## Log
L1. aqui en los ajustes debe de estar todo el apartado de parametrización del SSO, incluso con los roles predefinidos para el mismo, agregar o dejar alli doc basica de como hacerlo, ejemplo de otra app:
L2. Preserve one lab instance, no tenant access. RDD disabled. Existing role conflicts deny access.
L3. Regression RED: absent API/module and tab; GREEN: 363 tests, 299 subtests. Independent verification found conflicting secret operations; regression RED then fixed and rechecked with unchanged database on denial.
L4. Single Docker lab updated at 18470, SQLite backup and key copies verified on volume vl-iam47-data. Browser checked role suggestions, callback, rejected activation and hidden login button. No real tenant or production changes.
