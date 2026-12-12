# Audit goals against the usable product

Use this prompt with the project's current goals, repository instructions and deployment access. Replace the bracketed inputs; unknown values may be established by inspection. It authorizes an audit and review artifacts, not product changes or external side effects.

---

Audit **[project/product]** at **[checkout and environment]** for workflow completeness and UI drift. The authoritative goals are **[request, requirements, plans and decisions]**. The roles are **[known actors, or discover them]**. Audit scope is **[whole product or selected journeys]**. Publish artifacts to **[location; publishing authority, if any]**.

First establish what is actually running. Identify entry points, routes, roles, feature flags, deployed version, uncommitted changes, prototypes and legacy surfaces. Bind evidence to source revisions/hashes and observation time. Do not count an API, test fixture, screenshot, prototype or unmounted component as a working user-facing feature. State when deployed equivalence or authentication cannot be verified.

Reconstruct the current requirements in precedence order. Later explicit decisions can supersede older plans. Separate active requirements, necessary prerequisites inferred from a goal, proposals, explicitly deferred work and exclusions. Ask only for consequential unresolved meaning; continue independent inspection. Give use cases stable IDs and cite their source. Do not invent policy to make the audit pass.

For each goal, follow the whole lifecycle:

**entry → create/import → identify and authorize actors → assign/link → configure → perform → review/decide → hand off → complete → correct/archive/retrieve evidence**.

Adapt that sequence to the product; omit inapplicable steps. Start at a genuinely empty account or organization as well as a populated fixture. For every prerequisite, name who creates it and the actual UI path they use. “Manage an existing item” is incomplete if its intended user cannot create or obtain that item. Operator-only setup is acceptable when deliberate and documented; distinguish it from an accidental gap. Cross-role handoffs must show how the next actor discovers and completes their task.

Inspect each role's pages, tabs, dialogs and contextual states. Inventory every distinct control family: navigation, buttons, links, fields, filters, selectors, bulk actions, pagination, exports and destructive actions. For each, record:

- Visible label and location; roles and record states that expose it.
- Intended outcome; actual handler/API; persisted result and evidence/history.
- Prerequisites and whether users can satisfy them through the UI.
- Result feedback, return path, next actor/action and failure recovery.
- Whether it works, is incomplete, misleading, duplicated, obsolete, unreachable, intentionally restricted or unverified.

Inspect both directions: requirements with no usable UI, and UI with no current goal or reachable outcome. Follow controls through persisted state and downstream summaries; a successful click or HTTP 200 is insufficient. Check disagreement between old/new data models, stage names, aggregates and duplicated editors. Distinguish a useful shortcut or compatibility surface from a conflicting duplicate. Recommend retaining, consolidating, relabeling, replacing or retiring each problematic surface; never delete historical records to simplify the UI.

Exercise representative journeys with isolated synthetic data where feasible. Include empty and populated states, first-time and returning users, scoped roles, invalid/stale submissions, partial provider failure, completed/cancelled/past records, multiple pages of history and narrow-screen navigation. Exercise the visible path rather than seeding away the prerequisite under investigation. Identify what is source-reviewed, browser-observed, persisted end-to-end, mocked, historically evidenced or still unverified. Run appropriate existing checks when useful; do not claim full coverage from a happy-path suite.

Preserve originals, submissions and human decisions according to project policy. Keep AI derivatives separately versioned and attributable. Inspect both access to originals/history and access restrictions. Do not expose credentials, session links, personal data or sensitive logs in audit artifacts. An audit is not authorization to send messages, use paid inference, grant live consent, modify cloud resources, migrate data or deploy; use existing explicit authority only when applicable to the requested scope.

Deliver:

1. A plain-language verdict: can each intended actor achieve the stated goals today, and where are the first blockers?
2. A requirement/use-case matrix: ID, requirement source/status, actor, start/preconditions, terminal outcome, real UI path, backend/persistence, coverage classification, evidence, gap/priority.
3. A role/page/tab/control inventory, including meaningful state variants and old/new overlaps. Keep machine-readable observations alongside the readable assessment when useful.
4. Findings ranked by user impact, with reproduction, expected/actual behavior, source/deployment evidence, affected roles and a concrete remedy. Label hypotheses and policy questions; distinguish confirmed defects from usability judgments.
5. A workflow-ordered remediation plan with prerequisites and acceptance scenarios. Include creation/onboarding and cross-role handoffs before downstream enhancements. Do not implement it unless requested.
6. Checks performed and their results, known omissions and real-provider/operator checks still needed. State the audited environment and source revision explicitly.

Before calling future UI work complete, update the traceability matrix and verify the changed journey from an achievable starting state to a persistent outcome and next-actor handoff. Check existing roles and adjacent legacy surfaces; resolve or explicitly track exposed controls that cannot produce their promised outcome. Keep deferred items visible without expanding the authorized scope. Use durable evidence and original acceptance IDs; do not mark an entire workflow complete because one component or API passed.

---

For an implementation task, append: “Implement only **[approved use-case/finding IDs]**. Preserve unrelated work and data. Treat the matrix and journey checks as reviewable acceptance evidence, and report remaining gaps.”
