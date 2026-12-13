# Workflow and UI coverage

Apply this reference when the selected work changes product UI, role permissions, onboarding or a user journey, or when the user asks to audit those areas. It is not a universal gate for infrastructure, library or other work without a user interface. For a small UI change, a short mapping and focused journey check may be enough. For a whole-product audit, use the [portable prompt](../assets/workflow-ui-audit.md).

## Establish the intended and actual products

Read current goals, repository instructions, accepted plans and later decisions. Record precedence: active requirement, inferred prerequisite, proposal, deferred or excluded. Do not revive superseded permissions or deferred business policy. An inferred lifecycle need is a finding to explain, not permission to implement it.

Identify the real entry point, mounted pages, role/scoping rules, flags, legacy surfaces and separate prototypes. Verify deployment equivalence when available; otherwise say exactly which checkout/environment was inspected. Record source revisions or hashes, observation time and uncommitted work. Do not count an unmounted component, backend endpoint or demo fixture as a usable live control.

## Trace both directions

For each in-scope goal, follow the actual lifecycle. A useful checklist is:

`discover → create/import → identify/authorize → assign/configure → perform → review/decide → hand off → complete → correct/retrieve history`

Adapt or omit stages to fit the product. Start with an empty account/organization as well as a populated fixture. Every prerequisite needs a named actor and an achievable path. If users can manage an existing object but cannot create or obtain one, either the journey is incomplete or an intentional operator handoff must be explicit. A deliberately restricted bootstrap is not automatically a defect.

Then work backwards from the UI. Inventory distinct controls by role, page/tab/dialog and meaningful state: visible label, intended effect, actual handler/API, persisted result, prerequisites, feedback, next step and recovery. Group repeated row controls but preserve distinct permissions and state variants. Inspect navigation, filters, selectors, fields, bulk actions, pagination, exports and destructive actions, not just primary buttons.

Check old/new model projections and duplicate surfaces. A shortcut to one editor may be useful; two editors that disagree on the current state need attention. Separate dead source code from visible dangling UI. Recommend retain, consolidate, relabel, replace or retire with reasons. Retiring a control never implies deleting its original records.

## Save proportional acceptance evidence

Reuse original acceptance IDs. Add a reviewable table, extending an existing traceability artifact if one exists:

| Criterion/use case | Requirement authority | Actor and start state | UI path and prerequisites | Persistent outcome and next actor | Current coverage | Check/evidence |
|---|---|---|---|---|---|---|
| Existing ID | Current source or labeled inference | Scoped role; empty/populated state | Actual mounted controls | Versioned result and discoverable handoff | UI / partial / API-only / operator-only / absent / deferred / unverified | Source hash; browser or API check; provider limitations |

For an implementation package, include relevant creation/setup and handoff acceptance in the authored plan **before** execution. Check adjacent roles and compatibility surfaces. Do not silently add requirements or adapters to a frozen runner contract. If new gaps appear outside the selected package, record them and use the existing change/approval process; complete the already authorized work without expanding its scope.

For an audit-only request, deliver findings, evidence and workflow-ordered remediation. Do not scaffold or start implementation workers just because a report recommends repairs. Ordinary read-only inspection and isolated synthetic checks do not require a fresh permission question unless another applicable instruction actually requires one.

## Check the meaningful states

Choose tests based on the changed workflow and risk:

- First use: empty account/organization, missing parent record, unassigned identity and unavailable prerequisite.
- Real path: visible entry → action → persisted result → reload → next actor's discoverable task. Do not seed away the exact prerequisite being evaluated.
- Scope: representative permitted and denied roles, assignment boundaries and the same authorization on history.
- State: stale input, retry/uncertain provider result, completed/cancelled/past record, new round/revision and multi-page evidence.
- Navigation: return path, deep link, narrow viewport and keyboard/focus behavior where relevant.
- Compatibility: legacy entry points and summaries agree with the new state or clearly explain a deliberate distinction.

A successful click or response code is not sufficient when the downstream view still shows the wrong state. Label source-reviewed, browser-observed, persisted end-to-end, mocked-provider, historical and fresh-live evidence separately. Reproducing a defect is a successful audit check, not a passing feature acceptance gate. Never claim exhaustive coverage from a representative suite.

Use isolated synthetic data where possible. Preserve originals and human decisions under the project's evidence policy; make derived AI results attributable and separately versioned. Do not disclose credentials, private invitation links, personal data or sensitive logs in artifacts. Avoid production writes, messages, paid inference, consent, migrations or deployment unless applicable user authority covers those actions. A discovered gap is not new authority.

## Completion review

Ask, in the saved review rather than by repeatedly interrupting the user:

1. Can the intended actor reach the outcome from an achievable initial state?
2. Can they satisfy prerequisites without undocumented API/operator intervention?
3. Does every exposed control have a current purpose, correct permissions/state and understandable result or recovery?
4. Can the next actor find and complete their part, and can authorized users retrieve the original evidence?
5. Do the old/new UI, records and summaries agree? Which surfaces should remain, merge or retire?
6. Which checks were actually performed, against which source/environment, and what remains unverified or explicitly deferred?

Record incomplete answers honestly. This practice is documentation and acceptance-authoring guidance. It does not add a runtime capability, override fixed parent gates, invalidate existing bundle receipts or upgrade pinned generated bundles.
