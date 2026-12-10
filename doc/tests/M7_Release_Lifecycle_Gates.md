# M7 - Release lifecycle gates

Status: **Pending - support decisions, scenarios, and release gates not enabled**

Parent: [Integration testing plan](GitHub_Actions_Azure_VM_Integration_Testing.md).
Dependency: [M6](M6_Nightly_Platform_Coverage.md).
Requested leads: release and domain owners; platform/signing/test/CI contribute.
Authorship: AI-assisted documentation.

## Objective and entry conditions

Qualify owner-defined upgrade, restart, interrupted-installation, and rollback
behavior on the approved release matrix. Decide downgrade support explicitly.
No test bypasses signing requirements or changes production release controls
without separate release-owner authorization.

## Activities

### 1. Define supported lifecycle transitions

- [ ] Record supported source/target versions, package/extension forms, OS and
  architecture, signed artifact sources, persisted state/configuration, and
  expected service/secure-channel behavior for each transition.
- [ ] Obtain D5 decisions on downgrade and rollback support. Distinguish:
  downgrade is installing an older supported version; rollback is restoring
  approved artifacts/state after a failed change. Neither is assumed safe.
- [ ] If unsupported, document the boundary, user-facing recovery guidance, and
  release-owner rationale; do not create a passing placeholder test.
- [ ] Define the assertion after each transition: actual running version/digest,
  service health, interception/metadata behavior, expected state compatibility,
  and absence of stale listeners/policy where relevant.

### 2. Design controlled scenarios and recovery

| Scenario | Activities and observable contract |
|---|---|
| OP01 reboot | Verify candidate identity and expected functionality after bounded reconnect, including after lifecycle changes. |
| OP02 upgrade | Install exact approved prior artifact; prove baseline; upgrade to exact candidate; verify running version, state, and health. |
| OP03 downgrade | Execute only supported combinations and verify older-version state compatibility; otherwise report approved unsupported scope. |
| OP04 network unavailable | Inject only approved guest-scope connectivity loss; require bounded failure, useful diagnostics, and independent cleanup. |
| OP05 host unavailable | Obtain domain-owner-supported injection mechanism and expected secure-channel behavior; unavailable capability remains a gap. |
| OP06 partial installation | Interrupt at a deterministic approved boundary, assert explicit failure, and exercise documented recovery. |
| OP07 service restart | Restart repeatedly/at approved boundaries and verify healthy interception without stale state or listeners. |
| OP08 rollback | Restore approved artifact/state set; verify outcome and explicit failure/recovery behavior if restoration itself fails. |

- [ ] Use deterministic hooks/barriers where needed rather than sleep-based
  race claims. Faults target disposable approved guests, never developer or
  production services, Azure hosts, or unrelated shared infrastructure.
- [ ] For each destructive case define preconditions, injection point, maximum
  impact, stop condition, recovery operator, and cleanup inventory.
- [ ] Review [setup](../../proxy_agent_setup/src),
  [extension](../../proxy_agent_extension/src), and existing
  [scenarios](../../e2etest/GuestProxyAgentTest/TestScenarios) at the implementing
  SHA before deciding where scenarios belong; reuse maintained helpers.

### 3. Establish signed and immutable release inputs

- [ ] Bind prior version and candidate to exact approved artifacts, version,
  architecture, SHA/digest, and signing provenance.
- [ ] Keep signing keys/production identities out of guests and orchestration;
  consume approved signed outputs rather than changing signing infrastructure.
- [ ] Prevent package/extension replacement from invalidating candidate identity.
- [ ] Track required signed cases separately from limited unsigned BVT.
- [ ] Select an exact release candidate build and trusted harness revision.
  Do not publish a release as a side effect of building tests.

### 4. Add explicit release evidence policy

- [ ] Define mandatory platform/transition rows, expected test manifest,
  exclusions, evidence retention/access, and allowable artifact age.
- [ ] Approve extended deadlines, token-renewal duration, resource lifetime,
  concurrency, diagnostic bounds, and incremental release-test costs.
- [ ] Integrate a truthful aggregate result: unsupported, unavailable, skipped,
  missing, canceled, or failed required cases cannot appear as passes.
- [ ] Define who may accept a documented exception and how it is recorded;
  tests and AI summaries never grant release approval.
- [ ] Retain first failures/retries and require ownership-safe cleanup even if
  installation, service recovery, or rollback fails.

### 5. Qualify the gate and operator response

- [ ] Execute each required transition on the approved matrix and verify
  artifact identity, compatibility, behavior, and final resource deletion.
- [ ] Deliberately fail one assertion, interrupt installation, and make recovery
  fail in a controlled case; verify explicit non-passing status and diagnostics.
- [ ] Test canceled/missing platform results and stale prior-version manifests.
- [ ] Have release/platform owners inspect actual evidence before authorizing
  any new release gating or exception process.

## Deliverables

Approved lifecycle/support matrix; deterministic scenarios; signed input
provenance; per-transition evidence; recovery runbook; release aggregate and
exception policy; unresolved host/signing/platform gaps.

## Validation and evidence

All rows are **Not run**.

| Case | Required assertion |
|---|---|
| OP01-OP08 | Each supported transition/fault meets its declared behavior or fails explicitly with approved recovery evidence. |
| OP09 | Every required OS/architecture has independent execution evidence and explicit signing status. |
| OP10 / V7 | Stale artifact/state/result identity cannot satisfy the current release candidate. |
| OP11-OP12 / V4-V5 | Duplicate release dispatch, cancellation, retry, and stale cleanup cannot corrupt another attempt. |
| V1 / V8-V9 | Missing/failed/recovery-failed cases remain non-passing; diagnostic collection is bounded and secret-safe. |
| Release policy / D5 | Required signed/support evidence is available; owner approval is separate from automated test success. |

Record exact command/workflow, UTC time, prior/candidate/harness identity, signed
artifact provenance, image/platform, transition and fault point, assertion,
failure/recovery result, and inventory/deletion evidence.

## Exit gate and handoff

- [ ] Release owner approves the exact support matrix and evidence policy.
- [ ] Required lifecycle/signed cases have execution evidence; unsupported or
  unavailable combinations cannot masquerade as success.
- [ ] Recovery limitations and operational ownership are documented.

Handoff is to the existing release process, not automatic publication/approval.
[M8](M8_Approved_PR_Execution_and_Required_Checks.md) is not a dependency of this
milestone and is not authorized by completing it.
