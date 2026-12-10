# M2 - Harness and result contract

Status: **Pending - proposed implementation activities; tests not executed**

Parent: [Integration testing plan](GitHub_Actions_Azure_VM_Integration_Testing.md).
Dependency: [M0](M0_Environment_and_Operating_Contract.md).
Requested leads: test and component owners; contributors: infrastructure/security.
Authorship: AI-assisted documentation.

## Objective and entry conditions

Make the existing E2E executable safe to invoke from a bounded cloud workflow.
M2 development can run in parallel with [M1](M1_Isolated_Azure_Test_Foundation.md).
Actual identity/storage checks require the approved M1 environment; no candidate
VM is permitted until applicable M1 and M2 safety gates pass.

The source navigation below identifies implementation locations, not completed
changes. Recheck them at the implementing commit and follow
[testing requirements](../../.ai/testing-requirements.md). The executable is not
a conventional `dotnet test` scenario suite.

## Activities

### 1. Define explicit execution inputs and manifests

- [ ] Extend the [entry point](../../e2etest/GuestProxyAgentTest/Program.cs) and
  [map selection](../../e2etest/GuestProxyAgentTest/Utilities/TestMapReader.cs)
  with allowlisted suite/platform/scenario selection; do not edit maps at runtime.
- [ ] Validate all input before cloud access, including exact package/version,
  architecture, authorized resource scope, and run/attempt identity.
- [ ] Produce expected shard/scenario/test IDs and approved exclusions before
  execution; reject empty or duplicate selections.
- [ ] Record candidate SHA/digests separately from trusted harness/workflow SHA.
  Do not deserialize arbitrary resource IDs or script paths into privileged work.

### 2. Replace fixed tokens with proven renewal

- [ ] Replace the fixed environment-token credentials in
  [TestSetting](../../e2etest/GuestProxyAgentTest/Settings/TestSetting.cs) with an
  explicitly configured credential path compatible with the approved runner.
- [ ] Request the correct ARM and Storage audiences; handle expiry and
  cancellation without logging credentials or signed URLs.
- [ ] Validate the underlying GitHub federation/session renewal over the longest
  approved run, not merely the SDK interface or first `azure/login`.
- [ ] Test ARM and Storage independently after initial token expiry. If renewal
  cannot be demonstrated, block rollout and revise the authentication design.
  Explicit failure and independent cleanup are necessary failure handling, not
  a substitute for required renewal evidence.

### 3. Make lifecycle ownership compatible with M1

- [ ] Adapt [VMBuilder](../../e2etest/GuestProxyAgentTest/Utilities/VMBuilder.cs)
  so preallocated mode never deletes/recreates its group or creates groups
  outside the assignment. Preserve a separately approved dynamic mode only if
  required; do not infer permission from existing implementation.
- [ ] Accept the M1 exclusive lease/generation and persist creation intent/full
  resource IDs in durable inventory as resources are provisioned.
- [ ] Replace short random-only naming with collision-resistant run/attempt/
  shard/scenario correlation respecting Azure name limits.
- [ ] Use approved networking without implicit public IPs, and explicitly
  approved sizes/architecture. Reject unapproved fallback SKUs.
- [ ] Bound provisioning/agent readiness, retries, reboot reconnect, diagnostics,
  and deletion; cancellation must reach awaited operations.
- [ ] Adapt [VM cleanup](../../e2etest/GuestProxyAgentTest/Utilities/VMHelper.cs)
  and [scenario cleanup](../../e2etest/GuestProxyAgentTest/TestScenarios/TestScenarioBase.cs)
  to delete only matching inventory-owned children under generation fencing.
- [ ] Await cleanup and report residual resources; keep M1 janitor authoritative
  after runner loss. Do not rely on deployment age or fire-and-forget deletion.

### 4. Narrow guest storage access

- [ ] Change [StorageHelper](../../e2etest/GuestProxyAgentTest/Utilities/StorageHelper.cs)
  from broad container grants to short-lived per-blob operation-specific access.
- [ ] Separate input/output boundaries. Guests may read their script/package and
  write only their assigned outputs, not list/delete runs or overwrite inputs.
- [ ] Align SAS validity with delegation-key expiry and bounded step duration.
- [ ] Verify [Run Command](../../e2etest/GuestProxyAgentTest/Utilities/RunCommandRunner.cs)
  output/append behavior under the exact narrowed grants; do not widen them
  silently when output collection fails.

### 5. Fail closed on incomplete results

- [ ] Update [orchestration](../../e2etest/GuestProxyAgentTest/GuestProxyAgentScenarioTests.cs)
  and the entry point to return nonzero for failed assertions, provisioning
  errors, timeouts, empty selections, unexpected skips, and missing/duplicate/
  malformed/incomplete results.
- [ ] Reconcile actual IDs/counts with the expected manifest. XML existence,
  harness compilation, and a completed job are not success evidence.
- [ ] Preserve approved exclusions as exclusions, never executed passes.
- [ ] Classify product, infrastructure, cancellation, and cleanup failures
  separately; none may produce a passing integration run.
- [ ] Enforce VM concurrency inside the executable independently of GitHub job
  concurrency. Bound artifact extraction, parsing, polling, retries, and uploads.
- [ ] Retry only approved transient infrastructure errors, retaining first
  failures and unique attempt identities; never retry assertions until green.

### 6. Bound and sanitize diagnostic output

- [ ] Emit phase transitions, test counts, platform, candidate/harness identity,
  failure category, elapsed time, and cleanup state as structured useful evidence.
- [ ] Keep raw logs in restricted Azure storage. Sanitize a bounded subset before
  GitHub publication and report missing evidence when sanitization fails.
- [ ] Enforce byte/event/time limits during collection; report truncation and
  dropped events. Do not download unlimited output and trim only afterward.
- [ ] Test synthetic token/SAS/metadata-like values without using real secrets.
- [ ] Apply approved retention. Parent proposals (10 MiB sanitized / 100 MiB raw
  per scenario, 14 / seven days) are not measured or approved defaults.

## Deliverables

Reviewed harness changes; execution/ownership/result schemas; focused regression
tests; documented invocation and configuration; renewal/blob-access evidence;
bounded diagnostic samples; migration notes for existing harness users.

## Validation and evidence

All checks are **Not run**. Choose actual focused commands in the implementation
work item after inspecting project/test support; do not invent passing commands.

| Case | Required assertion / environment |
|---|---|
| V1 result contract | Local tests reject failed/empty/missing/duplicate/malformed/incomplete evidence with nonzero exit; valid complete fixture passes. |
| Ownership / V5 | Controlled lease event orderings deny stale deletion and mismatched inventory; group survives; partial creation remains discoverable. |
| V3 credential renewal | Approved cloud tests make ARM and Storage operations succeed after initial token expiry over maximum duration; expiry failure remains explicit. |
| V6 scoped blobs | Approved cloud tests deny cross-run access and trusted-input writes; Run Command-compatible output grants work. |
| V8 redaction | Synthetic secret markers never appear in published output; rejected payload is withheld with actionable reason. |
| V9 bounds | Excessive logs, oversized/malformed results, and hung operations stop within approved bounds without false pass. |
| Concurrency / cancellation | Active VM count never exceeds the approved harness limit; canceled work is joined/bounded and cleanup state is durable. |

Record command/workflow, UTC time, content SHA, target, assertion, result, first
failure/retry, and cleanup evidence. Local mocks do not prove Azure renewal,
storage semantics, or janitor recovery.

## Exit gate and handoff

- [ ] Focused result/ownership/bounds tests pass; directly affected existing
  behavior and configuration compatibility are checked.
- [ ] ARM/Storage renewal and scoped blob tests pass in the approved environment.
- [ ] Preallocated-group safety, inventory/fencing, diagnostics, and independent
  cleanup integration satisfy M1/M2 contracts.
- [ ] Supply approved invocation/schema, known exclusions, exact harness SHA,
  and evidence to [M3](M3_Manual_Linux_Smoke.md).

Any missing safety gate blocks first BVT. Preserve failures and unknowns rather
than treating a compiled executable or initial authentication as qualification.
