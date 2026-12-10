# M3 - Manual Linux smoke

Status: **Pending - workflow and cloud qualification not performed**

Parent: [Integration testing plan](GitHub_Actions_Azure_VM_Integration_Testing.md).
Dependencies: [M1](M1_Isolated_Azure_Test_Foundation.md) and
[M2](M2_Harness_and_Result_Contract.md), both complete for applicable safety gates.
Requested leads: CI and Linux test owners; infrastructure supports qualification.
Authorship: AI-assisted documentation.

## Objective and entry conditions

Run an explicitly approved Ubuntu 24.04 x64 BVT from a protected manual workflow
using exact credential-free build artifacts and a separately trusted harness.
Do not enable push, nightly, release, or privileged PR triggers here.

Before any candidate VM, review M1/M2 evidence: least privilege, network/storage
access, durable ownership, fencing, independent cleanup, credential renewal, and
false-green prevention. Missing evidence is a stop condition.

## Activities

### 1. Prepare trusted build inputs

- [ ] Reuse the [build workflow](../../.github/workflows/reusable-build.yml)
  without Azure credentials and with `generate_release: false`.
- [ ] Verify actual Linux x64 package layout and required files at the current
  commit. Do not assume artifact names alone establish package validity.
- [ ] Create a manifest with repository/event/workflow, source SHA, run/attempt,
  artifact identity, version, architecture, per-file digests, and build result.
- [ ] Allow only eligible protected-branch builds; bind a candidate to an exact
  approved run/attempt, never "latest successful" or wildcard-first selection.

### 2. Implement the protected manual workflow

- [ ] Add a reviewed workflow using `workflow_dispatch` on the approved branch,
  protected environment, immutable external-action pins, explicit permissions,
  and checkout credential persistence disabled where unnecessary.
- [ ] Accept only allowlisted suite and exact candidate selectors; reject script
  fragments, arbitrary URLs/resource IDs, and unsupported images before login.
- [ ] Validate eligibility against trusted GitHub run metadata before Azure
  access, not solely against a candidate-provided manifest or checksum.
- [ ] Record trusted workflow/harness SHA independently of candidate SHA; execute
  orchestration from the reviewed protected revision.
- [ ] Use a Linux orchestrator and published E2E executable; do not substitute
  `dotnet test` for running scenarios.

### 3. Wire one bounded execution path

- [ ] Authenticate through M1 OIDC; assert subscription/region/scope and acquire
  the exclusive lane lease before provisioning.
- [ ] Preflight image version, approved SKU/architecture/quota, host features,
  access-control profiles, storage reachability, and budget limits.
- [ ] Upload verified inputs and trusted scripts with scoped guest access.
- [ ] Generate expected results; invoke only the approved Linux BVT on its
  disposable guest. Record candidate version/digest actually installed.
- [ ] Verify VM-agent readiness, installation, metadata behavior, reboot, bounded
  reconnect, post-reboot candidate health, and scenario completeness.
- [ ] Apply approved deadlines and VM limits. Parent proposals are one VM per
  lane, 60 minutes for smoke plus 15 each for diagnostics/cleanup; outer job
  timeout must exceed the total budget. Do not silently adopt larger limits.

### 4. Make completion and cleanup visible

- [ ] Use harness finalization and a separate `if: always()` cleanup job; both
  use durable inventory/generation ownership, not arbitrary job output IDs.
- [ ] Treat those paths as best effort after cancellation; retain M1 janitor.
- [ ] Verify resource/blob deletion before scope reuse; report cleanup failures
  as actionable failures, without exposing signed URLs.
- [ ] Add an always-running aggregate result check that requires every expected
  shard, manifest, and result. Missing/canceled work cannot satisfy it.
- [ ] Publish bounded sanitized JUnit/summary/provenance/exclusions/cleanup
  status; restricted raw evidence stays in approved Azure storage.
- [ ] Preserve infrastructure vs product vs cleanup classifications and every
  attempt's first failure. A successful retry must not erase the first attempt.

### 5. Execute controlled qualification

- [ ] Obtain operator approval for the selected candidate, limits, and fault
  schedule; record workflow/harness/candidate identities and UTC time.
- [ ] Execute the positive BVT and each negative case below using disposable
  scopes, synthetic secrets, and approved injection mechanisms.
- [ ] Use controlled hooks/barriers for race orderings, not arbitrary sleeps.
- [ ] Reconcile all residual resources and costs after every case, including
  intentionally canceled jobs.

## Deliverables

Protected manual Linux workflow, exact build/selection manifest, result and
cleanup summary, sanitized sample evidence, qualification records, and a
Linux operating/triage procedure. No automatic rollout is implied.

## Validation and evidence

All cases are **Not run**; source/configuration review is not cloud evidence.

| Case | Required observable assertion |
|---|---|
| Positive BVT / OP01 | Exact candidate passes selected Linux checks including reboot; expected results complete and owned resources deleted. |
| V1 | Failed assertion, zero selection, missing/duplicate/incomplete XML each makes harness/aggregate red with distinct reason. |
| V2 | Controlled denied provisioning produces infrastructure failure and partial-resource cleanup, not pass. |
| V3 | ARM/Storage renewal works after initial expiry; forced renewal failure is explicit and independent cleanup remains available. |
| V4 | Cancellation after VM creation still leads to janitor reclamation within approved bounds. |
| V5 | Retry/stale-cleanup ordering preserves new ownership and prevents stale result attribution. |
| V6 | Guest-equivalent request for another run's blob/input is denied. |
| V7 | Wrong repo/SHA/attempt/digest/architecture or ineligible build is rejected before candidate execution. |
| V8 / V9 | Synthetic secrets withheld; excess/malformed output bounded and reported without false pass. |
| V10 | Combined expiry, timeout, runner loss, retry, and stale-janitor sequence preserves isolation, durable inventory, and cleanup. |

For each case capture exact command/workflow URL or approved internal reference,
UTC time, content identities, image/kernel/size/region, assertion, outcome,
sanitized result, inventory/deletion evidence, and first failure/retry history.

## Exit gate and handoff

- [ ] Positive Linux BVT and required V1-V10 negative/recovery assertions have
  evidence; missing or failed checks block qualification.
- [ ] No unaccounted resources, false greens, unapproved grants, or leaked
  diagnostics remain. Owners accept Linux triage and operating cost.
- [ ] Supply the reviewed reusable contracts and qualification evidence to
  [M4](M4_Manual_Windows_Smoke.md).

On unsafe behavior, disable the manual entry point and reconcile owned resources.
Do not broaden permissions, bypass result checks, or weaken network policy merely
to obtain a green run.
