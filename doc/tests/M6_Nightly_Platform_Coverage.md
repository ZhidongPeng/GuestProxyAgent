# M6 - Nightly platform coverage

Status: **Pending - platform expansion and schedule not approved or executed**

Parent: [Integration testing plan](GitHub_Actions_Azure_VM_Integration_Testing.md).
Dependency: [M5](M5_Protected_Main_Smoke.md).
Requested leads: platform and budget owners; test/CI/release owners contribute.
Authorship: AI-assisted documentation.

## Objective and entry conditions

Expand qualified smoke into a selected nightly OS/architecture matrix with
measured capacity, diagnostic usefulness, cost, and explicit coverage gaps.
Do not treat every existing test map as supported or executed coverage.

## Activities

### 1. Approve a bounded coverage matrix

- [ ] Inventory [test maps](../../e2etest/GuestProxyAgentTest/TestMap) and actual
  package outputs; map each proposed row to maintained scenarios and an owner.
- [ ] Select specific Linux distributions, Windows versions, and ARM64 rows.
  Record image publisher/offer/SKU/version, guest architecture, VM SKU, package
  artifact, suite, host profiles, signing requirements, and expected exclusions.
- [ ] Separate a pinned reproducible lane from a latest-image compatibility
  lane; record the exact resolved image/kernel/build in either case.
- [ ] Classify unimplemented, unsupported, unavailable, and intentionally
  excluded rows explicitly; do not turn omissions into successful coverage.
- [ ] Reopen D1/D4/D5 when new sizes/images, retention, signing, or host features
  change the approved envelope.

### 2. Prepare regional and architecture capacity

- [ ] Verify regional SKU restrictions, regional/family vCPU quota, image access,
  Marketplace terms, and GPA host-feature availability for each row.
- [ ] Approve an architecture-specific size allowlist and bounded fallback
  policy; no silent cross-architecture or expensive unrestricted substitutions.
- [ ] Verify ARM64 package digests/layout and actual guest architecture.
- [ ] Keep orchestration OS aligned with current map/script selection: Linux
  orchestrator for Linux, Windows for Windows, including ARM64 guests.
- [ ] Revalidate Windows signed-artifact availability for every newly added
  version/architecture; x64 evidence cannot certify ARM64 signing or kernel load.

### 3. Scale scheduling without weakening isolation

- [ ] Enable the approved nightly schedule on the trusted protected workflow;
  choose an exact eligible build, not a mutable "latest" package selector.
- [ ] Define policy for delayed schedules and absent/failed builds; report
  unavailable coverage rather than replaying stale successful results.
- [ ] Allocate exclusive scopes/leases per permitted concurrency unit; prove
  run/attempt/platform separation and stale-generation fencing still hold.
- [ ] Budget job concurrency and inner VM concurrency together; include overlap
  with main smoke and release jobs.
- [ ] Set explicit per-suite deadlines, renewal duration, lease absolute
  lifetimes, diagnostic bounds, and shared infrastructure capacity.
- [ ] Approve longer bounds for extended suites rather than silently bypassing
  the smoke limits or allowing heartbeats to renew forever.

### 4. Qualify each matrix row and shared behavior

- [ ] Run each approved row manually before scheduling it, verifying exact
  package, install/metadata/reboot expectations, results, exclusions, and cleanup.
- [ ] Re-run critical failure/renewal/ownership tests for changed boundaries;
  do not assume Linux x64 proves a new OS/architecture.
- [ ] Test overlapping nightly/main runs and controlled cancellation/retry;
  validate no cross-run writes or deletion.
- [ ] Measure run duration, diagnostic volume/truncation, cleanup latency,
  VM-hours, storage/network charges, and maintenance burden.
- [ ] Review diagnostic usefulness with platform owners, not just compliance
  with byte limits. Retain sanitized representative samples internally.

### 5. Define matrix operations and reporting

- [ ] Publish per-platform status, exact image/build/kernel, signing status,
  expected/actual counts, candidate/harness identity, and cleanup outcome.
- [ ] Make required nightly-row absence non-passing; keep compatibility-lane
  policy explicit rather than hiding failures behind a green aggregate.
- [ ] Define row quarantine/removal approval and follow-up; no silent
  `continue-on-error` or skipping to improve reported pass rates.
- [ ] Assign platform-specific triage owners and per-lane cost alerts.

## Deliverables

Approved matrix and schedule; pinned/latest lane policy; quota/size/signing
records; per-platform qualification results; measured duration/diagnostic/cost
report; updated runbook and escalation ownership.

## Validation and evidence

All rows are **Not run**.

| Case | Required assertion |
|---|---|
| OP09 platform qualification | Every enabled row has exact OS/kernel/architecture/package evidence and truthful exclusions. |
| V1 / V7 | Missing platform results and wrong/stale artifacts are rejected, not substituted with another row's evidence. |
| V3 | ARM and Storage renewal lasts through each newly approved maximum duration. |
| V4-V6 / OP11-OP12 | Overlap, cancellation, retries, stale janitor, and blob boundaries preserve scope isolation. |
| V8-V9 | New platform logs remain useful, bounded, sanitized, and truthfully marked when truncated/unavailable. |
| Capacity / cost | Actual peak concurrency, quota use, runtime, cleanup, and regional charges fit the approved budget. |

Record exact workflow/command, UTC time, matrix/version/configuration, content
identities, assertions, all attempts, resource reconciliation, and measured cost.
No prices, quotas, kernel compatibility, or ARM64 results are verified here.

## Exit gate and handoff

- [ ] Every enabled row has execution evidence and ownership; unavailable rows
  are visible and cannot count as qualified.
- [ ] Owners approve measured cost, diagnostic bounds, concurrency, and schedule.
- [ ] Supply the supported matrix and gaps to
  [M7](M7_Release_Lifecycle_Gates.md). M8 remains an independent M5-based choice.

On capacity/cost/isolation failures, stop new expanded runs and reconcile owned
resources while preserving already-qualified smoke controls and janitor service.
