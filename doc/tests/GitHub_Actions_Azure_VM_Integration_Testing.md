# GitHub Actions integration testing on Azure VMs

Status: **Proposal - owner review and Azure environment approval required**

Date: 2026-12-09

Source inspection baseline: `1a00e81fbc0b5e70a53fb6565584f58d6ed05db4`

Authorship: AI-assisted design requested by the repository user.

This document proposes an implementation, not an enabled workflow or a record of
successful tests. No Azure resources were created to prepare it. All milestones
are pending; recommended options and numeric defaults are not owner approvals.

## 1. Goals and scope

Run repeatable integration tests against real Azure guests using packages built
from this GitHub repository. Reuse the existing E2E executable rather than build
a second VM test framework.

| ID | Design acceptance criterion |
|---|---|
| AC1 | Define orchestration, identities, networking, artifacts, results, diagnostics, cleanup, and cost boundaries. |
| AC2 | Distinguish observed repository behavior from proposed changes and executed evidence. |
| AC3 | Define dependency-ordered implementation milestones with deliverables, owners, and measurable exit gates. |
| AC4 | Make failed, incomplete, empty, canceled, or unavailable tests distinguishable from successful execution. |
| AC5 | Require isolated candidate execution, ownership-safe cleanup, and explicit authorization before cloud rollout. |

These are proposed implementation acceptance criteria. The current request
authorizes documenting the design, not enabling Azure execution or changing
repository controls.

Out of scope:

- Production subscriptions, customer workloads, credentials, or incident logs.
- Production signing infrastructure changes or bypasses.
- Replacing unit tests, static checks, or existing release approval.
- Approving all PR code for privileged execution.
- Claiming that every operational scenario already has a suitable test.

## 2. Existing implementation and gaps

The following observations describe source at the baseline, not executed results.

| Component | Observed behavior | Design consequence |
|---|---|---|
| [Reusable builds](../../.github/workflows/reusable-build.yml) | Produces Windows/Linux x64 and ARM64 artifacts. | Reuse builds with release generation disabled; verify exact artifact packaging before wiring downloads. |
| [E2E project](../../e2etest/GuestProxyAgentTest/GuestProxyAgentTest.csproj) and [entry point](../../e2etest/GuestProxyAgentTest/Program.cs) | .NET 10 executable taking configuration, results directory, package path, version, and optional `arm64`. | Build/publish and invoke the executable; `dotnet test` is not scenario execution. |
| [Scenario orchestrator](../../e2etest/GuestProxyAgentTest/GuestProxyAgentScenarioTests.cs) | Starts selected scenarios concurrently, catches aggregate exceptions, and writes JUnit reports. Entry point does not explicitly return a failing result code. | Add bounded concurrency and explicit failed/incomplete/empty exit semantics. |
| [Map reader](../../e2etest/GuestProxyAgentTest/Utilities/TestMapReader.cs) and [settings](../../e2etest/GuestProxyAgentTest/Settings/TestSetting.cs) | Select maps and guest scripts based on orchestrator OS. | Initially run Linux orchestration on Linux and Windows orchestration on Windows, even for ARM64 guests. |
| [VM builder](../../e2etest/GuestProxyAgentTest/Utilities/VMBuilder.cs) | Creates resource groups, can delete an existing group, creates networking/public IPs, and configures GPA host settings. | Adapt lifecycle ownership before using preallocated groups; define explicit networking and host-feature preflight. |
| [Run Command runner](../../e2etest/GuestProxyAgentTest/Utilities/RunCommandRunner.cs) | Runs guest scripts using blob URLs and checks execution state and exit code. | Reuse remote execution; no inbound SSH/RDP is required. |
| [Credentials](../../e2etest/GuestProxyAgentTest/Settings/TestSetting.cs) | Return access tokens supplied through environment JSON; do not acquire or refresh tokens. | Introduce and validate a refresh-capable authentication path for long runs. |
| [Storage helper](../../e2etest/GuestProxyAgentTest/Utilities/StorageHelper.cs) | Generates container-scoped SAS with all permissions, requesting seven-day SAS expiry but a one-day delegation key. | Use short-lived operation-specific blob access; usable lifetime cannot exceed the delegation key. |
| [Resource naming](../../e2etest/GuestProxyAgentTest/Settings/TestScenarioSetting.cs) | Uses a short random suffix for group names and storage prefixes. | Introduce run/attempt/shard/scenario ownership and collision-safe names. |
| [VM cleanup](../../e2etest/GuestProxyAgentTest/Utilities/VMHelper.cs) and [scenario cleanup](../../e2etest/GuestProxyAgentTest/TestScenarios/TestScenarioBase.cs) | Scenario cleanup attempts deletion; startup cleanup is fire-and-forget and checks deployment age. | Replace with ownership-aware cleanup and independent expiration reconciliation. Direct SDK-created resources need not have deployment records. |
| [BVT](../../e2etest/GuestProxyAgentTest/TestScenarios/BVTScenario.cs) | Covers installation/validation, metadata access, and reboot, with OS-specific differences. | Reuse for smoke coverage, but preserve explicit platform exclusions. |

Windows BVT does not enable the secure channel in the same manner as Linux,
because enabling GPA can install an extension that overwrites the private
package. Local-IP binding coverage is also excluded pending official signed
eBPF artifacts. Passing unsigned Windows BVT is not production-signing evidence.

## 3. Recommended architecture

```text
GitHub Actions: credential-free build jobs
  -> immutable candidate packages + build manifest

GitHub Actions: protected integration environment
  -> trusted orchestration workflow and harness
  -> Azure OIDC authentication
  -> preflight and acquire isolated execution scope
  -> disposable Azure VM per selected scenario
       -> install candidate package
       -> execute scripts through Azure Run Command
       -> reboot/reconnect and validate
       -> write scoped diagnostic blobs
  -> verify complete results, publish sanitized summary
  -> cleanup and verify deletion

Independent Azure-side scheduled janitor
  -> reconcile expired run-owned resources and blobs
  -> report deletion failures/orphans
```

Keep the GitHub runner separate from the VM under test. Agent installation,
network interception, service changes, and reboot must not destroy the
orchestrator's execution channel or credentials.

Start with GitHub-hosted Linux and Windows orchestrators. If policy requires
private storage endpoints or private-only control connectivity, use separate
ephemeral Azure-hosted orchestrators with approved network access. Do not turn
test guests into self-hosted GitHub runners. An Azure-hosted orchestrator must
also be ephemeral, isolated from candidate guests, and included in cost/cleanup
controls.

## 4. Triggers and coverage

| Trigger | Initial intended coverage | Authorization |
|---|---|---|
| Pull request | Existing credential-free builds/unit/static checks | No Azure identity |
| Manual dispatch from protected branch | Ubuntu 24.04 x64 BVT, then Windows Server 2022 x64 BVT | Protected environment approval |
| Push to protected `main` | Same smoke matrix after rollout gates pass | Restricted branch/environment policy |
| Nightly | Selected Linux distributions, Windows versions, and ARM64 | Approved schedule and budget |
| Release candidate | Supported-platform matrix and explicitly selected lifecycle/signing scenarios | Release-owner approval |

Manual dispatch inputs should select an allowlisted suite and exact candidate
build run, not arbitrary scripts, image identifiers, shell fragments, or Azure
resource IDs. Validate inputs before requesting Azure access.

Do not grant automatic privileged execution to PRs, including same-repository
PRs. The initial lane accepts protected-branch build artifacts only. A later
approved-PR lane must separately define eligible build events, exact PR head
SHA, repository identity, reviewer authorization, and stale-approval handling.
Do not execute PR-controlled workflow or harness code with `pull_request_target`.
Artifact completion or a matching name alone is not a trust decision.

Do not make the matrix required for merge until completeness, false-green
prevention, availability, cleanup, and operating ownership are demonstrated.
Branch protection changes require separate owner authorization.

## 5. Identity and trust boundaries

Use GitHub OIDC federation instead of stored Azure client secrets or certificates.
Configure a protected GitHub environment such as `azure-integration`, restrict
its deployment branches, and bind federation to the exact repository/environment.
Environment protection must also prevent use from unauthorized workflow refs.

- Set GitHub token permissions explicitly; grant `id-token: write` only to jobs
  that need Azure authentication.
- Pin external actions to reviewed immutable commits, following repository style.
- Run workflow/harness code from a reviewed protected SHA, recorded separately
  from the candidate SHA.
- Disable unnecessary checkout credential persistence.
- Mask credentials and signed URLs; do not place them in job outputs/artifacts.
- Test guests receive no orchestration credentials, production identities,
  signing keys, or production network access.
- Candidate payloads remain untrusted even when the harness is trusted.
- Guest blob access must not permit reading other runs, changing results for
  another scenario, or modifying shared scripts/packages.

Use a dedicated non-production test subscription. Recommended permission model:

| Identity | Proposed authority | Explicit exclusions |
|---|---|---|
| Bootstrap/provisioning administrator | Precreate isolated execution scopes, role assignments, policies, storage, janitor | Not a normal test-job identity |
| Orchestrator | Required VM/network/Run Command lifecycle within assigned scope; only necessary discovery reads | No Owner, role assignment write, or production access |
| Storage identity/permissions | Required data-plane access and delegation-key permission at the necessary scope | No account keys or unrelated storage access |
| Janitor | Enumerate approved test inventory; delete expired owned resources and scoped blobs | No generic name/prefix-based deletion outside approved scopes |

Prefer preallocated per-lane resource-group scopes with exclusive run leases.
The current harness must be adapted: it must neither delete the preallocated
group nor create groups outside its assignment. It may delete only recorded
run-owned children. A separate bootstrap process owns the group itself.

Resource-provider registration, subscription/SKU discovery, image access, and
delegation-key operations may require permissions above a resource-group or
container scope. Enumerate these explicitly during implementation; do not
silently broaden to subscription Contributor. Dynamic per-run resource groups
are an alternative only with separately approved subscription-level authority.

Replace fixed environment tokens with an explicitly configured refresh-capable
credential. Verify renewal for both ARM and Storage audiences over the maximum
run duration. An initial OIDC login or refreshable SDK interface alone does not
prove that the underlying session can renew for that duration.

## 6. Networking and platform preflight

No inbound SSH/RDP is needed. Prefer test subnets without guest public IPs, with
explicit outbound connectivity such as an approved NAT gateway and explicit
deny-inbound policy. This requires changes to the current VM builder.

Allow only required destinations: Azure VM agent/Run Command dependencies,
artifact storage, required package repositories, and product host endpoints.
Preserve Azure platform requirements and GPA access to IMDS/WireServer; network
policy must not accidentally invalidate the scenario being tested. Do not assume
Run Command works without a healthy VM agent and its required connectivity.

GitHub-hosted runners cannot directly use a private-only blob endpoint without
approved connectivity. Either approve a reachable authenticated storage endpoint
with scoped access, or select an Azure-hosted private orchestrator. Public
endpoint reachability must not mean anonymous blob access.

Before creating resources, check:

- Approved subscription, location, resource scope, lease, and remaining budget.
- Provider registration, region/SKU availability, architecture and vCPU quota.
- Marketplace terms and access to any shared gallery images.
- Required GPA host-feature availability and access-control profiles.
- Storage reachability/permissions from orchestrator and guest.
- Windows eBPF prerequisites and signed-artifact availability for selected cases.

Select VM size and architecture explicitly; log the resolved choice. Do not
silently substitute another architecture or an expensive unrestricted SKU.
Pin image versions for reproducible lanes and record kernel/build versions.
Use a separate latest-image lane for forward-compatibility detection.

## 7. Build provenance and artifact transport

Build without Azure credentials, reusing the existing reusable build with
`generate_release: false`. Do not publish a release as a side effect of testing.

Each build manifest should identify repository, event, workflow identity,
source SHA, run ID/attempt, platform, package version, artifact identity,
per-file SHA-256 digests, and build outcome. Verify the manifest against trusted
GitHub run metadata before downloading or executing the candidate.

For cross-run downloads, select the exact approved run/attempt and expected
artifact identity. Never use "latest successful" or wildcard-first selection.
Checksums establish payload identity, not trusted authorship; eligibility and
provenance checks are separate. Verify all required files exist and match the
expected architecture and package layout.

Upload verified packages and trusted scripts into isolated storage. Scope guest
SAS grants to individual blobs and required operations: read for scripts/packages,
only necessary write/append for output. Expiration must cover the bounded step
plus an approved margin, with no unnecessary list/delete permissions. Confirm
that scoped grants work with Run Command's output/append behavior.

Use separate input/output boundaries so a compromised guest cannot overwrite
trusted inputs. Treat guest output as untrusted data; do not execute it, expand
it as shell syntax, or use embedded URLs to expand collection scope.

## 8. Execution and result contract

Each shard follows:

1. Validate inputs and artifact provenance without cloud credentials.
2. Authenticate, run preflight, and acquire an exclusive execution-scope lease.
3. Persist an ownership inventory before and during provisioning.
4. Create the VM and wait for provisioning/VM-agent readiness.
5. Install the exact candidate package and execute the selected scenario.
6. Handle reboot and bounded reconnect using the external orchestrator.
7. Collect bounded diagnostics and validate result completeness.
8. Delete owned resources/blobs, verify deletion, and release the lease.

Add explicit suite/map/scenario selection instead of mutating checked-in maps
at runtime. Generate an expected scenario/test manifest before starting. The
JUnit builder can remain the reporting format, but XML presence is not success.

The executable must return nonzero for failed assertions, provisioning failures,
timeouts, unexpectedly skipped tests, missing/duplicate results, an empty suite,
or incomplete execution. Do not count optional exclusions as executed coverage;
declare them in the expected manifest before the run.

Record product failures separately from infrastructure failures, cancellation,
and cleanup failures, but none is a passing integration run. A separate
always-running aggregate check must confirm every expected shard completed
successfully. Missing/canceled shards and absent manifests fail closed.

Suggested initial defaults, subject to quota/cost approval:

- Matrix: two lanes maximum; `fail-fast: false`, `max-parallel: 2`.
- Harness: at most one active test VM per lane.
- Smoke scenario: 60-minute deadline, followed by up to 15 minutes each for
  diagnostics and cleanup; an outer job deadline greater than the total budget.
- Broader scenarios: separately approved deadlines, not silent increases.
- Retry only bounded transient infrastructure failures; preserve the first
  failure and all attempt identities. Never retry assertions until green.

GitHub concurrency limits only jobs, not scenarios inside the executable.
Enforce both levels and bound retries, polling, uploads, and artifact extraction.
Avoid automatic in-progress cancellation until janitor recovery has been proven.

## 9. Diagnostics and evidence

Record repository/run/attempt/shard/scenario IDs, candidate and harness SHAs,
package digest, image version, kernel/build, architecture, size, region, phase
transitions, test counts, durations, failure category, and cleanup state.

Publish a sanitized GitHub summary with JUnit results, platform exclusions,
artifact provenance, and cleanup status. Log lifecycle progress and actionable
failure categories rather than unrestricted script output.

Raw logs may contain SAS URLs, metadata responses, credentials, or guest data.
Keep raw diagnostics in restricted Azure storage; do not publish them to public
GitHub artifacts. Redact and inspect a bounded diagnostic set before upload;
failed sanitization must withhold the payload and report that evidence is
unavailable, not silently report collection success.

Proposed initial limits: 10 MiB sanitized diagnostics per scenario, 100 MiB raw
diagnostics per scenario, 14-day sanitized retention, and 7-day raw retention.
Apply byte/event/rate limits during collection, not only after download. Report
truncation, dropped-event counts, and missing evidence explicitly. Owners must
approve retention and validate that these unmeasured limits remain useful.

Use blob lifecycle rules and GitHub artifact retention settings. Neither logs
nor artifacts may be the sole record of resources requiring deletion.

## 10. Resource ownership, cleanup, and cost

Use deterministic correlation IDs plus collision-resistant resource names,
respecting Azure naming limits. Record full identifiers in a durable inventory.
Tags should identify repository, run, attempt, shard, scenario, owner marker,
creation time, expiration, and lease/inventory reference. Tags are correlation
evidence, not a substitute for RBAC or exclusive ownership.

Cleanup layers:

1. Harness `finally` cleanup.
2. Separate workflow cleanup job using `if: always()`.
3. Independent Azure-side scheduled janitor and orphan alerting.

The first two are best-effort after cancellation, runner loss, or GitHub outage.
The janitor must work without the original runner or GitHub being available.

For leased preallocated groups, delete only inventory-recorded children whose
ownership still matches; never delete the group. For an approved dynamic-group
mode, delete only a dedicated group with validated run ownership.

The janitor validates allowed scope, exact owner marker, expiry, inventory, and
lease generation before deletion. Use atomic lease/generation checks and block
scope reuse until old cleanup is reconciled; a tag read followed by deletion
alone does not prevent a stale janitor from deleting a retry's resources.
Require heartbeat renewal plus an absolute maximum lifetime so a stuck run
cannot renew forever.

Proposed defaults: 10-minute janitor cadence and 4-hour absolute smoke-resource
lifetime. Alert if deletion remains incomplete 30 minutes after expiry. Require
these bounds to be demonstrated in an approved environment before automation.
Broader suites need explicit longer leases, not implicit exemptions.

Verify deletion of VMs, disks, NICs, public IPs if used, and temporary blobs.
Shared NAT/storage infrastructure must have a separate owner and budget.
Report cleanup failures as actionable run failures with restricted inventory
references, not secret-bearing URLs.

Bound spend with approved SKUs/regions, VM concurrency, hard run/resource
deadlines, quotas, and janitor controls. Azure budget alerts are notifications,
not spending caps. Estimate:

```text
monthly cost =
  sum(runs * VM hours per selected scenario * regional VM price)
  + disks + explicit outbound networking + storage/transactions
  + diagnostics + any Azure-hosted orchestrators/shared infrastructure
```

No prices or monthly budget are verified by this design.

## 11. Operational coverage plan

All rows below are proposed coverage, **Not run**. Use explicit supported
behavior or an owner-approved exclusion; do not infer coverage from a green job.

| ID | Scenario | Proposed assertion / stage |
|---|---|---|
| OP01 | Reboot | Candidate remains installed and healthy; selected metadata requests work after bounded reconnect. Smoke BVT, OS-specific. |
| OP02 | Upgrade | Install approved prior version, update to candidate, verify actual running version and health. Extended/release lane. |
| OP03 | Downgrade | Verify compatibility if supported; otherwise declare downgrade unsupported with release-owner rationale. |
| OP04 | Network unavailable | Bounded timeout and explicit failure; diagnostics and independent cleanup survive runner/guest connectivity loss. Hardening gate. |
| OP05 | Host unavailable | Define supported fault-injection method and expected secure-channel behavior with domain owner; capability currently unknown. |
| OP06 | Partial installation | Interrupt at a controlled installation boundary, then verify explicit failure and documented recovery. Extended lane. |
| OP07 | Service restart | Restart candidate service and verify healthy interception without stale listeners/state. Extended lane. |
| OP08 | Rollback | Exercise documented artifact/state restore or explicitly scope unsupported combinations. Release lane. |
| OP09 | OS variation | Report each image/kernel/architecture separately and preserve Windows signing/coverage exclusions. Every lane. |
| OP10 | Stale state | Reject old results/artifacts and expired ownership; never attribute earlier attempts to the current run. Hardening gate. |
| OP11 | Duplication | Duplicate dispatch/retry cannot overwrite another attempt or delete reused scopes. Hardening gate. |
| OP12 | Concurrency | Enforce both job/VM limits; race cleanup against retry using controlled lease transitions. Hardening gate. |

## 12. Implementation milestones

### Detailed activity guides

The following companion guides expand the milestones into ordered activities,
owner responsibilities, deliverables, validation evidence, and handoff gates.
They are planning checklists, not executed runbooks or approval records.
Use M0 to record an already selected internal test subscription and region;
their existence does not authorize workflow access or fault injection.

| Milestone | Detailed guide |
|---|---|
| M0 | [Environment and operating contract](M0_Environment_and_Operating_Contract.md) |
| M1 | [Isolated Azure test foundation and GitHub connection](M1_Isolated_Azure_Test_Foundation.md) |
| M2 | [Harness and result contract](M2_Harness_and_Result_Contract.md) |
| M3 | [Manual Linux smoke](M3_Manual_Linux_Smoke.md) |
| M4 | [Manual Windows smoke](M4_Manual_Windows_Smoke.md) |
| M5 | [Protected-main smoke](M5_Protected_Main_Smoke.md) |
| M6 | [Nightly platform coverage](M6_Nightly_Platform_Coverage.md) |
| M7 | [Release lifecycle gates](M7_Release_Lifecycle_Gates.md) |
| M8 | [Approved PR execution and required checks](M8_Approved_PR_Execution_and_Required_Checks.md) |

Every milestone is **Pending**. Roles are requested responsibilities, not assigned
people or approvals. Runtime implementation requires its own scoped review,
focused tests, independent Guardian checkpoints, and authorized Azure execution.

| ID | Milestone / dependencies | Deliverables | Exit gate | Requested owner |
|---|---|---|---|---|
| M0 | Approve environment and operating contract; no dependencies | Resolve D1-D7; name owners; choose subscription/region, suites, budget, identity and network boundaries | Written approval for cloud scope and fault-injection tests; no secrets committed | Repository, infrastructure, security/privacy, test, release, budget owners |
| M1 | Establish isolated test foundation; M0 | Bootstrap scoped groups/storage/network, OIDC, RBAC, policies, durable inventory/leases, janitor and alerts | Approved synthetic resource/cancellation tests show least privilege, expiry, deletion verification, and no cross-run deletion | Infrastructure + security owners |
| M2 | Harden harness and result contract; M0 | Explicit selection, manifests, refresh-capable credentials, failure exit codes, bounded concurrency/timeouts, scoped SAS, lease-aware lifecycle, sanitized bounded diagnostics | Focused local tests reject empty/failed/missing/duplicate results and ownership mismatch; credential and blob tests pass in approved environment before first BVT | Test + component owners |
| M3 | Implement manual Linux smoke workflow; M1, M2 | Protected trusted workflow, exact build provenance, Ubuntu 24.04 x64 BVT, summary and cleanup jobs | Approved Linux BVT passes; injected assertion/provisioning/missing-result failures turn check red; token-expiry, cancellation, retry and stale-janitor tests satisfy section 13 | CI + Linux test owners |
| M4 | Add manual Windows smoke; M3 | Windows orchestrator, Server 2022 x64 BVT, explicit signed-artifact/coverage reporting | Approved Windows run and negative-path evidence; exclusions visible, no claim of untested signed behavior | Windows test + signing/release owners |
| M5 | Enable protected-main smoke; M3, M4 | Automatic approved-branch trigger, operational runbook, aggregate check | Proposed qualification: 10 consecutive eligible smoke runs per lane with complete results and zero unaccounted resources; negative-path gates already satisfied; owner approves operating cost | Repository + CI owners |
| M6 | Expand nightly coverage; M5 | Selected Linux/Windows versions, ARM64 sizes/artifacts, reproducible/latest-image lanes | Per-platform execution evidence, quota/cost approval, measured duration and diagnostic limits; signing gaps explicit | Platform + budget owners |
| M7 | Add release lifecycle gates; M6 | Upgrade/restart/partial-install/rollback coverage, downgrade support decision, required signed-artifact cases | Release owner approves exact support matrix and evidence policy; unsupported/unavailable cases cannot appear as passes | Release + domain owners |
| M8 | Consider approved PR execution and required checks; M5, separate D6 approval | Exact-PR-SHA eligibility, reviewed-harness separation, stale approval rejection, isolated hostile candidates, branch-protection proposal | Security/owner approval plus demonstrated fork/PR rejection, provenance checks, compromise containment and recovery; controls changed only with authorization | Repository + security owners |

M1 and M2 can progress independently after M0. M6 and M8 are separate rollout
choices after their prerequisites, not mandatory prerequisites for each other.
No first candidate VM run is permitted before the relevant M1/M2 safety gates.

## 13. Acceptance and adversarial validation

Use focused local tests for pure selection/result/ownership logic and authorized
disposable Azure resources for actual identity, Run Command, reboot and cleanup
behavior. A mocked pass cannot replace cloud evidence for those boundaries.

| Case | Trigger | Required observable result | Gate |
|---|---|---|---|
| V1 | Known failed assertion, zero selected tests, missing XML, duplicate or incomplete result | Nonzero harness exit and red aggregate check; reason distinguished | M2/M3 |
| V2 | Denied quota or controlled provisioning failure | Infrastructure failure, not pass; partial resources inventoried and removed | M3 |
| V3 | ARM/Storage token expires during a long scenario | Verified renewal for both audiences, or explicit failure with independent cleanup; renewal capability must be proven before rollout | M2/M3 |
| V4 | Runner canceled/lost after VM creation | Janitor reclaims resources within approved lifetime/deletion bounds without runner cooperation | M1/M3 |
| V5 | Retry starts while an old cleanup action is pending | New attempt remains intact; old owner cannot delete new lease-generation resources | M1/M3 |
| V6 | Guest tries another run's blob/input scope | Access denied; no orchestrator credentials or reusable broad SAS available in guest | M1/M2 |
| V7 | Candidate artifact has wrong repo/SHA/attempt/digest/architecture or stale approval | Rejected before candidate execution; provenance failure visible | M3/M8 |
| V8 | Synthetic SAS/token/metadata-like secrets appear in diagnostics | No secret-bearing GitHub output; bounded collection and sanitization failure visible | M2/M3 |
| V9 | Guest emits excessive logs or malformed results | Byte/event/time limits enforced; truncation or invalid evidence reported; no false pass | M2/M3 |
| V10 | Candidate runs, token expires, shard times out, runner disappears, retry starts, stale janitor wakes | Isolation holds; incomplete run fails; durable inventory survives; retry resources protected and expired originals reclaimed | M3 |

For every executed case, record exact command/workflow, UTC time, content SHA,
environment/platform, assertion, result, cleanup evidence, and provenance.
Preserve first failures, retries, cancellations, exclusions, and missing evidence.
Current state for V1-V10: **Not run**.

## 14. Decisions and unresolved evidence

| ID | Decision / options | Recommendation | Required human role / status |
|---|---|---|---|
| D1 | Subscription, region, quota and monthly exposure | Dedicated non-production subscription, allowlisted small SKUs, explicit budget and alerts | Infrastructure + budget owners; Open |
| D2 | Reachable authenticated storage vs private endpoints with Azure-hosted orchestrator | Start GitHub-hosted only if policy permits; otherwise separate ephemeral private orchestrators | Infrastructure + security owners; Open |
| D3 | Preallocated leased groups vs dynamic per-run groups | Prefer scoped preallocated groups with harness lifecycle changes; separately approve discovery permissions | Infrastructure + security owners; Open |
| D4 | Smoke/extended matrix, time limits and retention | Start two x64 BVT lanes; measure then expand; approve proposed numeric limits | Test + privacy/budget owners; Open |
| D5 | Windows signed artifacts, host-feature access, downgrade/rollback support | Preserve signing requirements and disclose coverage gaps; do not bypass | Release + platform owners; Open |
| D6 | Which candidates may execute and when checks become required | Protected-branch manual then main; separately authorize PR candidates and branch protection | Repository + security owners; Open |
| D7 | Who responds to failed cleanup, credential failures and orphan alerts | Name primary/backup operating owners and escalation/runbook before automation | Infrastructure + CI owners; Open |

No human responses resolving these decisions have been supplied.

### Critical implementation navigation

Prioritize these three areas when reviewing the implementation:

1. Trust: [credential acquisition](../../e2etest/GuestProxyAgentTest/Settings/TestSetting.cs),
   [blob grants](../../e2etest/GuestProxyAgentTest/Utilities/StorageHelper.cs),
   candidate eligibility and trusted workflow revision (D2, D6).
2. Recovery: [VM ownership/lifecycle](../../e2etest/GuestProxyAgentTest/Utilities/VMBuilder.cs),
   [cleanup](../../e2etest/GuestProxyAgentTest/Utilities/VMHelper.cs), durable
   leases/inventory and independent janitor (D1, D3, D7).
3. Evidence: [entry point](../../e2etest/GuestProxyAgentTest/Program.cs),
   [scenario aggregation](../../e2etest/GuestProxyAgentTest/GuestProxyAgentScenarioTests.cs),
   [BVT platform exclusions](../../e2etest/GuestProxyAgentTest/TestScenarios/BVTScenario.cs)
   and expected-result manifests (D4, D5).

Additional required inspection includes workflow permissions/action pinning,
network policy, guest scripts, packaging, diagnostics, and operational runbooks.
These focus areas do not replace inspecting the complete implementation.

### Evidence limits

- Source inspection supports the observations in section 2; no CI run history
  or Azure subscription state was retrieved.
- No price, quota, regional image availability, token renewal, VM scenario,
  diagnostic-volume limit, or janitor recovery guarantee has been verified.
- Existing [test maps](../../e2etest/GuestProxyAgentTest/TestMap) are starting
  points, not proof of supported/executed coverage.
- Follow [testing requirements](../../.ai/testing-requirements.md) before
  execution: full builds and VM tests can install tools, mutate services,
  or create billable resources.
- Review future changes using the [independent agent workflow](../../.ai/agent-workflow.md)
  and preserve authorization, signing, compatibility and lifecycle contracts.
