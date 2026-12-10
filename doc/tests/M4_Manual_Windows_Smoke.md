# M4 - Manual Windows smoke

Status: **Pending - Windows execution and signing evidence not available**

Parent: [Integration testing plan](GitHub_Actions_Azure_VM_Integration_Testing.md).
Dependency: [M3](M3_Manual_Linux_Smoke.md).
Requested leads: Windows test and signing/release owners; CI supports workflow.
Authorship: AI-assisted documentation.

## Objective and entry conditions

Extend the protected manual lane to Windows Server 2022 x64 while preserving
Linux qualification and exposing Windows-specific signing and coverage limits.
This is not authorization to bypass driver-signing or enable automatic runs.

## Activities

### 1. Approve the exact Windows support surface

- [ ] Confirm pinned Server 2022 image, approved x64 size, regional quota,
  license/cost implications, VM-agent dependencies, and host-feature access.
- [ ] Review [Windows BVT](../../e2etest/GuestProxyAgentTest/TestScenarios/BVTScenario.cs)
  and [Windows setup](../GettingStartedWindows.md) at the implementing SHA.
- [ ] Record which checks need official signed eBPF artifacts and whether those
  exact artifacts are available through an approved path.
- [ ] Preserve the parent plan's Windows secure-channel and local-IP-binding
  exclusions until release/platform owners approve and validate a change.
- [ ] Guard against a host-installed extension replacing the candidate package;
  verify the actual installed/running version and artifact identity.
- [ ] If a required signed case is unavailable, classify it as unavailable or an
  approved exclusion; never report unsigned BVT as production-signing evidence.

### 2. Add the Windows orchestration path

- [ ] Use a Windows orchestrator because current map/script selection depends on
  orchestrator OS. Do not assume a Linux runner can select Windows guest scripts.
- [ ] Select exact Windows x64 build artifacts with the same repository/event/
  run/attempt/SHA/digest checks as M3 and release generation disabled.
- [ ] Build/publish and invoke the E2E executable in the approved .NET environment;
  validate argument/path quoting and configuration without logging secrets.
- [ ] Reuse protected environment/OIDC and trusted harness separation; do not
  introduce Windows client secrets or persistent privileged test runners.
- [ ] Use the assigned exclusive scope and approved guest network without
  opening RDP/WinRM/SSH as a convenience for orchestration.
- [ ] Keep manual-only triggers and reviewed action pins/permissions.

### 3. Exercise Windows behavior and reporting

- [ ] Preflight image, architecture, package, host profiles, storage access, and
  VM-agent health before installation.
- [ ] Run selected installation/validation/metadata/reboot scenarios using Run
  Command and bounded reconnect. Verify candidate remains installed afterward.
- [ ] Produce a Windows-specific expected manifest including explicit exclusions.
- [ ] Apply scenario/diagnostic/cleanup deadlines, scoped blob grants, redaction,
  and ownership-safe deletion to Windows paths as well as Linux paths.
- [ ] If Linux and Windows share one dispatch, enforce approved total VM/job
  concurrency and separate scopes; missing either expected shard fails aggregate.
- [ ] Re-run a Linux control case when shared orchestration changes, preserving
  its result semantics, artifact handling, and cleanup contracts.

### 4. Qualify Windows failures and recovery

- [ ] Inject a failed assertion, missing result, bounded provisioning failure,
  and timeout; require red outcomes and appropriate diagnostic categories.
- [ ] Exercise reboot interruption/runner cancellation and verify independent
  cleanup without relying on the Windows process continuing.
- [ ] Verify credential renewal and scoped storage on the Windows orchestrator;
  Linux evidence alone does not establish Windows behavior.
- [ ] Test Windows raw/sanitized diagnostic limits with synthetic secret markers;
  retain useful failure/phase records and explicit truncation.

## Deliverables

Manual Windows lane; exact platform/package/signing manifest; explicit exclusion
table; positive and negative qualification records; Windows-specific triage and
cleanup procedure; evidence that shared Linux behavior remains intact.

## Validation and evidence

All rows are **Not run**.

| Case | Required assertion |
|---|---|
| Windows BVT / OP01 / OP09 | Expected Windows checks pass on the recorded image; exact candidate survives reboot. |
| Signing / D5 | Signed artifact provenance and verification recorded for required cases; unsupported coverage cannot count as passed. |
| V1 / V2 | Failed/empty/missing evidence and denied provisioning produce red aggregate; partial resources removed. |
| V3 / V6 | ARM/Storage renewal and scoped blob boundaries hold from the Windows runner. |
| V4 / V5 | Cancellation and retry do not leak resources or delete another attempt. |
| V8 / V9 | Secret-bearing/malformed/excessive output is withheld or bounded, with missing-evidence reason. |
| Linux control | Any shared changes preserve M3's completeness, provenance, isolation, and cleanup behavior. |

Record exact workflow/command, UTC time, candidate/harness SHA and package digest,
Windows image/build, signing status, architecture/SKU, expected/actual counts,
exclusions, failure history, and verified resource deletion.

## Exit gate and handoff

- [ ] Approved Windows run and negative-path evidence meet scope; unresolved
  signing gaps/exclusions are visible and accepted for the limited smoke lane.
- [ ] No unsigned evidence is represented as signed/production coverage.
- [ ] Linux remains qualified; both lanes have operating owners and clean
  inventory before [M5](M5_Protected_Main_Smoke.md).

If candidate replacement, signing, or cleanup cannot be verified, stop that lane.
Do not disable signing controls, substitute an unapproved artifact, or suppress
its expected result to make the combined workflow pass.
