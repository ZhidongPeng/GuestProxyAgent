# M8 - Approved PR execution and required checks

Status: **Pending - optional, separate security and repository approval required**

Parent: [Integration testing plan](GitHub_Actions_Azure_VM_Integration_Testing.md).
Dependencies: [M5](M5_Protected_Main_Smoke.md) and separate D6 authorization.
M6/M7 are not prerequisites.
Requested leads: repository and security owners; CI/infrastructure/test contribute.
Authorship: AI-assisted documentation.

## Objective and entry conditions

Decide whether selected PR candidates may execute in isolated Azure guests, and
whether any qualified integration checks should become required for merge.
These are separate decisions: approving one does not authorize the other.

Until approved and qualified, PR jobs remain credential-free, including
same-repository PRs. Successful main/nightly/release runs do not establish that
hostile candidate code can safely execute with cloud access.

## Activities

### 1. Obtain a fresh threat and operating decision

- [ ] Reopen D6 with options: keep protected-branch-only execution; allow selected
  explicitly reviewed PR SHAs; or defer PR execution while considering main-only
  reporting. Record recommendation separately from actual human response.
- [ ] Define eligible repositories, PR events/authors, fork policy, reviewers,
  candidate SHA, approval lifetime, and revocation rules.
- [ ] Define risk/containment for malicious install scripts, network interception,
  VM-agent interaction, guest outputs, artifact extraction, and result spoofing.
- [ ] Approve incremental capacity/cost and response ownership for denied access,
  attempted escape, compromised guest, credential exposure, and orphan resources.

### 2. Separate candidate payload from privileged orchestration

- [ ] Keep PR builds credential-free; candidate code/artifacts remain untrusted
  even after human review.
- [ ] Execute workflow/harness from a reviewed protected SHA, never a PR-controlled
  workflow, local action, dependency hook, or orchestration script.
- [ ] Do not execute PR-controlled workflow/harness with `pull_request_target`.
  A privileged completion trigger is not a trust or authorization decision.
- [ ] Install candidate code only inside its assigned disposable guest.
  Guests receive no orchestration token, GitHub credentials, signing keys,
  production identity, or access to shared trusted inputs.
- [ ] Safely validate/extract artifact content before use; paths, metadata,
  guest output, and logs must never become runner shell commands or expanded URLs.
- [ ] Prove resource/network/storage boundaries withstand hostile candidates;
  permission to run is not permission to read other runs or change IAM.

### 3. Bind approval and provenance to exact immutable identities

- [ ] Record repository ID, PR number, exact head SHA, source build event/workflow,
  run/attempt, artifact identity/digests, approving actor/time, and trusted harness.
- [ ] Revalidate the authorized PR head immediately before privileged execution.
  New commits, synchronization, force-push, or changed eligibility invalidate
  approval; do not inherit approval from the PR number alone.
- [ ] Reject wrong repository, event, SHA, attempt, digest, architecture,
  stale approval, or artifact substitution before candidate execution.
- [ ] Define race handling between approval, dispatch, artifact validation, and
  execution; stale/revoked candidates must fail closed.
- [ ] Preserve distinct attempt IDs and leases across repeated dispatch/retry.

### 4. Qualify isolation using synthetic adversarial candidates

- [ ] Use approved harmless probes for cross-run blob reads, trusted-input
  writes, orchestrator identity access, and out-of-scope Azure writes.
- [ ] Verify guest output cannot escape the parser, invoke runner commands,
  alter expected results for another run, or leak synthetic credentials.
- [ ] Re-run V4/V5/V10 cancellation, retry, and stale-janitor orderings under the
  PR path; hostile guest behavior must not disable independent cleanup.
- [ ] Check that an unrelated workflow referencing the environment cannot bypass
  the approved entry-point controls. Default environment OIDC subject alone
  does not bind the workflow path or branch.
- [ ] Demonstrate that denied/ineligible/stale PR requests never get cloud
  execution and remain visibly rejected rather than "passed."

### 5. Decide required checks separately

- [ ] Define exact check names and SHA association for eligible PRs, approved
  exclusions, optional/non-eligible requests, cancellations, and missing results.
- [ ] Ensure the aggregate covers all expected shards and cleanup without
  converting skipped/unavailable execution into a passing test result.
- [ ] Demonstrate how unapproved/fork PRs proceed under the intended policy;
  avoid either deadlocking all contributions or bypassing required testing.
- [ ] Approve treatment of merge queues/synthetic merge commits if used; results
  for a different commit cannot silently satisfy their gate.
- [ ] Review reliability/availability, false-green protection, incident bypass/
  restoration procedure, and budget impact before making a check required.
- [ ] Only an authorized repository owner changes rulesets/branch protection;
  retain an audit reference and tested revert procedure.
- [ ] PR execution and check enablement may be deferred independently. Deferral
  requires a recorded human decision and does not waive mandatory gates.

## Deliverables

D6 decision records for PR execution and required checks; threat/containment
assessment; exact-SHA approval/provenance protocol; hostile-candidate qualification
evidence; scoped workflow changes only if authorized; ruleset proposal and
operator disable/recovery procedure.

## Validation and evidence

All rows are **Not run**.

| Case | Required assertion |
|---|---|
| Eligibility / V7 | Fork/unapproved PRs, wrong repo/event/SHA/attempt/digest/architecture are denied before candidate execution. |
| Stale approval | New head/revocation between approval and execution invalidates authorization; old results cannot satisfy new head. |
| Trusted orchestration | PR-controlled workflow/actions/scripts cannot execute on the privileged orchestrator. |
| Containment / V6 | Synthetic guest probes cannot access runner credentials, other runs, trusted inputs, unrelated Azure scopes, or production networks. |
| V8-V9 | Malicious/malformed/oversized outputs remain inert, bounded, sanitized, and cannot forge success. |
| V4-V5 / V10 | Runner loss, retries, and stale cleanup preserve isolation and reclaim expired originals. |
| Required-check semantics / V1 | Missing/canceled/incomplete results never pass; exact-SHA enforcement, non-eligible contributions, and any merge queue behave per approved policy. |
| Disable / recovery | New privileged PR execution can be stopped without disabling janitor; owned inventory is reconciled before resuming. |

Record exact command/workflow, UTC time, repository/PR/head/build/harness identity,
approval reference, expected denials/assertions, outcomes, and cleanup evidence.
Do not include real exploit payloads, secrets, or unrestricted logs in public
artifacts; use approved synthetic probes and restricted evidence.

## Exit gate and handoff

- [ ] Repository/security owners explicitly approve the qualified execution
  policy, or record that privileged PR execution remains disabled.
- [ ] Eligibility, stale-approval rejection, provenance, containment, cancellation,
  and cleanup evidence support any enabled PR path.
- [ ] Required-check changes have separate owner approval and demonstrated
  contribution/merge semantics; otherwise leave repository controls unchanged.
- [ ] Named operators accept incident response and ongoing policy maintenance.

No automatic approval, merge, or PR-review publication is introduced by this
guide. On a containment failure, disable new privileged runs, follow approved
identity revocation/incident procedures, preserve restricted evidence, and keep
independent cleanup operating.
