# M5 - Protected-main smoke

Status: **Pending - automatic trigger and qualification not enabled**

Parent: [Integration testing plan](GitHub_Actions_Azure_VM_Integration_Testing.md).
Dependencies: [M3](M3_Manual_Linux_Smoke.md) and
[M4](M4_Manual_Windows_Smoke.md).
Requested leads: repository and CI owners; infrastructure/test/budget support.
Authorship: AI-assisted documentation.

## Objective and entry conditions

Promote qualified manual Linux/Windows smoke to approved protected-main
automation with bounded cost, reliable aggregate status, and an operating runbook.
PR execution and required merge checks remain separate
[M8](M8_Approved_PR_Execution_and_Required_Checks.md) decisions.

## Activities

### 1. Review qualification before adding a trigger

- [ ] Review M3/M4 positive and negative evidence, including V1-V10, signing
  exclusions, renewal, cancellation, retries, and stale-janitor safety.
- [ ] Confirm the exact approved protected branch and repository. If it is not
  `main`, explicitly revise branch configuration and approval records together.
- [ ] Review D1/D4/D6/D7 for increased run frequency, operating ownership,
  expected monthly cost, quota, and alert delivery.
- [ ] Define the qualifying-run rule before collecting data. The parent proposes
  ten consecutive eligible smoke runs per lane with complete results and zero
  unaccounted resources; owner approval of that threshold is still required.

### 2. Wire eligible main builds to smoke

- [ ] Select the exact successful credential-free build for the eligible push
  SHA/run/attempt; preserve manifest verification and no-release behavior.
- [ ] If using workflow completion triggers, verify the upstream repository,
  event, workflow identity, branch, SHA, and attempt; completion alone is not trust.
- [ ] Keep trusted workflow/harness revision separate from candidate revision.
- [ ] Ensure neither same-repository nor fork PR artifacts enter the Azure lane.
- [ ] Retain protected environment access and approvals required by M0/M1.
  "Automatic" does not waive an existing required reviewer; unattended operation
  requires its own approved equivalent controls.
- [ ] Implement job concurrency plus harness VM limits; proposed matrix limits
  are `max-parallel: 2`, `fail-fast: false`, one VM per lane, subject to approval.
- [ ] Avoid automatic in-progress cancellation until janitor recovery is proven;
  bounded queueing must not authorize stale builds or exceed approved exposure.

### 3. Preserve a truthful aggregate check

- [ ] Define a stable aggregate status covering all expected Linux/Windows
  shards, result manifests, approved exclusions, and cleanup outcome.
- [ ] Ensure always-running aggregation cannot pass when a build/shard/result is
  absent, canceled, malformed, or unexpectedly skipped.
- [ ] Preserve first failures, retry attempts, and separate infrastructure/
  product/cleanup outcomes. Do not discard failed runs from qualification.
- [ ] Publish sanitized summaries and restricted evidence references; retain
  manifests and inventory long enough for approved triage and audit needs.
- [ ] Leave branch protection/required-check settings unchanged in this milestone.

### 4. Establish day-to-day operations

- [ ] Write an operator procedure for dispatch/build selection, triage,
  cancellation, scope quarantine, inventory reconciliation, and safe retry.
- [ ] Define response/escalation for credential renewal, quota, platform outage,
  redaction, orphan/deletion failures, and budget alerts.
- [ ] Provide a repository-owner-controlled disable switch for new cloud runs;
  disabling workflows must not disable the independent janitor.
- [ ] Document safe restoration: revalidate identity/scope and reconcile old
  ownership before resuming; never mass-delete by name prefix.
- [ ] Monitor measured duration, VM-hours, cleanup latency, result completeness,
  diagnostic truncation, and flaky/infrastructure failure rates.

### 5. Observe the approved qualification window

- [ ] Record every eligible run and exact lane results, including failures,
  cancellations, retries, and gaps. Do not cherry-pick only successful reruns.
- [ ] Verify zero unaccounted resources after each run and ongoing janitor health.
- [ ] Compare actual regional consumption with the approved estimate and limits.
- [ ] Obtain repository/CI/budget owner acceptance of the operating evidence
  before declaring protected-main smoke established.

## Deliverables

Reviewed protected-main trigger; stable truthful aggregate check; approved
qualification record; operational disable/recovery/triage runbook; ownership and
cost dashboard or restricted report.

## Validation and evidence

All rows are **Not run**.

| Case | Required assertion |
|---|---|
| Trigger eligibility / V7 | Only approved repository/branch/build identity can reach Azure; PR/unapproved events denied. |
| Completeness / V1 | Missing, canceled, failed, or unexpectedly skipped shard makes aggregate non-passing. |
| Operational recovery / V4-V5 | Cancellation, outage, retry, and stale cleanup preserve ownership and meet reclamation bounds. |
| Qualification | Approved consecutive eligible-run threshold met per lane without hidden failures or unaccounted resources. |
| Budget / D1 | Measured VM/network/storage/diagnostic costs fit the approved operating envelope. |
| Disable / resume | New runs stop, independent cleanup continues, and fenced reconciliation precedes safe resume. |

Record workflow/command, UTC time, content identities, expected/actual lane
results, exclusions, resource inventory, cleanup latency, measured cost, and
operator approval references. A green check alone is not qualification evidence.

## Exit gate and handoff

- [ ] Approved qualification threshold, negative-path gates, runbook, operating
  ownership, and cost acceptance are complete.
- [ ] Required-check and PR permissions remain unchanged.
- [ ] [M6](M6_Nightly_Platform_Coverage.md) and optional M8 may now be proposed
  independently. Completing M6/M7 is not a prerequisite for M8.

On repeated unsafe/incomplete runs, disable new automatic dispatch, preserve
evidence, reconcile resources, and fall back to qualified manual operation only
after the applicable controls are revalidated.
