# M0 - Environment and operating contract

Status: **Pending - planning checklist, not approval or execution evidence**

Parent: [Integration testing plan](GitHub_Actions_Azure_VM_Integration_Testing.md).
Dependencies: none. Requested lead: repository owner with infrastructure owner.
Contributors: security/privacy, test, release/signing, CI, and budget owners.
Authorship: AI-assisted documentation.

## Objective and boundaries

Convert the selected non-production Azure environment into a written, scoped
operating agreement. Reuse an existing internal team test subscription and region;
do not create replacements merely to satisfy this checklist.

The user reports that the subscription and region have already been selected.
Their exact identifiers, policies, permissions, and approval records have not
been supplied or verified here. Selection is not authorization for cloud jobs,
fault injection, PR execution, or subscription-wide access.

## Activities

### 1. Inventory the existing environment

- [ ] Infrastructure owner records tenant, subscription, region, subscription
  purpose, and whether other teams share it in the approved internal record.
- [ ] Confirm the executing GitHub organization/repository and protected branch;
  do not assume the local checkout is the eventual execution repository.
- [ ] Inventory existing test groups, networks, storage, policies, locks,
  provider registrations, image access, quotas, and cleanup automation.
- [ ] Identify reusable infrastructure and its owner. Do not repurpose another
  team's group, grant, network, or janitor without authorization.
- [ ] Verify approved access to GPA host features and access-control profiles.
  Record unavailable capabilities rather than promising a working BVT.

### 2. Name accountable people

- [ ] Assign a named primary and backup for each role below, with an approved
  internal contact/escalation reference. Role labels alone are not assignment.

| Role | Responsibility |
|---|---|
| Repository / CI | Workflow refs, environment protection, triggers, incident disable switch |
| Infrastructure | Azure scopes, quotas, network, resource ownership, cleanup |
| Security/privacy | Federation, least privilege, candidate isolation, diagnostic access |
| Test / platform | Suites, expected results, image/architecture coverage, triage |
| Release/signing | Signed artifacts, support exclusions, rollback and release decisions |
| Budget | Monthly exposure, concurrency/SKU limits, alert response |

### 3. Resolve the decision register

For each decision record the selected option, rationale, scope, approving role
and person, UTC date, and approval reference in an access-controlled system.
Keep sensitive identifiers and contact details out of public repository content.

| Decision | Activities and required outcome |
|---|---|
| D1 | Confirm existing subscription/region; approve VM SKU allowlist, regional/family vCPU quota, monthly budget, alert thresholds, and shared infrastructure costs. |
| D2 | Choose approved authenticated reachable storage with GitHub-hosted runners, or private storage with separate ephemeral Azure-hosted orchestrators; document guest and runner connectivity. |
| D3 | Choose preallocated exclusively leased groups, or separately approve dynamic groups and their broader authority; enumerate discovery/delegation-key permissions. |
| D4 | Approve initial Linux/Windows x64 suites, pinned images, concurrency, deadlines, retries, diagnostic bounds, and retention. |
| D5 | Confirm signing/host-feature availability and Windows exclusions; assign downgrade/rollback support decisions before corresponding release coverage. |
| D6 | Approve protected-branch manual candidates first; explicitly reserve automatic main, PR execution, and required-check changes for later approval. |
| D7 | Assign primary/backup response for orphan alerts, cleanup failure, identity failure, budget alerts, and escalation. |

An existing selection can resolve part of a decision only with actual owner
evidence. Do not mark the entire decision resolved if quota, cost, or scope is
still unknown. A deferred mandatory gate blocks dependent execution.

### 4. Approve test and fault boundaries

- [ ] List resources the workflow may create, mutate, and delete; exclude
  production, customer workloads, unrelated team resources, and IAM writes.
- [ ] Approve synthetic cancellation, denied provisioning, token expiry, stale
  cleanup/retry races, and cross-run access-denial tests in disposable scopes.
- [ ] For network/host/installation faults, specify the target, injection method,
  blast radius, stop condition, recovery, operator, and permitted time window.
- [ ] Explicitly prohibit host/platform fault injection without domain-owner
  support. Unknown injection capability is not permission to improvise.
- [ ] Approve raw/sanitized diagnostic access, destinations, retention, and
  incident handling. Use synthetic data, not customer or production logs.
- [ ] Record spending controls beyond alerts: approved SKUs, VM concurrency,
  hard deadlines, absolute resource lifetime, and independent cleanup.

### 5. Prepare the implementation handoff

- [ ] Store the approved contract and resource inventory in the team's approved
  internal location; commit only non-sensitive configuration/documentation.
- [ ] Record proposed numeric limits from the parent plan as approved, revised,
  or still pending. No default in that plan is an automatic approval.
- [ ] Create scoped M1/M2 work items with owners and approval references.
- [ ] Define how changes to subscription, repository, branch, images, identity,
  permissions, or fault scope reopen the relevant decisions.

## Deliverables

1. Environment inventory and explicit authorized resource boundary.
2. Named owner/backup register and incident escalation path.
3. D1-D7 decision records, suite/limits/retention agreement, fault-test approval.
4. M1/M2 implementation work items with exclusions and validation scope.

## Validation and evidence

| Check | Required evidence | Current state |
|---|---|---|
| Environment selection | Owner-confirmed identifiers and tenant/region match in restricted record | Not run |
| Authorization | Written approvals cover resource operations and proposed fault tests | Pending |
| Budget / capacity | Approved estimate, quota checks, limits, and alert recipients | Not run |
| Ownership | Named primary/backup accepts escalation and cleanup duty | Pending |
| Repository hygiene | Review proposed committed content for credentials and sensitive metadata | Not run |

For every future check retain command or review reference, UTC time, content SHA,
environment, expected assertion, result, reviewer/operator, and evidence location.
Never place tokens, SAS URLs, passwords, or raw logs in this checklist.

## Exit gate and handoff

- [ ] Mandatory D1-D7 scope decisions and named owners are recorded; any remaining
  later-stage decision has an explicit gate that prevents premature enablement.
- [ ] Written approval covers M1 bootstrap and the bounded M1/M2 fault tests.
- [ ] No secrets are committed; no missing approval is described as completed.

After M0, [M1](M1_Isolated_Azure_Test_Foundation.md) and
[M2](M2_Harness_and_Result_Contract.md) may proceed independently. Neither
authorizes a candidate VM until both applicable safety gates are met.
