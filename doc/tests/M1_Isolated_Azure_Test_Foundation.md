# M1 - Isolated Azure test foundation and GitHub connection

Status: **Pending - planning checklist, not deployed configuration**

Parent: [Integration testing plan](GitHub_Actions_Azure_VM_Integration_Testing.md).
Dependency: [M0](M0_Environment_and_Operating_Contract.md).
Requested leads: infrastructure and security owners; contributors: CI and budget.
Authorship: AI-assisted documentation.

## Objective and entry conditions

Connect the approved GitHub repository to the existing internal Azure test
subscription without stored client secrets, and establish isolated execution,
durable ownership, independent cleanup, and operational alerts.

Start only with the M0 approval reference and actual assigned scope. This guide
does not grant authority to change Azure IAM or repository settings. Bootstrap
administrators perform provisioning; the normal test identity must not grant its
own permissions. No candidate package runs in this milestone.

## Activities

### 1. Design the resource and permission map

- [ ] Record exact subscription/tenant/region and the executing repository.
- [ ] Allocate dedicated per-lane resource groups for transient test resources;
  put shared storage/network/cleanup infrastructure under separately owned scope.
- [ ] Choose infrastructure-as-code using team standards; review planned
  creations, changes, deletions, costs, and role assignments before deployment.
- [ ] For a shared subscription, enumerate permitted groups and exclude all
  other teams' inventory. Do not use subscription-wide Contributor for convenience.
- [ ] Define the identities below and map each required API operation to its
  management-plane or data-plane permission and scope.

| Identity / access | Required boundary |
|---|---|
| Bootstrap administrator | Approved group/network/storage/policy/IAM setup; not used by test jobs |
| Orchestrator | Reviewed VM/network/Run Command operations only in assigned scope; no group deletion, IAM writes, Owner, or production access |
| Storage grants | Required blob operations at approved scopes; delegation-key permission at account scope only where required; no account-key retrieval |
| Janitor | Enumerate approved inventory and delete expired run-owned resources/blobs only; separate from GitHub availability |

- [ ] Have administrators register required providers and accept approved image
  terms. Enumerate necessary subscription/SKU discovery reads rather than
  broadening job write authority when a preflight read fails.

### 2. Protect the GitHub entry point

- [ ] Repository administrator creates environment `azure-integration` or the
  approved equivalent under Settings -> Environments.
- [ ] Restrict deployment branches/tags to the approved protected branch;
  require reviewers and prevent self-approval where supported.
- [ ] Confirm protection features are available for the repository's plan and
  visibility. If required controls are unavailable, stop and approve an
  equivalent controlled entry point; do not silently omit protections.
- [ ] Protect workflow/harness changes through repository review controls.
  Only reviewed workflows on approved refs may request this environment.
- [ ] Keep ordinary PR/build jobs credential-free. Environment access is not
  automatically safe merely because a workflow references its name.

### 3. Configure Entra federation

- [ ] Entra administrator creates a dedicated app registration and service
  principal, or an approved user-assigned managed identity.
- [ ] Add a federated credential with the exact approved values below.
  This is a schema, not a command or a deployable configuration:

```text
Issuer:   https://token.actions.githubusercontent.com
Subject:  repo:<OWNER>/<REPO>:environment:<ENVIRONMENT>
Audience: api://AzureADTokenExchange
```

- [ ] Confirm case/exact subject encoding against the actual issued claims,
  especially for environment names requiring encoding. Avoid wildcard trust.
- [ ] Record the client ID, tenant ID, subscription ID, and identity owner in
  the internal inventory; do not create a client secret or certificate.
- [ ] Review all federation and role assignments on the identity, not only the
  newly added entry; inherited grants must not expand the intended boundary.

The default environment subject does **not** bind the workflow path, workflow
revision, or branch. Deployment restrictions, protected refs, workflow review,
and environment approvals must enforce the approved entry points. OIDC
federation, GitHub token permissions, Azure RBAC, and network access are distinct.

### 4. Configure non-secret job inputs

- [ ] Add environment variables `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`,
  `AZURE_SUBSCRIPTION_ID`, `AZURE_LOCATION`, and `AZURE_TEST_RESOURCE_GROUP`.
  Add approved storage/lease references as needed.
- [ ] Keep these identifiers in the approved visibility boundary; they are not
  credentials but may still be internal metadata.
- [ ] Design jobs with explicit `contents: read`; grant `id-token: write` only
  to Azure-authenticating jobs. Add other permissions only when justified.
- [ ] Pin `azure/login` and other external actions to reviewed immutable SHAs.
  Pass the three identity variables as login inputs; do not paste secret values.
- [ ] Disable unnecessary checkout credential persistence and never print
  access tokens, OIDC tokens, or signed blob URLs.

### 5. Provision network and storage boundaries

- [ ] Bootstrap approved test subnet(s), explicit outbound connectivity and
  deny-inbound policy; prefer no guest public IP and no inbound SSH/RDP.
- [ ] Preserve VM agent/Run Command dependencies and product access to
  IMDS/WireServer. Validate required package and artifact destinations.
- [ ] If storage is private-only, provide separate ephemeral Azure-hosted
  orchestrators with approved routing/DNS. GitHub-hosted OIDC login does not
  make a private endpoint reachable.
- [ ] Otherwise approve authenticated reachable storage and its firewall model.
  Disable anonymous blob access; reachability is not anonymous authorization.
- [ ] Separate trusted scripts/packages from guest-writable outputs, partition
  by run/attempt/scenario, and approve restricted raw diagnostic retention.
- [ ] Validate account/network settings against scoped SAS and Run Command
  output requirements; do not assume the current harness is compatible.

### 6. Implement durable leases, inventory, and janitor

- [ ] Define inventory fields: repository, run, attempt, shard/scenario, full
  resource IDs, owner marker, lease generation, creation/expiry, cleanup state.
- [ ] Define atomic acquisition, heartbeat, bounded renewal, absolute lifetime,
  and fencing. Do not reuse a scope until old cleanup is reconciled.
- [ ] Persist creation intent before provisioning and reconcile partial
  creation/response loss. Tags alone are not an authoritative inventory.
- [ ] Deploy an Azure-side scheduled janitor with its own identity and durable
  inventory access; do not depend on the original runner or GitHub.
- [ ] Require scope/owner/expiry/generation validation before deletion; fence
  stale cleanup across the delete operation, not just at a prior tag read.
- [ ] Never delete preallocated groups or shared infrastructure as run cleanup.
- [ ] Configure orphan, janitor failure, deletion failure, and budget alerts;
  test delivery to the primary and backup.
- [ ] Approve cadence/lifetime/alert bounds. Parent-plan proposals are a
  10-minute cadence, four-hour smoke lifetime, and escalation 30 minutes after
  expiry; these remain unverified until demonstrated.

### 7. Validate progressively without candidate code

- [ ] First run a protected manual authentication-only job: log in, assert the
  expected subscription, read the assigned group, and exit without provisioning.
- [ ] With M0 authorization, use disposable synthetic resources to test scoped
  creation, inventory, deletion verification, cancellation, and janitor recovery.
- [ ] Attempt bounded denied operations in an administrator-provided unrelated
  test scope; do not probe arbitrary real resources belonging to another team.
- [ ] Disable normal runner cleanup in a controlled test, expire its lease,
  and demonstrate Azure-side reclamation with GitHub unavailable.
- [ ] Pause an old cleanup generation, initiate the controlled retry protocol,
  resume cleanup, and prove that the new generation cannot be deleted.

## Deliverables

Reviewed infrastructure definition and deployment evidence; protected GitHub
environment; exact federation and RBAC map; storage/network diagram; durable
lease/inventory schema; independent janitor; alert/runbook ownership.

## Validation and evidence

All rows are **Not run**. Use disposable approved resources and synthetic data.

| Case | Required observable assertion |
|---|---|
| Identity / scope | Approved entry point authenticates; wrong repository/environment/ref is rejected by the applicable federation/protection control; outside-scope writes and IAM writes are denied. |
| Network / storage | Runner and guest-path probes reach only approved endpoints; no anonymous blob read or inbound management exposure. |
| V4 cancellation | Janitor reclaims resources within approved bounds without runner cooperation. |
| V5 stale cleanup | Old generation cannot remove retry-owned resources; shared groups remain. |
| V6 cross-run access | Guest-equivalent scoped grant cannot read other runs or overwrite trusted input. |
| Alerts / spend | Test alert reaches owners; all synthetic resources/costs are reconciled. |

Record exact workflow/command, UTC time, content identity, effective permissions,
assertions, result, inventory reference, and verified residual resources. A login
pass does not prove token renewal; [M2](M2_Harness_and_Result_Contract.md) owns it.

## Exit gate and handoff

- [ ] Isolation, least privilege, network reachability, inventory durability,
  expiry, deletion verification, and stale-generation safety have evidence.
- [ ] Named owners accept alert response; failed tests and residual resources
  are resolved or block rollout.
- [ ] Supply approved configuration and evidence to M2 and
  [M3](M3_Manual_Linux_Smoke.md); no first candidate VM before applicable M2 gates.

If bootstrap fails, disable the GitHub entry point and reconcile only explicitly
owned resources through the approved administrator process. Do not delete the
existing team subscription, shared groups, or unrelated role assignments.
