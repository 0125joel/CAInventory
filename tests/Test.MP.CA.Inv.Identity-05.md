The account Entra Connect or Cloud Sync uses to synchronize carries the Directory Synchronization Accounts directory role. Microsoft's Conditional Access templates exclude the Directory Synchronization Accounts role, so the account is excluded by role rather than by name. This check looks up the role holders deterministically, tests the exclusion, and removes them from the user-facing MFA-readiness checks where they would otherwise show up as false positives.

**How to read the result**
- **Passed:** No enabled policy that targets applications reaches a Directory Synchronization Accounts role holder: the holder is excluded directly, through the role or through a group, or is not included. A policy includes the holder through all users, the account itself, one of its roles or a group. Grant controls are not evaluated; policies that only target authentication contexts or user actions are skipped.
- **Skipped:** No role holder exists. Also when only applications (service principals) or agents hold the role: Conditional Access policies for users do not apply to them, so there is no account to exclude. Also when data cannot be read and no gap is proven.
- **Failed:** A holder is included in such a policy and not excluded from it. The exclusion counts through the user, the members of an excluded group, the active holders of an excluded role, or an excluded Directory Synchronization Accounts role (which excludes every holder, also an eligible one). A group or role that could not be read does not hide a gap in another policy; the result says how many policy checks could not be made.

**Needs:** Graph directory role definitions, active and eligible role schedule instances, `identity/conditionalAccess/policies` (Read-CAInvGraph), `groups/{id}/transitiveMembers` for included and excluded groups. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it). In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules.

**Not proven:** Grant controls are not evaluated. Applications and agents that hold the role are left out.

<!--- Results --->
%TestResult%
