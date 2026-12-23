Checks what an administrator must do to activate a privileged role in Privileged Identity Management (PIM). Without these requirements, a compromised account can activate a privileged role with no extra verification.

**What is required**
- **Every assessed role:** MFA or an enforced authentication context, and a justification.
- **Global Administrator only:** also approval, with at least one approver. Microsoft's PIM deployment plan uses this in its example settings, and Microsoft's Zero Trust Assessment (test 21817) and CIS Microsoft 365 Foundations Benchmark v7.0.0 (5.3.4) ask for it.

The assessed roles are the ones Microsoft names for phishing-resistant MFA (config/admin-roles.json), or only Global Administrator when none of those roles is found.

**When an authentication context counts:** PIM only sets the context; a Conditional Access policy must enforce it. That policy must be on, target the context, require MFA or an authentication strength, and apply to every enabled user who is eligible for the role, on every activation. A policy that blocks access to the context counts too, because it leaves no activation without the verification. Microsoft Learn: include all users or the eligible users, not the directory role, because during activation the user does not hold the role yet.

**The safety net of Entra:** when no policy in the tenant targets the context, Entra asks for plain MFA, solely to cover a configuration mistake. It does not work when the policy is off, report-only, or excludes an eligible user.

**How to read the result**
- **Passed:** The table shows, per role, whether MFA, an authentication context, a justification and approval are required. Every assessed recommended privileged role requires MFA, or an authentication context enforced by an enabled CA policy, and a justification on PIM activation. When Global Administrator is among the assessed roles, it also requires approval with at least one approver. The Approval column is 'Not judged' for every other role.
- **Skipped:** No Entra ID P2 or Governance, or no role policy could be read at all. Also when every readable role policy is fine but some role policies could not be read, or it is not known whether the enforcing CA policies apply to every eligible user of a role: something could not be read, or several policies with a condition apply to a user and whether they cover every activation together cannot be worked out. Also when the approval rule of Global Administrator, or its setting that says whether approval is required, was not returned and nothing else fails. Also when the licenses, role definitions or CA policies cannot be read.
- **Failed:** A role requires neither MFA nor an enforced authentication context, or requires no justification. Also when Global Administrator can be activated without approval, or requires approval but has no approver selected. The authentication context column tells the cases apart:
  - no Conditional Access policy targets the context: no policy enforces what PIM is set to require; Entra falls back to plain MFA only as a safety net for that configuration mistake;
  - every policy that targets the context is off or report-only, or none requires MFA or an authentication strength: no safety net, so activation needs no MFA unless the PIM MFA rule is on. With the operator OR, another control (such as a compliant device) is an alternative to MFA, so such a policy does not enforce the context;
  - the enforcing policies apply to nobody, because everything they include is None, an account of an agent, a custom or deleted role, or something they also exclude: there is no safety net;
  - an enabled policy enforces the context, but no such policy applies to one or more eligible users: each is named as excluded or not included, and marked when it is a configured emergency account. A policy with a condition, such as a location, platform, client app, risk or device filter, applies only when that condition is met, so a user is named with that condition when a sign-in is left that no policy applies to. Several policies can cover every activation together, such as MFA from trusted locations and a block from all others. A configured emergency account still counts, because it can activate the role without the extra verification, but the advice differs: keep it outside the policy and take away the eligible assignment. A policy counts for a user through all users, the user, a group (nested members included), the guest type or a role the user actively holds, other than the role that is being activated. The summary says so when a policy includes the role that is being activated and a user other than an emergency account is not included.
- **Not decided by the policy:** when PIM itself requires MFA on activation, the role meets this part, whatever the policy behind the authentication context does. When no enabled user is eligible for a role, there is nobody to test; the table says so. An eligible user whose account data is missing counts as not checked, unless a policy applies to that user anyway, and so does a policy of which it is not known whether it applies to anybody.

**Needs:** Graph `subscribedSkus`, directory role definitions, `identity/conditionalAccess/policies`, `policies/roleManagementPolicyAssignments` with rules (Read-CAInvGraph); unless a policy for all users without exclusions enforces the context: `roleManagement/directory/roleEligibilityScheduleInstances` filtered on the role (permission `RoleManagement.Read.Directory`), `users` (`User.Read.All`), `groups/{id}/transitiveMembers` (`Group.Read.All`) for eligible groups and the groups in the policy, and the active holders of the roles in the policy; the admin-roles and sku-license-map config lists. Settings `CAInventory.EmergencyAccountUpn` or `CAInventory.EmergencyAccountId` (optional; they change only the advice, not the result) and `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When something that decides the result cannot be read or was not returned (a role definition, the user conditions of the policy, or which accounts belong to agents), the check is Skipped.

**Not proven:** The result is a point-in-time view of eligibility, groups and active roles. How overlapping named locations, two different device filters or client app choices, or a device filter and a platform relate to each other is not read; when that decides whether several policies cover every activation, the check is Skipped. Users who become eligible through membership of a group in PIM for Groups are not resolved.

## How to fix

In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Roles**, open the role in the table, and select **Settings** > **Edit**.

- **No MFA:** under **On activation, require**, choose **Azure MFA**, or choose **Microsoft Entra Conditional Access authentication context** and select a context.
- **No justification:** select **Require justification on activation**.
- **Global Administrator without approval:** select **Require approval to activate** and choose at least one approver. Choose two or more, so that one absent person does not stop everyone.

**An authentication context is set, but no policy enforces it:** create a policy for that context under **Entra ID** > **Conditional Access** > **Policies**, or correct the one that exists:

1. **Users:** all users, or the eligible users through a group. Not the role itself: during activation the person does not hold the role yet.
2. **Target resources** > **Authentication context**: the context from the role settings.
3. **Grant:** **Require multifactor authentication** or an authentication strength, not as one option next to another control.
4. Set it to **On**. In Report-only or off, activation asks for no extra verification.

**The policy does not apply to every eligible user:** the table names each user as excluded, not included, or only under a condition. For the last one, remove the condition from the policy, or add a policy for the same context without it.

- **Administrator, not included:** add the user, or include all users.
- **Administrator, excluded:** remove the exclusion, or remove the eligible assignment when the role is no longer needed.
- **Emergency account:** keep it outside the policy. Remove the eligible assignment, direct or through a group. An emergency account needs only a permanently active Global Administrator assignment; if it is only eligible for that role, make it permanently active first.

See [Configure Microsoft Entra role settings in PIM](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings).

<!--- Results --->
%TestResult%
