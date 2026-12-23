Lists the applications excluded from a CA policy, by name and not just their appId. Every exclusion is a deliberate gap in the policy and should be confirmed as such. Factor in service dependencies: cloud apps rely on each other, so a policy on one app carries through to another. Anyone using Microsoft Teams also falls under the policy on SharePoint Online and Exchange Online, because Teams calls those resources. That is not visible from the policy configuration itself and is a known source of surprises with app-targeted policies. The ownership check per excluded app runs via Foundation-14.

**How to read the result**
- **Passed:** No CA policy excludes an application, or no exclusion is a gap. The keywords Office365 (shown as Office 365) and MicrosoftAdminPortals (shown as Microsoft Admin Portals) are judged like an app, and so is an application filter in exclude mode (shown as 'Apps that match the filter'). An exclusion is not a gap when the policy blocks every app except the ones it allows, when the policy blocks device code flow and excludes the Device Registration Service (Microsoft Learn asks for that exclusion), when another policy that is on asks the same for that app and the same users (an MFA baseline for all users also counts when another policy is a complete baseline, see Failed), when the policy only sets session controls, when it is not on, or when you accepted the app.
- **Failed:** A policy that is on excludes an application and no other policy asks the same for it, so sign-ins to that app skip the requirement. The MFA baseline (all users, all apps) fails with an excluded app, unless another policy that is on is itself a complete baseline for the same users: all users, all resources, no app exclusion, no application filter, no narrowing condition, and a grant that asks at least as much (the judgement then reads 'Covered'). The reason: Microsoft Learn asks for a baseline MFA policy targeting all users and all resources without any app exclusions; CIS Microsoft 365 Foundations Benchmark 5.2.2.2 asks the same. Microsoft's Zero Trust Assessment (test 35001) asks to exclude Azure Rights Management Services; Microsoft Learn gives that only as a last resort for external users, so it still counts as an exclusion here. To accept an exclusion in another policy, add `MP.CA.Inv.Foundation-12|<app id or name>=yyyy-MM-dd` to `CAInventory.AcceptedFindings`; it is valid for 365 days.
- The table names each excluded application and the policy that excludes it; an application that is not present in your tenant is shown by its appId. The column Judgement says why an exclusion is or is not a gap.
- **Skipped:** Data cannot be read.

**Needs:** Graph `identity/conditionalAccess/policies` and `servicePrincipals` filtered by appId (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**A policy that applies to nobody** does not count: everything it includes is None, a custom or deleted role, or a user, group, role or guest type that it also excludes (Microsoft Learn: None selects no users, and an exclusion overrides an inclusion). Its excluded apps leave nothing open. Whether a group in the policy is empty is not judged here.

**Who counts as the same users:** another policy covers an excluded app only when it applies to everyone the first policy applies to. People, accounts of agents, and workload or agent identities are compared apart: a policy for all users does not apply to the accounts of agents (Microsoft Learn). The comparison uses what the two policies name. An exclusion that only the other policy has counts as a difference when it can remove someone the first policy applies to.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When something that decides the result cannot be read or was not returned (a role definition, the user conditions of the policy, or which accounts belong to agents), the check is Skipped.

**Not proven:** another policy counts as cover only when it has no narrowing condition, no application filter and no exclusion that the first policy does not have. For a filter exclusion it must target All resources and exclude no app. A policy that requires an authentication strength asks at least as much as one that requires MFA, unless the strength is not proven to satisfy MFA; MFA never replaces a strength. Cover by several policies together is not recognized. Members of groups and holders of roles are not read, so a user who is covered through another group than the first policy names shows as a gap. A policy that includes `Office365` covers Exchange Online, SharePoint Online and Teams, and a policy that excludes `Office365` does not; no other member of the suite is known here.

## How to fix

The column Judgement says why an exclusion is a gap. For each app:

- **The exclusion is not needed:** remove the app from **Target resources** > **Exclude** in the policy.
- **The app cannot meet this requirement:** create a second policy for that app and the same users that asks at least as much.
- **The exclusion is in the MFA baseline for all users:** remove it, or make another policy a complete baseline. This one cannot be accepted.
- **You decided to keep the exclusion in another policy:** record it in `CAInventory.AcceptedFindings`, for example `MP.CA.Inv.Foundation-12|<app id or name>=yyyy-MM-dd`. It is valid for 365 days.

Test in Report-only before you remove an exclusion. An excluded app is often there because sign-ins failed.

<!--- Results --->
%TestResult%
