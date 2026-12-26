# Identity-24: No app protection or approved client app required from external users

Checks whether a Conditional Access policy asks external users for something they cannot do: use an approved client app or an app protection policy. Microsoft does not support these two controls for external users, because only their home tenant can manage their device. Such a policy therefore blocks them.

A Failed result means that external users lose access to the apps of that policy. It is not a way in for an attacker.

**Review question:** Can your external users still reach the apps this policy protects?

**How to read the result**
- **Passed:** No policy that is on and requires one of these two controls applies to an external user.
- **Failed:** At least one such policy applies to an external user. The first table shows the policy, what it requires and how many external users it reaches. The second table lists those users.
- **Skipped:** There are no enabled external users (reason: No external users). Also when such a policy may apply, but a group or role could not be read, or the policy is limited to specific external tenants (reason: Guest scope not read). Also when the users or policies cannot be read.

**What counts**
- External users are the enabled B2B collaboration guests and B2B collaboration members. They count through every route: all users, guest types, groups, roles and direct assignment.
- With **Require all the selected controls**, a policy counts when one of the two controls is selected.
- With **Require one of the selected controls**, a policy counts only when it offers nothing else. If it also accepts MFA, for example, the user has another way in.
- A policy that asks for an approved client app still works, but since June 30, 2026 it can only be turned off or deleted ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/identity/conditional-access/migrate-approved-client-app)). The steps then replace it with a new policy.
- A policy for only an authentication context does not count: a normal sign-in never meets it. The result names it, because an external user it applies to needs an approved client app or app protection for the step that asks for the context. Do not exclude guests from it: when no policy applies, the context is granted without a control ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/identity-platform/developer-guide-conditional-access-authentication-context)).
- Custom roles: Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role, or a role that no longer exists, includes and excludes nobody. When a role definition that decides cannot be read, the check is Skipped.

**Needs:** Graph `users` with `userType`, `userPrincipalName`, `externalUserState` and `creationType` (permission `User.Read.All`), `identity/conditionalAccess/policies` (`Policy.Read.All`), and the members of the groups (`Group.Read.All`) and holders of the roles (`RoleManagement.Read.Directory`) that such a policy uses. `roleManagement/directory/roleDefinitions` is read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:**
- B2B direct connect users are not in your directory, so a policy that reaches only them is not judged.
- Policies that are off or in report-only do not count.
- User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them.
