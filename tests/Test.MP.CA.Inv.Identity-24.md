Checks whether a Conditional Access policy asks external users for something they cannot do: use an approved client app or an app protection policy. Microsoft does not support these two controls for external users, because only their home tenant can manage their device. Such a policy therefore blocks them.

A Failed result means that external users lose access to the apps of that policy. It is not a way in for an attacker.

**Review question:** Can your external users still reach the apps this policy protects?

**How to read the result**
- **Passed:** No policy that is on and requires one of these two controls applies to an external user.
- **Failed:** At least one such policy applies to an external user. The table shows the policy, what it requires and how many external users it reaches.
- **Skipped:** There are no enabled external users (reason: No external users). Also when such a policy may apply to an external user, but a group or role could not be read, or the policy is limited to specific external tenants, so it cannot be told whether the user is one of them (reason: Guest scope not read). Also when the users or policies cannot be read.

**What counts**
- External users are the enabled B2B collaboration guests and B2B collaboration members. They count through every route: all users, guest types, groups, roles and direct assignment.
- With **Require all the selected controls**, a policy counts when one of the two controls is selected.
- With **Require one of the selected controls**, a policy counts only when it offers nothing else. If it also accepts MFA, for example, the user has another way in.

**Needs:** Graph `users` with `userType`, `userPrincipalName`, `externalUserState` and `creationType` (permission `User.Read.All`), `identity/conditionalAccess/policies` (`Policy.Read.All`), and the members of the groups (`Group.Read.All`) and holders of the roles (`RoleManagement.Read.Directory`) that such a policy uses. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** B2B direct connect users are not in your directory, so a policy that reaches only them is not judged. Policies that are off or in report-only do not count. User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Policies** and open the policy that the table names.
2. Under **Users** > **Exclude**, select **Guest or external users** and choose at least **B2B collaboration guest users** and **B2B collaboration member users**, for all external organizations.
3. Protect external users with controls that do work for them: MFA (`MP.CA.Inv.Identity-21`), a sign-in frequency (`MP.CA.Inv.Identity-26`), or web access with limited downloads (`MP.CA.Inv.Condition-17`).

Do not solve it by adding MFA as an alternative in the same policy. Your own users could then skip app protection too.

**Skipped, Guest scope not read:** give the account of this run read access to the group or role, or exclude the external users as in step 2.

See [Conditional Access for external users](https://learn.microsoft.com/en-us/entra/external-id/authentication-conditional-access#mobile-application-management-policies).

<!--- Results --->
%TestResult%
