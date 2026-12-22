Checks every enabled CA policy that requires an approved client app or an app protection policy against your external users (B2B collaboration guests and members). Microsoft does not support these grant controls for external users: "these controls can't be applied to external guest users", because only the home tenant can manage the user's device. Without a device the policy cannot be met, so it blocks them.

**Review question:** Can your external users still reach the apps this policy protects?

**How to read the result**
- **Passed:** No enabled policy that requires an approved client app or app protection policy applies to any external user. External users are the enabled B2B collaboration guests and members, counted through every route that reaches them: all users, guest types, groups, roles and direct assignment. A policy that excludes all external users, or their guest type for all tenants, does not count.
- **Failed:** An enabled policy that requires an approved client app or app protection policy applies to an external user. Under AND every required control counts. Under OR the policy counts only when every control it lists is one of these two and it has no authentication strength; otherwise the user can satisfy it another way.
- **Skipped:** No external users are enabled (reason: No external users). Also when such a policy may apply to an external user, but a group or role that the policy uses could not be read, or the policy is limited to specific external tenants, so the home tenant cannot be told (reason: Guest scope not read). Also when data cannot be read.

**Needs:** Graph `users` with `userType`, `userPrincipalName`, `externalUserState` and `creationType` (external users, Read-CAInvDirectoryUser), `identity/conditionalAccess/policies` (v1.0), and the members of each group and the holders of each role that an app policy uses. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** B2B direct connect users are not in your directory, so a policy that reaches only them is not judged. A policy limited to specific external tenants is not resolved and is Skipped. Report-only and disabled policies do not count. User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them.

<!--- Results --->
%TestResult%
