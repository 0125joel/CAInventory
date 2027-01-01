# Identity-21: Require MFA for B2B collaboration guests and other external users

Checks whether B2B collaboration guest users and other external users have to do MFA. Guests exist as user objects, so each enabled one is judged. Other external users have no user object, so that type is judged as a whole.

Only the grant control **Require multifactor authentication**, or a block, counts. Microsoft Learn says an authentication strength only applies to external users who sign in with Microsoft Entra ID. It does not reach guests with an email one-time passcode, SAML/WS-Fed, Google federation or a Microsoft account.

The other four types (B2B collaboration member, B2B direct connect, local guest and service provider users) are checked in `MP.CA.Inv.Identity-23`.

**How to read the result**
- **Passed:** Every enabled B2B collaboration guest is covered, and a counted policy reaches Other external users. Also Passed when there is no enabled B2B collaboration guest and a counted policy reaches Other external users.
- **Failed:** At least one guest is not covered, or Other external users are not fully covered. The first table shows the policies and why each counts or not. The second table has a row per guest type and per user that is not covered. When a policy asks these guests for an authentication strength, the finding says for how many: a strength applies only to external users who sign in with Microsoft Entra ID (Microsoft Learn), so it does not count.
- **Investigate:** The policies cannot be read. Also when guests or other external users are asked for MFA only through an authentication strength: it depends on how the guest signs in whether that works.
- **Investigate, not decided:** A read that decides whether a user is covered fails (users, group members, role holders), unless another user is proven not covered. Also when a policy includes or excludes the guest type of a user only for specific external tenants, because the home tenant is not on the user object. Also when no emergency accounts are configured and every uncovered user holds a permanent Global Administrator assignment: set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`.

**What counts**
- The policy is on, requires Require multifactor authentication or blocks, on all resources without exclusions by name or with an application filter.
- No risk, platform, location, device or authentication flow condition narrows it. A policy for browsers and one for mobile apps and desktop clients count together: each guest needs one of each. With only one of the two, the result names the client apps that it is for, when that policy reaches every guest; otherwise it asks for a policy for all client apps. A policy for legacy clients only never counts. Selecting every sign-in risk level does not narrow it.
- Other external users are covered when such a policy reaches the type and does not exclude it.
- A user is covered when at least one counted policy includes the user (all users, the user, a group the user is a transitive member of, a role the user actively holds, or the guest type) and does not exclude the user in one of those ways. The exclude action overrides the include action (Microsoft Learn).
- The design does not matter: one all-users policy, a policy per persona or numbered schemes all pass when every user ends up covered.
- A user without a policy is allowed only as a configured emergency account or as a holder of Directory Synchronization Accounts, which Microsoft's templates exclude. The table lists them as Allowed.
- A group that no longer exists includes and excludes nobody (`MP.CA.Inv.Foundation-05`).
- Custom roles: Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role, or a role that no longer exists, includes and excludes nobody. The role definitions are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides cannot be read, the result is Investigate.

**Needs:** Graph `identity/conditionalAccess/policies` (`Policy.Read.All`). `users` with id, userPrincipalName, displayName, userType, accountEnabled, onPremisesSyncEnabled, externalUserState and creationType (`User.Read.All`). `groups/{id}/transitiveMembers` (`Group.Read.All`) for the groups that the policies use. `roleManagement/directory/roleAssignmentScheduleInstances`, or `roleAssignments` without Entra ID P2 or Governance (`RoleManagement.Read.Directory`), for the roles that the policies use. When a user is not covered also the emergency accounts in the settings, and `directoryObjects` and `roleDefinitions` for names. Setting `CAInventory.TenantId` (optional).

**Not proven:**
- The result is a point-in-time view. Dynamic groups update with a delay.
- Eligible role assignments count only once activated, as Conditional Access sees them.
- Disabled accounts and user accounts of agents (`users/microsoft.graph.agentUser`) are not counted.
- Guest types are recognized from the user object (userType, `#EXT#` in the user principal name, external user state, creationType Invitation). Types without a user object are judged per type.
- Workload identities are out of scope.
- Whether a guest can meet the control is not tested. A home tenant's MFA claim counts only with inbound MFA trust (`MP.CA.Inv.Identity-14`).
- How long guest sessions last is checked by `MP.CA.Inv.Identity-26`.
