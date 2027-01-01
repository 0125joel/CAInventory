# Identity-22: Security info registration protected

Checks whether every enabled user is covered by a CA policy that is on and targets the user action **Register security information** (`urn:user:registersecurityinfo`) with a meaningful control. Without it, anyone with a stolen password can register their own MFA method on the account.

**How to read the result**
- **Passed:** Every enabled user, member or guest, is covered. When the protection rests only on a device control, the finding says so.
- **Failed:** No policy that is on protects the action, or at least one user is not covered. The tables show the policies and why each counts or not, and the users that are not covered (the first 50, the raw data up to 500).
- **Investigate:** A read that decides whether a user is covered fails (users, group members, role holders), unless another user is proven not covered. Also when a policy includes or excludes the guest type of a user only for specific external tenants, because the home tenant is not on the user object. Also when no emergency accounts are configured and every uncovered user holds a permanent Global Administrator assignment: set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. Also when the policies cannot be read, or the named locations cannot be read and the result depends on which ones are trusted. Also when the policies name locations in more combinations than the check can compare.

**What counts**
- The control is MFA or an authentication strength that is MFA, a block, or a compliant or hybrid joined device. A choice between these controls (OR) counts too, because each of them stops someone with only a password. A choice with another control, such as terms of use or a custom control, does not count.
- Trusted locations may be left out, because [Microsoft's policy to secure registration](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-security-info-registration) includes any location and excludes the trusted ones. A policy that includes only some locations, or leaves out a location that is not marked as trusted or is not in the named locations, does not count on its own.
- Policies for different locations count together when a sign-in from any location that is not trusted always meets one of them, for example one for every location except a country and one for that country. This is judged per user, so both policies have to include the user.
- Any other condition (device platform, risk, device filter or authentication flow) applies the policy to only part of the sign-ins, so it does not count. A policy for browsers and one for mobile apps and desktop clients count together: each user needs one of each. With only one of the two, the result names the client apps that it is for, when that policy protects every user; otherwise it asks for a policy for all client apps. A policy for legacy clients only never counts. With policies for different locations, the browser and the apps are each judged at every location.
- A user is covered when at least one counted policy includes the user (all users, the user, a group the user is a transitive member of, a role the user actively holds, or the guest type) and does not exclude the user in one of those ways. The exclude action overrides the include action (Microsoft Learn).
- The design does not matter: one all-users policy, a policy per persona or numbered schemes all pass when every user ends up covered.
- A user without a policy is allowed only as a configured emergency account or as a holder of Directory Synchronization Accounts, which Microsoft's templates exclude. The table lists them as Allowed.
- A group that no longer exists includes and excludes nobody (`MP.CA.Inv.Foundation-05`).
- Custom roles: Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role, or a role that no longer exists, includes and excludes nobody. When a role definition that decides cannot be read, the check is Investigate.

A Temporary Access Pass (`MP.CA.Inv.Auth-03`) satisfies an MFA requirement, so users without a method can start. A block, or a design with only trusted locations, stops a pass from being used elsewhere. A pass does not work for guests from another organization, so Microsoft leaves guests out of this policy and gives them a second one that blocks registration outside trusted locations. Registration of Windows Hello for Business and macOS Platform SSO credentials falls under this policy since 6 July 2026.

**Needs:** Graph `identity/conditionalAccess/policies` (`Policy.Read.All`), and `identity/conditionalAccess/namedLocations` with the same permission when a policy includes or leaves out a named location. `users` with id, userPrincipalName, displayName, userType, accountEnabled, onPremisesSyncEnabled, externalUserState and creationType (`User.Read.All`). `groups/{id}/transitiveMembers` (`Group.Read.All`) for the groups that the policies use. `roleManagement/directory/roleAssignmentScheduleInstances`, or `roleAssignments` without Entra ID P2 or Governance (`RoleManagement.Read.Directory`), for the roles that the policies use. When a user is not covered also the emergency accounts in the settings, and `directoryObjects` and `roleDefinitions` for names. Setting `CAInventory.TenantId` (optional).

**Not proven:**
- The result is a point-in-time view. Dynamic groups update with a delay.
- Whether a trusted location is too broad, or rightly marked as trusted, is not judged.
- Disabled accounts, user accounts of agents and workload identities are not counted.
- Combined registration must be enabled for the user action to apply.
- Users who register before any policy applies, and the legacy registration paths, are not covered.
