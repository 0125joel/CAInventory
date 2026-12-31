# Device-07: Device registration and join

Reads who may register and join devices and whether MFA is required for that. Microsoft Learn (Manage device identities): "We recommend organizations use the Register or join devices user action" in Conditional Access instead of the legacy tenant-wide MFA setting; Microsoft's Zero Trust Assessment (test 21872) asks for the same.

So only an enabled CA policy on the 'Register or join devices' user action (urn:user:registerdevice) that requires MFA counts, and the legacy setting should be off: Microsoft warns that the policy is not properly enforced otherwise.

A policy requires MFA when MFA or an authentication strength is its only grant control (Test-CAInvPolicyRequiresMfa). It must also reach every user: Microsoft Learn ('Require multifactor authentication for device registration') includes all users and excludes only emergency accounts.

Joining a device without MFA undermines 'require compliant/hybrid device' controls. MFA at Intune enrollment is checked by MP.CA.Inv.Condition-14.

**How to read the result**
- **Passed:** every enabled user, member or guest, is covered by an enabled CA policy on the register-device user action that requires MFA and has no narrowing condition, the legacy setting is `notRequired`, and the quota is 10 or less. Also when nobody may register or join a device: both settings are **None**.
  - A user is covered when at least one such policy includes the user (all users, the user, a group the user is a transitive member of, a role the user actively holds, or the user's guest type) and does not exclude the user in one of those ways.
  - A user that no policy covers is allowed only as a configured emergency account (`CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`) or as a holder of Directory Synchronization Accounts.
  - One table lists each policy on this user action and why it does or does not count.
- **Failed:** the tables show the legacy setting, the policies on this user action and the device limit.
  - Failed when the legacy setting is `required` and an enabled policy targets device registration (Microsoft Learn says such a policy is then not properly enforced).
  - Failed when the legacy setting is `required` and no policy exists: MFA is enforced by the legacy setting only, and Microsoft recommends the policy instead.
  - Failed when the legacy setting is `notRequired` and no enabled policy targets device registration.
  - Failed when the legacy setting is `notRequired` and enabled policies target device registration but none requires MFA.
  - Failed when policies require MFA on the user action but every one of them applies to only part of the sign-ins (a device platform, location, client app, risk or device filter condition); the table lists what narrows each one.
  - Failed when any enabled user is not covered by a policy that requires MFA: the conclusion says how many of how many users are covered, and the table names the others and why.
  - Failed when the device limit per user is above 10.
- **Investigate:** Graph returns no device limit and nothing else fails. A read that decides whether a user is covered fails (the users, the members of a group or the holders of a role), unless another user is proven not to be covered. Also when data cannot be read. Also when no emergency accounts are configured and every uncovered user holds a permanent Global Administrator assignment, because such a user may be an emergency account. Set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. Also when the MFA value is missing or unrecognized.
  - Also when a policy includes or excludes the guest type of a user only for specific external tenants, because the home tenant of a user cannot be read.

**Device limit:** Microsoft's Zero Trust Assessment (test 21837) asks for a limit of 10 devices per user or fewer. The Microsoft default is 50. A limit above 10 is Failed. The result names the source.

**Needs:**

- Graph `policies/deviceRegistrationPolicy` and `identity/conditionalAccess/policies` (Read-CAInvGraph).
- `users` with id, userPrincipalName, displayName, userType, accountEnabled, onPremisesSyncEnabled, externalUserState and creationType (permission `User.Read.All`), read once per run and shared by the coverage checks.
- `groups/{id}/transitiveMembers` (permission `Group.Read.All`) for each group that a qualifying policy includes or excludes, once per group and run.
- `roleManagement/directory/roleAssignmentScheduleInstances` (or `roleManagement/directory/roleAssignments` in a tenant without Entra ID P2 or Governance) (permission `RoleManagement.Read.Directory`) for each role that a qualifying policy includes or excludes, and for Directory Synchronization Accounts when a user is not covered, once per role and run.
- When a user is not covered, `users/{id}` for the emergency accounts in `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn` (optional), and `directoryObjects/{id}` and `roleManagement/directory/roleDefinitions` for the names in the table.
- Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Investigate.

**Not proven:**

- The result is a point-in-time view of the users, group members and role assignments at run time.
- Dynamic groups update with a processing delay.
- Eligible role assignments count only once activated; administrative-unit scoped and custom roles are not supported by Conditional Access itself.
- Disabled accounts are not counted.
- User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them.
- Guest types are recognized from the user object; B2B direct connect, service provider and other external users have no user object and are judged per guest type.
- Workload identities are out of scope.
- Other conditions of a policy that do not narrow it (such as an excluded application) are not judged.
