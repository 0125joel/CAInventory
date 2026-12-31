# Identity-20: No managed-device requirement that guests cannot meet

Checks every CA policy that is on and requires a compliant or hybrid joined device against your external users and the cross-tenant trust settings (`MP.CA.Inv.Identity-14`).

An external user's device is managed by their home tenant. It can only meet the requirement when your inbound trust accepts that device claim. Without that trust the policy blocks them. When a partner or the default setting accepts the claim, it is not certain that this covers every external user's home tenant.

**Review question:** Can your guests still sign in once this policy applies?

**How to read the result**
- **Passed:** No policy that is on and requires a compliant or hybrid joined device applies to any external user. Also Passed when there are no enabled external users.
- **Failed:** Such a policy applies to an external user, and no partner or default setting accepts the device claim. The first table shows the policy, what it requires, how many external users it reaches and the trust. The second table lists those users.
- **Investigate:** Such a policy applies and only some partners, or only the default inbound settings, accept the claim. That may not cover every external user's home tenant. A value that a partner does not set follows the default settings (Microsoft Learn). Also when data cannot be read. Also when a device policy may apply, but a group or role could not be read, or the policy is limited to specific external tenants.

**What counts**
- External users are the enabled B2B collaboration guests and members. They count through every route: all users, guest types, groups, roles and direct assignment.
- A policy that excludes all external users, or their guest type for all tenants, does not apply to them.
- The claim is a compliant device, or a hybrid joined device for the domain joined control. With **Require all the selected controls** every claim must be accepted, with **Require one of the selected controls** one of them.
- Under **Require one of the selected controls** a policy that offers another control, such as MFA, is no device requirement.
- Trust for MFA does not count: it does not make a device compliant or joined.
- A policy for only an authentication context does not count: a normal sign-in never meets it. The result names it, because an external user it applies to needs a managed device for the step that asks for the context. Do not exclude guests from it: when no policy applies, the context is granted without a control ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/identity-platform/developer-guide-conditional-access-authentication-context)).
- Custom roles: Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role, or a role that no longer exists, includes and excludes nobody. When a role definition that decides cannot be read, the result is Investigate.

**Needs:** Graph `users` with `userType`, `userPrincipalName`, `externalUserState` and `creationType`, `identity/conditionalAccess/policies`, the members of each group and the holders of each role that a device policy uses, and `policies/crossTenantAccessPolicy/partners` and `default` (read only when a device policy applies to an external user). `roleManagement/directory/roleDefinitions` (permission `RoleManagement.Read.Directory`) is read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:**
- Partner trust does not show that every guest home tenant is covered.
- A policy limited to specific external tenants is not resolved and gives Investigate.
- App protection policies and approved client apps are judged by `MP.CA.Inv.Identity-24`.
- User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them.
