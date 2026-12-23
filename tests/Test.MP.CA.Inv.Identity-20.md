Checks every enabled CA policy that requires a compliant or hybrid joined device against your external users (B2B collaboration guests and members) and the cross-tenant trust settings (Identity-14). An external user's device is managed by their home tenant, so it can only meet the requirement when your inbound trust accepts that device claim. Without that trust the policy blocks them. When a partner or the default setting accepts the claim, it is not certain that this covers every external user's home tenant.

**Review question:** Can your guests still sign in once this policy applies?

**How to read the result**
- **Passed:** No enabled policy that requires a compliant or hybrid joined device applies to any external user. External users are the enabled B2B collaboration guests and members, counted through every route that reaches them: all users, guest types, groups, roles and direct assignment. A policy that excludes all external users, or their guest type for all tenants, does not count.
- **Failed:** An enabled device policy that applies to an external user has no partner or default cross-tenant setting that accepts the device claim it requires (compliant device, or hybrid joined device for the domain joined control). Under AND every required claim must be accepted, under OR one of them. Trust for MFA does not count: it does not make a device compliant or joined.
- **Investigate:** A device policy applies to an external user and a partner (or, when no partner is named, the default inbound setting) accepts the claim. That may not cover every external user's home tenant.
- **Skipped:** No external users are enabled (reason: No external users). Also when a device policy may apply to an external user, but a group or role that the policy uses could not be read, or the policy is limited to specific external tenants, so the home tenant cannot be told (reason: Guest scope not read). Also when data cannot be read.

**Needs:** Graph `users` with `userType`, `userPrincipalName`, `externalUserState` and `creationType` (external users, Read-CAInvDirectoryUser), `identity/conditionalAccess/policies`, the members of each group and the holders of each role that a device policy uses, and `policies/crossTenantAccessPolicy/partners` and `default` (read only when a device policy applies to an external user). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** Partner trust does not establish device-trust coverage for every guest home tenant. App protection policies and approved client apps for external users are judged by MP.CA.Inv.Identity-24. A policy limited to specific external tenants is not resolved and is Skipped. User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them.

## How to fix

Choose per policy in the table:

- **You do not manage the devices of guests, which is the normal situation:** exclude **Guest or external users** from the policy. Then make sure that guests do have to do MFA (`MP.CA.Inv.Identity-21`).
- **You trust the device management of a partner:** In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **External Identities** > **Cross-tenant access settings** > **Organizational settings**, open the inbound access of the partner, select **Trust settings** and accept compliant or hybrid joined devices, whichever the policy asks for. Other guests stay blocked.

**Investigate:** compare the home tenants of your guests with the partners you trust. A guest from another tenant cannot meet the policy. If your default settings accept the claim, you trust the device management of every tenant. Limit that to partners you know, unless you want this.

See [Conditional Access for external users](https://learn.microsoft.com/en-us/entra/external-id/authentication-conditional-access).

<!--- Results --->
%TestResult%
