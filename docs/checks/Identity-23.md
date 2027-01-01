# Identity-23: Authentication strength without SMS or voice for Entra-backed external users

Checks whether the external users who normally have an Entra account must use an authentication strength without SMS or voice. These are B2B collaboration member users, B2B direct connect users, local guest users and service provider users. Members and local guests are judged per user. The other two types have no user object and are judged as a whole.

Microsoft names SMS and phone calls as weak MFA methods for external accounts (SIM swapping, phishing). Microsoft-provided SMS and voice retire for external users on 1 July 2027, and for local guest users on 1 February 2027.

This is stricter than Microsoft's own guidance. For guests, Microsoft recommends the built-in **Multifactor authentication** strength. A tenant that follows that advice fails here by design. `MP.CA.Inv.Identity-21` checks the MFA grant control for the other types.

**How to read the result**
- **Passed:** Every enabled member and local guest is covered. Counted policies reach service provider users, and reach B2B direct connect users unless it is closed. The same holds when there is no enabled member or local guest.
- **Failed:** At least one user or type is not covered. The first table shows the policies and why each counts or not. The second table has a row per guest type and per user that is not covered.
- **Investigate:** The policies or authentication strengths cannot be read.
- **Investigate, not decided:** B2B direct connect is not known to be closed, no policy covers it, and nothing else fails. Also when a policy includes or excludes the guest type of a user only for specific external tenants, because the home tenant is not on the user object. Also when no emergency accounts are configured and every uncovered user holds a permanent Global Administrator assignment: set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`.

**What counts**
- The policy is on and blocks, or requires a strength in which no combination has `sms` or `voice`, on all resources without exclusions by name or with an application filter.
- Plain Require MFA and the built-in Multifactor authentication strength do not count: both still accept SMS and voice.
- No risk, platform, location, device or authentication flow condition narrows it. A policy for browsers and one for mobile apps and desktop clients count together: each external user needs one of each. With only one of the two, the result names the client apps that it is for, when that policy reaches every external user; otherwise it asks for a policy for all client apps. A policy for legacy clients only never counts.
- A user is covered when at least one counted policy includes the user (all users, the user, a group the user is a transitive member of, a role the user actively holds, or the guest type) and does not exclude the user in one of those ways. The exclude action overrides the include action (Microsoft Learn).
- The design does not matter: one all-users policy, a policy per persona or numbered schemes all pass when every user ends up covered.
- B2B direct connect is closed when the cross-tenant settings block it for all users (`usersAndGroups`) or for all applications, in the default and in every partner. A partner without its own setting follows the default. A closed type is no gap and needs no policy.
- A user without a policy is allowed only as a configured emergency account or as a holder of Directory Synchronization Accounts, which Microsoft's templates exclude. The table lists them as Allowed.
- A group that no longer exists includes and excludes nobody (`MP.CA.Inv.Foundation-05`).
- Custom roles: Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role, or a role that no longer exists, includes and excludes nobody. The role definitions are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides cannot be read, the result is Investigate.

**MFA trust**
- B2B direct connect users always do MFA in their home tenant, so they need inbound MFA trust.
- B2B collaboration members need it when the strength has no combination made only of password, SMS, voice, Authenticator push and software OATH.
- When such a policy covers them and default inbound MFA trust is off, the finding says so. These users are blocked rather than let in, so this never fails the check.

**Needs:** Graph `identity/conditionalAccess/policies` and `identity/conditionalAccess/authenticationStrength/policies` (`Policy.Read.All`). Only when a home-tenant-only strength covers a user or type, or to judge B2B direct connect: `policies/crossTenantAccessPolicy/default` and `partners` (`Policy.Read.All`). `users` with id, userPrincipalName, displayName, userType, accountEnabled, onPremisesSyncEnabled, externalUserState and creationType (`User.Read.All`). `groups/{id}/transitiveMembers` (`Group.Read.All`) for the groups that the policies use. `roleManagement/directory/roleAssignmentScheduleInstances`, or `roleAssignments` without Entra ID P2 or Governance (`RoleManagement.Read.Directory`), for the roles that the policies use. When a user is not covered also the emergency accounts in the settings, and `directoryObjects` and `roleDefinitions` for names. Setting `CAInventory.TenantId` (optional).

**Not proven:**
- The result is a point-in-time view. Dynamic groups update with a delay.
- Eligible role assignments count only once activated, as Conditional Access sees them.
- Disabled accounts and user accounts of agents (`users/microsoft.graph.agentUser`) are not counted.
- Guest types are recognized from the user object (userType, `#EXT#` in the user principal name, external user state, creationType Invitation). Types without a user object are judged per type.
- Workload identities are out of scope.
- B2B collaboration members are usually Entra accounts, but a member invited with Gmail or a one-time passcode is not reached by a strength.
- SMS and voice in the authentication methods policy are not checked here.
- Whether service provider users, federated MFA or a Temporary Access Pass can meet the strength is not tested. Graph does not say whether the tenant has service provider users, so that type is always judged.
- How long guest sessions last is checked by `MP.CA.Inv.Identity-26`.
