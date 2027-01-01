# Auth-19: Phishing-resistant MFA enforced for administrators

Judges every user who actively holds one of the 14 directory roles that Microsoft recommends for phishing-resistant MFA (`config/admin-roles.json`). A blocked account counts too: it keeps its role and can be switched on again. Members of a group that holds a role count too.

**How to read the result**
- **Failed:** No policy counts, or at least one administrator is not covered. Also when nobody holds the role and the only policy is for browsers or for apps.
- **Passed:** Every administrator is covered by a policy that counts. Also when nobody actively holds one of these administrator roles: besides the accounts that are left out on purpose, there is nobody to judge.
- **Investigate:** The Conditional Access policies, the authentication strengths, the role list, the users, the group members or the role holders could not be read, and nothing proves a gap. Also when some administrators are not covered and the table does not show it for all of them, for example when only permanent Global Administrators are uncovered and no emergency accounts are configured.
- **Failed, one client app only:** A browser or apps policy that covers every administrator alone is named as done, and the fix adds a policy for the other client apps. Otherwise the fix is a new policy for all client apps. A report-only policy for one client app is not named as ready to switch on, and the text 'only for' is not used when an excluded app is the only reason the other client apps are not covered.

**What counts**
- The policy is on, targets all resources without an exclusion (by name or with an application filter), and requires an authentication strength with only phishing-resistant methods: FIDO2, Windows Hello for Business or certificate-based multifactor. The built-in strength and a custom one both count. A policy that accepts another control instead does not count.
- A policy with a platform, location, risk, device filter or authentication flow condition applies to only part of the sign-ins and does not count.
- A policy for browsers, or for mobile apps and desktop clients, counts together with one for the other kind: each administrator needs one of each. Each part can have its own users and exclusions. A policy for legacy clients only never counts.
- It does not matter which users a policy targets, as long as every administrator ends up covered. An exclusion wins from an inclusion within one policy.
- A user whom a policy blocks at every sign-in, on all resources and without any condition, is covered too: a block wins from every other policy (Microsoft Learn). The table shows that policy, and the steps never add people to it.
- Only configured emergency accounts and holders of Directory Synchronization Accounts may be left out; the table lists them as Allowed.
- A policy that includes or excludes external users only for specific tenants never proves that a user is covered, because Graph does not give the home tenant of a user.
- Conditional Access does not support custom roles or roles on an administrative unit (Microsoft Learn), so such a role in a policy includes and excludes nobody. A deleted group includes and excludes nobody either.

**Needs:** Graph `identity/conditionalAccess/policies` and `identity/conditionalAccess/authenticationStrength/policies` (`Policy.Read.All`), `roleManagement/directory/roleAssignmentScheduleInstances`, or `roleAssignments` without Entra ID P2, and `roleDefinitions` (`RoleManagement.Read.Directory`), `users` (`User.Read.All`) and `groups/{id}/transitiveMembers` (`Group.Read.All`). Optional settings: `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn` and `CAInventory.TenantId`.

**Not proven:** The result is a view at the moment of the run. Eligible assignments count only once activated. Administrators with only a role outside the 14, workload identities and user accounts of agents are not judged. `MP.CA.Inv.Auth-12` checks whether the administrators have registered a phishing-resistant method. Someone who is only eligible for membership of a group with a role (PIM for Groups) is not seen.
