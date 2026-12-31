# Identity-29: No app, managed identity or agent holds a privileged role

Checks whether a service principal (an app, a managed identity or an agent identity), or the user account of an agent, holds a Microsoft Entra role that Microsoft labels as privileged. The role can be direct, through a group, active or eligible (Zero Trust Assessment test 21836).

Conditional Access does not reach managed identities and apps of other organizations ([Workload identities](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity)). So no policy makes up for such a role.

**Review question:** What does this identity do with the role, and does it still need it? If the role is really needed, can it get the Graph permissions or the less privileged role it needs?

**How to read the result**
- **Passed:** No such holder exists, or each holder is accepted in `CAInventory.AcceptedFindings`.
- **Failed:** At least one holder is not accepted. The table shows its kind (app of this tenant, app of another organization, managed identity, agent identity, agent blueprint or user account of an agent), the role, the assignment, the group it comes through and whether it is enabled. Accepted holders stay in the table and are marked. A disabled holder counts too, because the role works again when it is switched on.
- **Investigate:** A role, an assignment, the members of a group, the accounts of agents or the users could not be read, or a holder without a type could not be found. The reason is in one sentence.

**What counts**
- Active and eligible assignments, directly or through a group, for every role that Microsoft marks as privileged (beta `isPrivileged`).
- Service principals of apps, managed identities and agent identities, and the agent blueprint.
- A user account that is an agent (`agentUser`), also when Graph returns it as a user.
- A member without a type is looked up among the service principals and then among the users. It stays Investigate when it is found nowhere.
- A user holder is a person and does not fail the check. A role that could not be read matters only when a non-user holds it.
- A holder is accepted with `MP.CA.Inv.Identity-29|<object id>=yyyy-MM-dd` in `CAInventory.AcceptedFindings`. The entry is valid for 365 days.

**Needs:** Graph `roleManagement/directory/roleDefinitions` (beta, for `isPrivileged`, and v1.0), `roleManagement/directory/roleAssignmentScheduleInstances` and `roleEligibilityScheduleInstances` (with Entra ID P2 or Governance) or `roleManagement/directory/roleAssignments` (without), `groups/{id}/transitiveMembers`, `servicePrincipals` (v1.0, for the kind and the enabled state), `organization`, `users` with `userType` and `accountEnabled`, and the agent user list. Permissions: RoleManagement.Read.Directory, Application.Read.All, Group.Read.All, User.Read.All, Organization.Read.All. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:**
- Graph application permissions: an app can be as powerful without a directory role.
- Azure roles and roles inside other services, such as Exchange, are not read.
- Who can add a secret or a certificate to the app, which is the way in for a takeover.
- The privileged label is in preview, and Microsoft decides which roles have it.
- Partner access through GDAP is not judged.
