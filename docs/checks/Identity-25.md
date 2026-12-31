# Identity-25: No guest holds a privileged role

Checks whether a guest holds a Microsoft Entra role that Microsoft labels as privileged, such as Global Administrator or Conditional Access Administrator (Zero Trust Assessment test 22128).

The home organization of a guest decides how that account is protected. When the account is taken over there, the attacker has the role in your tenant.

**Review question:** Does this guest still need the role, or does the person need an administrator account in this tenant?

**How to read the result**
- **Passed:** No user of type Guest holds a privileged role.
- **Failed:** At least one user of type Guest holds a privileged role. The table shows the role, whether the assignment is permanent, time-bound or eligible, and whether it comes through a group.
- **Investigate:** The roles, assignments or users cannot be read. Also when no guest was found, but part of the assignments, the license or the members of a group with a privileged role could not be read, or a role holder could not be found among the users.

**What counts**
- Active and eligible assignments, directly or through a group. A disabled guest counts too: the role works again as soon as the account is enabled.
- Every user of type Guest, also a local guest whose account lives in this tenant.
- An external member (a B2B user of type Member) is listed as not counted and does not fail the check.

**Needs:** Graph `roleManagement/directory/roleDefinitions` (beta, for `isPrivileged`, and v1.0), `roleManagement/directory/roleAssignmentScheduleInstances` and `roleEligibilityScheduleInstances` (with Entra ID P2 or Governance) or `roleManagement/directory/roleAssignments` (without), `groups/{id}/transitiveMembers`, `users` with `userType`, `userPrincipalName`, `externalUserState` and `creationType`, and `subscribedSkus`. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:**
- The privileged label is in preview, and Microsoft decides which roles have it.
- Azure roles and roles inside other services, such as Exchange, are not read.
- Someone who is only eligible for membership of a group with a role (PIM for Groups) is not seen.
- Partner access through GDAP is not judged: those users and groups do not exist in your directory.
