Checks whether a guest holds a Microsoft Entra role that Microsoft labels as privileged, such as Global Administrator or Conditional Access Administrator. The home organization of a guest decides how that account is protected. When it is taken over there, the attacker has the role in your tenant.

**Review question:** Does this guest still need the role, or does the person need an administrator account in this tenant?

**How to read the result**
- **Passed:** No user of type Guest holds a privileged role. External members (B2B users with type Member) that hold one are listed.
- **Failed:** A user of type Guest holds a privileged role: active or eligible, directly or through a group. A guest with an account in this tenant and a disabled guest count too. Remove the role, or give the person an administrator account in this tenant.
- **Skipped:** The roles, assignments or users cannot be read. Also when no guest was found, but the license, the active or the eligible assignments could not be read, the members of a group with a privileged role could not be read or a role holder could not be found among the users.

**Needs:** Graph `roleManagement/directory/roleDefinitions` (beta, for `isPrivileged`, and v1.0), `roleManagement/directory/roleAssignmentScheduleInstances` and `roleEligibilityScheduleInstances` (with Entra ID P2 or Governance) or `roleManagement/directory/roleAssignments` (without), `groups/{id}/transitiveMembers`, `users` with `userType`, `userPrincipalName`, `externalUserState` and `creationType`, and `subscribedSkus`. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** The privileged label is in preview and Microsoft decides which roles have it. Azure roles and roles inside other services, such as Exchange, are not read. Someone who is only eligible for membership of a group with a role (PIM for Groups) is not seen. Partner access through GDAP has no user in your directory and is not judged. Roles that a partner tenant holds through groups of its own (GDAP) are not listed, because those groups do not exist in this tenant.

<!--- Results --->
%TestResult%
