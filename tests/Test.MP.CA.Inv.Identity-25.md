Checks whether a guest holds a Microsoft Entra role that Microsoft labels as privileged, such as Global Administrator or Conditional Access Administrator (Zero Trust Assessment test 22128).

The home organization of a guest decides how that account is protected. When the account is taken over there, the attacker has the role in your tenant.

**Review question:** Does this guest still need the role, or does the person need an administrator account in this tenant?

**How to read the result**
- **Passed:** No user of type Guest holds a privileged role.
- **Failed:** At least one user of type Guest holds a privileged role. The table shows the role, whether the assignment is permanent, time-bound or eligible, and whether it comes through a group.
- **Skipped:** The roles, assignments or users cannot be read. Also when no guest was found, but part of the assignments, the license or the members of a group with a privileged role could not be read, or a role holder could not be found among the users.

**What counts**
- Active and eligible assignments, directly or through a group. A disabled guest counts too: the role works again as soon as the account is enabled.
- Every user of type Guest, also a local guest whose account lives in this tenant.
- An external member (a B2B user of type Member) is listed as not counted and does not fail the check.

**Needs:** Graph `roleManagement/directory/roleDefinitions` (beta, for `isPrivileged`, and v1.0), `roleManagement/directory/roleAssignmentScheduleInstances` and `roleEligibilityScheduleInstances` (with Entra ID P2 or Governance) or `roleManagement/directory/roleAssignments` (without), `groups/{id}/transitiveMembers`, `users` with `userType`, `userPrincipalName`, `externalUserState` and `creationType`, and `subscribedSkus`. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** The privileged label is in preview, and Microsoft decides which roles have it. Azure roles and roles inside other services, such as Exchange, are not read. Someone who is only eligible for membership of a group with a role (PIM for Groups) is not seen. Partner access through GDAP is not judged: those users and groups do not exist in your directory.

## How to fix

1. Ask the owner of the work whether the guest still needs the role.
2. If the person does, first create a separate administrator account in this tenant, with phishing-resistant MFA and only the role that is needed.
3. Remove the role from the guest. The columns Assignment and Through say where:
   - **Direct, with Privileged Identity Management:** in the [Microsoft Entra admin center](https://entra.microsoft.com), go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Roles**, open the role, find the guest under **Eligible roles** or **Active roles** and select **Remove**.
   - **Direct, without it:** go to **Entra ID** > **Roles & admins**, open the role, select the guest and choose **Remove assignment**.
   - **Through a group:** remove the guest from that group. Look first what else the group gives access to.

Changing the user type to Member makes this check pass, but it does not solve the problem: the home organization still protects the account.

See [Remove Microsoft Entra role assignments](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-remove-assignment).

<!--- Results --->
%TestResult%
