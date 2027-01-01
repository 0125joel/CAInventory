# Identity-30: Privileged roles are held by cloud-only accounts

Checks whether a user that is synchronized from on-premises Active Directory holds a Microsoft Entra role that Microsoft labels as privileged, such as Global Administrator (Microsoft best practice for roles, number 9, and Zero Trust ZT 21814).

A synchronized account is managed in your own directory. An attacker who takes over that directory can use the account, and so the privileged role, in your tenant.

**Review question:** Does this person need a cloud-only administrator account in this tenant, with phishing-resistant MFA, instead of the synchronized account?

**How to read the result**
- **Passed:** No synchronized user holds a privileged role. Cloud accounts (where Graph returns null or false for synchronization) do not fail the check.
- **Failed:** At least one synchronized user holds a privileged role. The table shows the role, whether the assignment is permanent, time-bound or eligible, whether it comes through a group, and whether the account is enabled. A disabled account counts too: the role works again as soon as the account is enabled.
- **Investigate:** The roles, assignments, users or the members of a group could not be read, or a role holder could not be found among the users. No synchronized privileged holder was proven in that case. The reason is in the result.

**What counts**
- Active and eligible assignments, directly or through a group. The members of a group are read only for a group that holds a privileged role.
- Every user with `onPremisesSyncEnabled` true.
- Service principals, devices and agents as holders are no person and do not fail the check.
- Synchronized users with only a role without the privileged label do not count. The fact "Other roles" tells how many, counted directly, so that a reader sees them.

**Needs:** Graph `roleManagement/directory/roleDefinitions` (beta, for `isPrivileged`, and v1.0), `roleManagement/directory/roleAssignmentScheduleInstances` and `roleEligibilityScheduleInstances` (with Entra ID P2 or Governance) or `roleManagement/directory/roleAssignments` (without), `groups/{id}/transitiveMembers`, `users` with `onPremisesSyncEnabled`, `accountEnabled` and `userPrincipalName`, and `subscribedSkus`. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:**
- Azure roles and roles inside other services, such as Exchange, are not read.
- Someone who is only eligible for membership of a group with a role (PIM for Groups) is not seen.
- Whether a cloud account uses a password that is also used on-premises is not seen.
- The privileged label is in preview, and Microsoft decides which roles have it.
