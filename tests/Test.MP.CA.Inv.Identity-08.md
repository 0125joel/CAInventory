Checks that every group an enabled policy includes or excludes is protected: role-assignable, or in a restricted management administrative unit. Whoever can change the members of such a group decides who the policy applies to. For an ordinary group, that is every group owner and group administrator, so they can take themselves or others out of a policy. For a role-assignable group it is the Privileged Role Administrator by default, and the owners of that group. For a group in a restricted unit it is only the administrators assigned to that unit.

This is a rule of this pack. Maester asks the same (`Test-MtCaGroupsRestricted`). Microsoft does not ask for it: Learn allows any type of group in a policy and advises an ordinary security group for the exclusion of emergency accounts.

**How to read the result**
- **Passed:** Every existing group referenced by an enabled CA policy is role-assignable, or in a restricted management administrative unit and not public.
- **Failed:** A referenced group is neither, so an ordinary group owner or group administrator can change who the policy applies to. A public group in a restricted unit fails as well, because users can still join it themselves; the summary and the table say so.
- **Skipped:** No enabled policy references groups, or none of the referenced groups exist (they were all deleted). Also when data cannot be read.

**Needs:** Graph `identity/conditionalAccess/policies`, `groups/{id}` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Only these two protections are checked, not every possible membership-management path. PIM for Groups is not read: it needs a permission this pack does not ask for.

## How to fix

There are two ways to protect a group. For an existing group, the first is usually the simplest.

**1. Put it in a restricted management administrative unit**

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Roles & admins** > **Admin units** and create a unit with **Restricted management administrative unit** set to **Yes**. You can set this only while creating the unit.
2. Add the group to the unit, and give a small number of administrators a role on that unit. Others can no longer change the group.
3. A public group still lets people join by themselves. Set the privacy of that Microsoft 365 group to private.

Groups in such a unit cannot be used in PIM for Groups or in access reviews.

**2. Use a role-assignable group**

1. Create a new security group with **Microsoft Entra roles can be assigned to the group** set to **Yes**. An existing group cannot be changed.
2. Add the members and replace the old group in every policy that uses it.

Such a group cannot be dynamic, cannot come from on-premises Active Directory and cannot contain other groups. A tenant can have at most 500 of them.

See [Restricted management administrative units](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/admin-units-restricted-management) and [Role-assignable groups](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-concept).

<!--- Results --->
%TestResult%
