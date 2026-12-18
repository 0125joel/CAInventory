A group used in an enabled CA policy (include or exclude) is not role-assignable and not in a restricted management administrative unit. For such a group, people without a privileged role, such as a regular group owner, can add themselves or others to the CA scope or exclusion; for a role-assignable group that sits with Privileged Role Administrators by default, though management can genuinely be delegated by adding group owners. What is harder: changing credentials, resetting MFA, and editing sensitive attributes of members and owners requires at least the Privileged Authentication Administrator role. Maester asks for one of the two as well (`Test-MtCaGroupsRestricted`). Microsoft itself nowhere ties role-assignable groups to Conditional Access scoping, actually recommends a regular dedicated security group for the break-glass exclusion, and explicitly states a CA group may be of any group type. A restricted management administrative unit protects an existing group without those constraints. Note: isAssignableToRole is immutable and can only be set at creation, so that route always means a new group. Dynamic and on-prem synced groups can never become one by definition. Two constraints factor into that trade-off: nesting is not supported (a group cannot be a member of a role-assignable group), so CA scoping that relies on nested groups does not work here, and a tenant can have at most 500 role-assignable groups, which is a real ceiling for a large CA set with many exclusion groups.

**How to read the result**
- **Passed:** Every existing group referenced by an enabled CA policy is role-assignable or in a restricted management administrative unit.
- **Failed:** A referenced group is neither, so an ordinary group owner or group administrator can change who the policy applies to. A public group in a restricted unit fails as well, because users can still join it themselves.
- **Skipped:** No enabled policy references groups, or none of the referenced groups exist (they were all deleted). Also when data cannot be read.

**Needs:** Graph `identity/conditionalAccess/policies`, `groups/{id}` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Only these two protections are checked, not every possible membership-management path. PIM for Groups, which CIS 1.1.2 names for the emergency account group, is not read: it needs a permission this pack does not ask for.

<!--- Results --->
%TestResult%
