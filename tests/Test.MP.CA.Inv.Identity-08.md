A group used in an enabled CA policy (include or exclude) is not role-assignable. For such a group, a regular group owner can add themselves or others to the CA scope or exclusion; for a role-assignable group that sits with Privileged Role Administrators by default, though management can genuinely be delegated by adding group owners. What is harder: changing credentials, resetting MFA, and editing sensitive attributes of members and owners requires at least the Privileged Authentication Administrator role. This is this module's own judgment call, not Microsoft advice: Microsoft nowhere ties role-assignable groups to Conditional Access scoping, actually recommends a regular dedicated security group for the break-glass exclusion, and explicitly states a CA group may be of any group type. So weigh yourself whether the risk here outweighs the constraints. Note: isAssignableToRole is immutable and can only be set at creation, so remediation always means a new group. Dynamic and on-prem synced groups can never become one by definition. Two constraints factor into that trade-off: nesting is not supported (a group cannot be a member of a role-assignable group), so CA scoping that relies on nested groups does not work here, and a tenant can have at most 500 role-assignable groups, which is a real ceiling for a large CA set with many exclusion groups.

**Review question:** May a regular group owner add themselves to this CA group?

**How to read the result**
- **Passed:** Every existing group referenced by an enabled CA policy is role-assignable.
- **Investigate:** A referenced group is not role-assignable (design judgment), or none of the groups exist.
- **Skipped:** No enabled policy references groups. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/policies`, `groups/{id}` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Only that protection property is checked, not every possible membership-management path.

<!--- Results --->
%TestResult%
