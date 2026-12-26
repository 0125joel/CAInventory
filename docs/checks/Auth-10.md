# Auth-10: No nested groups in the registration campaign

The Microsoft Entra service limits page lists the scenarios that support nested groups, such as Conditional Access. The registration campaign is not among them. Learn does not say literally that they are unsupported, so this check does not count on them.

It finds every targeted group, included or excluded, that has members only through nested groups. A nested group itself does not count as a member. Learn does state that a user in both an excluded and an included group is excluded.

**How to read the result**
- **Passed:** No targeted group has nested-only members. Deleted targeted groups are listed and do not change the result.
- **Failed:** A targeted group has nested-only members. The table shows the group, its side and the number of those members. The raw data lists their ids.
- **Skipped:** The campaign is disabled, has no group targets, or every targeted group was deleted. Also when data could not be read.

**Needs:** Graph `policies/authenticationMethodsPolicy`, `groups/{id}/members` and `transitiveMembers`, permissions `Policy.Read.All` and `Group.Read.All`. Optional setting `CAInventory.TenantId`.

**Not proven:** A Failed result means the outcome cannot be relied on, not that nested members are proven to be left out or included. A pass only means none were found.
