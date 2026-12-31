# Auth-10: Nested groups in the registration campaign

The Microsoft Entra service limits page lists the scenarios that support nested groups, such as Conditional Access. The registration campaign is not among them. Learn does not say literally that they are unsupported, so this check does not count on them.

It finds every targeted group, included or excluded, that has members only through nested groups. A nested group itself does not count as a member. Learn does state that a user in both an excluded and an included group is excluded.

**How to read the result**
- **Skipped (Inventory, not a control):** The table lists the targeted groups that have members only through nested groups, the side they are on and the number of those members. The deleted targeted groups are listed below the table. When no group has such members, the summary says so. When the campaign is off, it targets no groups, or only deleted groups are targeted, the summary says so.
- **Investigate:** The campaign or the memberships of its groups could not be read.

**Needs:** Graph `policies/authenticationMethodsPolicy`, `groups/{id}/members` and `transitiveMembers`, permissions `Policy.Read.All` and `Group.Read.All`. Optional setting `CAInventory.TenantId`.

**Not proven:** A listed group means the outcome cannot be relied on, not that nested members are proven to be left out or included. An empty list only means none were found.
