The Microsoft Entra service limits page lists the scenarios that support nested groups, for example Conditional Access. The registration campaign is not among them. Learn does not say literally that nested groups are unsupported, so this check does not count on them. It finds every targeted group (include and exclude) that has members only through nested groups. Learn does state that a user in both an excluded and an included group is excluded.

**How to read the result**
- **Passed:** Group targets of the campaign have no nested-only members. Deleted targeted groups are listed but do not change the result.
- **Failed:** Nested-only members exist in a targeted group.
- **Skipped:** The campaign is disabled or has no group targets, or every targeted group was deleted. Also when data cannot be read.

**Needs:** Graph `policies/authenticationMethodsPolicy`, `groups/{id}/members` and `transitiveMembers`; optional setting `CAInventory.TenantId`.

**Not proven:** How the campaign handles nested members is not documented, so a Failed result means the outcome cannot be relied on, not that nested members are proven to be left out or included. A pass only means none were found.

<!--- Results --->
%TestResult%
