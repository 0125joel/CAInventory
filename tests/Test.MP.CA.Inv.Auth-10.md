Microsoft Learn does not document whether the registration campaign honors nested members of a targeted group. This check finds every targeted group (include and exclude) that has nested members and reports it as Review required, never as a proven gap. Learn does state that a user in both an excluded and an included group is excluded.

**Review question:** Does the campaign reach everyone you want it to reach?

**How to read the result**
- **Passed:** Group targets of the campaign have no nested-only members. Deleted targeted groups are listed but do not change the result.
- **Investigate:** Nested-only members exist in a targeted group, or a targeted group was deleted.
- **Skipped:** The campaign is disabled or has no group targets. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `policies/authenticationMethodsPolicy`, `groups/{id}/members` and `transitiveMembers`; optional setting `CAInventory.TenantId`.

**Not proven:** How the campaign handles nested members is not documented, so a pass only means none were found.

<!--- Results --->
%TestResult%
