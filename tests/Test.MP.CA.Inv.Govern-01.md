Aggregates the exclusions in the CA policies: user, group, role and application exclusions, and enabled all-users policies without exclusions. The technical scope is readable, the legitimacy usually isn't. Record owner, reason, end date, and approval per exclusion; without that metadata an exclusion is a finding.

**Review question:** Is this exclusion documented with an owner, reason, and end date?

**How to read the result**
- **Passed:** no policy has a user, group, role or non-Office365 application exclusion, and no enabled all-users policy lacks exclusions.
- **Investigate:** one or more policies show such signals; the table lists each policy with the excluded users, groups, roles and apps by name (at most 20 policies, and names for the first 60 objects).
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph (`identity/conditionalAccess/policies`); optionally `CAInventory.TenantId`.

**Not proven:** exception owner, reason, expiry and approval are not assessed; the inventory does not establish legitimacy.

<!--- Results --->
%TestResult%
