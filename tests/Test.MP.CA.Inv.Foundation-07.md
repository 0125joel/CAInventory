An enabled policy hits everyone, with no exclusion at all. Usually fine, but if your emergency accounts also fall under it, a migration can lock everyone out in one stroke. Legacy-only policies (exchangeActiveSync and other client app types only) cannot lock out modern sign-ins and are not assessed. This check confirms whether all-users policies include every account with no way out. Report-only and step-up-only policies fall outside this check: they cannot block a sign-in.

**Review question:** Is it deliberate that this policy excludes no one?

**How to read the result**
- **Passed:** No enabled sign-in-restricting policy includes All users with zero excluded users, groups and roles. Legacy-only policies are not counted.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** Such a policy exists and every account is in scope.

**Needs:** Graph `identity/conditionalAccess/policies`. Maester settings `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Emergency-account exclusions are not verified. Passed only means no enabled sign-in-restricting all-users policy is without exclusions; it does not say the exclusions are the right ones.

<!--- Results --->
%TestResult%
