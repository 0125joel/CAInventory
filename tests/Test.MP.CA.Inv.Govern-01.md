Aggregates the exclusions in the CA policies: user, group, role and application exclusions. The technical scope is readable, the legitimacy usually isn't. Record owner, reason, end date, and approval per exclusion; without that metadata an exclusion is a finding.

**How to read the result**
- **Passed:** no policy that is on excludes users, groups or roles, or every exclusion is accounted for: a configured emergency account, the Directory Synchronization Accounts role or its holders, a group without other members or that no longer exists, a group in an active access review, or an object you accepted in `CAInventory.AcceptedFindings`.
- **Failed:** a policy that is on excludes a user, group or role that nothing accounts for. The table lists each policy with the excluded users, groups, roles and apps by name (at most 20 policies, and names for the first 60 objects), and which ones are not accounted for. To accept one, document it and add `MP.CA.Inv.Govern-01|<id or name>=yyyy-MM-dd` to `CAInventory.AcceptedFindings`. It is valid for 365 days: CIS asks to review exclusions every year.
- **Skipped:** The only exclusions left are permanent Global Administrators and no emergency accounts are configured. Set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. Also when a policy has an unknown state or incomplete conditions, or a Graph read fails, and no exclusion is proven to be unaccounted for.

**Needs:** Graph (`identity/conditionalAccess/policies`, `groups/{id}/transitiveMembers`, role assignments, `identityGovernance/accessReviews/definitions` with `AccessReview.Read.All`); optionally `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`, `CAInventory.AcceptedFindings` and `CAInventory.TenantId`.

**Not proven:** exception owner, reason and approval are not read; an accepted object only records that you reviewed it. MP.CA.Inv.Foundation-12 judges the excluded applications, and MP.CA.Inv.Emergency-03 whether the emergency accounts are excluded.

<!--- Results --->
%TestResult%
