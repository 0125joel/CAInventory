An enabled policy hits everyone, with no exclusion at all. Usually fine, but if your emergency accounts also fall under it, a migration can lock everyone out in one stroke. If the break-glass set was configured (`CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`), this is a proven Gap; without that set it remains a confirmation question. Report-only and step-up-only policies fall outside this check: they cannot block a sign-in.

**Review question:** Is it deliberate that this policy excludes no one?

**How to read the result**
- **Passed:** No enabled sign-in-restricting policy includes All users with zero excluded users, groups and roles.
- **Investigate:** Such a policy exists but no emergency accounts are configured, or the data cannot be read.
- **Failed:** Such a policy exists and a configured emergency account set resolves.

**Needs:** Graph `identity/conditionalAccess/policies`, and `users/{id}` for configured accounts (Read-CaiGraph). Settings `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn`, `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Emergency-account exclusions are not verified.

<!--- Results --->
%TestResult%
