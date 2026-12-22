An enabled policy hits everyone, with no exclusion at all. Usually fine, but if your emergency accounts also fall under it, a migration can lock everyone out in one stroke. Legacy-only policies (exchangeActiveSync and other client app types only) cannot lock out modern sign-ins and are not assessed. This check confirms whether all-users policies include every account with no way out. Report-only and step-up-only policies fall outside this check: they cannot block a sign-in.

**Review question:** Is it deliberate that this policy excludes no one?

**How to read the result**
- **Passed:** No enabled sign-in-restricting policy includes All users with zero excluded users, groups and built-in roles. Legacy-only policies are not counted.
- **Skipped:** Data cannot be read.
- **Failed:** Such a policy exists and every account is in scope.

**Needs:** Graph `identity/conditionalAccess/policies`. Maester settings `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** Emergency-account exclusions are not verified. Passed only means no enabled sign-in-restricting all-users policy is without exclusions; it does not say the exclusions are the right ones.

<!--- Results --->
%TestResult%
