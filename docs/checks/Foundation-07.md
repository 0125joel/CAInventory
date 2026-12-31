# Foundation-07: Every 'All users' policy has an exclusion

Finds enabled policies that include all users and exclude nobody. Your emergency accounts then fall under the policy too, so one mistake in it can lock everyone out, with no account left to repair it. The check looks only at policies that can stop a normal sign-in: policies in report-only, policies for legacy authentication only, and policies that apply only to an authentication context, a user action or no resource at all (None) do not count.

**Review question:** Is it deliberate that this policy excludes no emergency account?

**How to read the result**
- **Passed:** No enabled sign-in-restricting policy includes All users without an excluded user, group or built-in role that an emergency account can be, be in or hold. Legacy-only policies are not counted. Also when no policy that is on and restricts normal sign-in includes all users: there is no exclusion to judge, and everything was read.
- **Investigate:** Data cannot be read, or a role definition that decides the result cannot be read.
- **Failed:** Such a policy exists. An exclusion of only guests, or of only the roles for directory synchronization, does not count: an emergency account is neither, so it is still in scope.

**Needs:** Graph `identity/conditionalAccess/policies`. Maester settings `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the result is Investigate.

**Not proven:** Emergency-account exclusions are not verified. Passed only means no enabled sign-in-restricting all-users policy is without exclusions; it does not say the exclusions are the right ones.
