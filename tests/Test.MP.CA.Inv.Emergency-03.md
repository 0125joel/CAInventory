Checks whether the emergency account is explicitly excluded from every CA policy that can block or restrict a sign-in. Report-only policies block nothing and do not need to exclude the emergency account; policies that only act on an authentication context or a user action likewise don't. If not, a policy can block your emergency account at exactly the moment you need it.

**Review question:** Is this emergency account excluded from everything that can block a sign-in?

**How to read the result**
- **Passed:** every configured emergency account is excluded, directly or through a group (including nested membership), from every enabled sign-in-restricting policy.
- **Investigate:** the only gaps are in policies that also use role exclusions, which need confirmation; a Graph read fails.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn); no enabled sign-in-restricting policy exists.
- **Failed:** an account is not excluded from such a policy that has no role exclusions.

**Needs:** Graph (`identity/conditionalAccess/policies`, `users/{id}`, `groups/{id}/transitiveMembers`). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

The result lists each account and policy it is not excluded from. A passed result shows how many policies each account is excluded from.

**Not proven:** report-only and context/action-only policies are not assessed; role exclusions are not resolved.

<!--- Results --->
%TestResult%
