Checks whether heuristically recognized old-school service/shared accounts fall within the campaign scope. A non-interactive account cannot complete a proof-up nudge and gets stuck once the allowed snoozes run out. Exclude such accounts explicitly, as a user in excludeTargets or as a direct member of the exclusion group; Learn does not document whether a nested member of an exclusion group is honored. Name heuristic, so always confirm.

**Review question:** Can this account complete a registration prompt?

**How to read the result**
- **Passed:** No name-heuristic service or shared account is in the campaign's scope, and no targeted group was deleted.
- **Investigate:** Such accounts are in or possibly in scope (nested targeting), the campaign targets deleted groups, or data could not be read.
- **Skipped:** The campaign is disabled, or no users were returned.

**Needs:** Graph `policies/authenticationMethodsPolicy`, `users`, `groups/{id}/members` and `transitiveMembers`; optional setting `CAInventory.TenantId`.

**Not proven:** The name heuristic is not exhaustive.

<!--- Results --->
%TestResult%
