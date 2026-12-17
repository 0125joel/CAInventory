Microsoft creates Conditional Access policies in the tenant itself, in report-only, and turns them on by itself no less than 30 days later unless you set them to Off. They cannot be renamed or deleted; you can only adjust the state and the exclusions. This check inventories them and tests whether the emergency accounts are excluded, so your own CA rollout doesn't get overtaken partway through by policy the customer didn't turn on themselves. Baseline security mode policies are labeled separately: those are created by the administrator and don't turn on by themselves. Note that Graph has no field that marks a managed policy; recognition relies on the name prefix Microsoft documents.

**How to read the result**
- **Passed:** No policy matches the Microsoft-managed name prefix or Baseline security mode names, or every restricting match that includes a configured emergency account excludes it, directly, through a group or through a role. Microsoft-managed policies in report-only are named, because Microsoft can switch them on.
- **Skipped:** No emergency accounts are configured while a match restricts sign-in. Set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. Also when no restricting match includes a configured emergency account (it targets other users or groups, guests, or agent or workload identities), or when data cannot be read.
- **Failed:** A configured emergency account is not excluded from a restricting match that includes it. The match is on, or it is a Microsoft-managed policy in report-only: the exclusion has to be there before Microsoft switches it on.

**Needs:** Graph `identity/conditionalAccess/policies`, `groups/{id}/transitiveMembers`, `users/{id}` (Read-CAInvGraph). Settings `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn`, `CAInventory.TenantId`.

**Not proven:** Origin is classified by name, not authoritatively. Graph v1.0 does not expose the managed origin, so a policy can share a recognized name without being Microsoft-managed, and finding no match is not a shortcoming. A match counts as including an emergency account through all users, the account itself, a group it is a transitive member of, or any directory role; role membership is not resolved, so a role include counts on the safe side. A match without a user include (agent identities, agent users, guests only, workload identities) is not checked for exclusions.

<!--- Results --->
%TestResult%
