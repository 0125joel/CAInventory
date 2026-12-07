Microsoft creates Conditional Access policies in the tenant itself, in report-only, and turns them on by itself no less than 30 days later unless you set them to Off. They cannot be renamed or deleted; you can only adjust the state and the exclusions. This check inventories them and tests whether the emergency accounts are excluded, so your own CA rollout doesn't get overtaken partway through by policy the customer didn't turn on themselves. Baseline security mode policies are labeled separately: those are created by the administrator and don't turn on by themselves. Note that Graph has no field that marks a managed policy; recognition relies on the name prefix Microsoft documents.

**Review question:** Do you want to leave this Microsoft-managed policy as is?

**How to read the result**
- **Passed:** No policy matches the Microsoft-managed name prefix or Baseline security mode names, or every enabled sign-in-restricting match excludes the configured emergency accounts and none is report-only.
- **Investigate:** A match is report-only, an exclusion depends on roles, no emergency accounts are configured, or data cannot be read.
- **Failed:** A configured emergency account lacks a user or group exclusion from an enabled restricting match that has no role exclusions (a policy with role exclusions gives Investigate, since role membership is not resolved).

**Needs:** Graph `identity/conditionalAccess/policies`, `groups/{id}/transitiveMembers`, `users/{id}` (Read-CAInvGraph). Settings `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn`, `CAInventory.TenantId`.

**Not proven:** Origin is classified by name, not authoritatively. Graph v1.0 does not expose the managed origin, so a policy can share a recognized name without being Microsoft-managed, and finding no match is not a shortcoming.

<!--- Results --->
%TestResult%
