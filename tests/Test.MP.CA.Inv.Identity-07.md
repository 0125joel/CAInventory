A dynamic group whose membership rule is not processed correctly. Membership can as a result be stale or incomplete, which skews your effective CA scope without you seeing it.

**How to read the result**
- **Passed:** Every group with a dynamic membership rule reports processing state On.
- **Investigate:** Some dynamic groups report no processing state, or the groups cannot be read. Skipped when no dynamic group is returned.
- **Failed:** A dynamic group has a processing state other than On.

**Needs:** Graph `groups` with `membershipRuleProcessingState` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Only the processing state is checked, not the membership rules.

<!--- Results --->
%TestResult%
