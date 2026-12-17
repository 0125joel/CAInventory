A dynamic group whose membership processing is paused. Membership can as a result be stale, which skews your effective CA scope without you seeing it.

**How to read the result**
- **Passed:** Every group with a dynamic membership rule reports processing state On. The table lists the groups with their state.
- **Skipped:** No dynamic group is returned. Also when the groups cannot be read. Also when a dynamic group reports no processing state and none is paused.
- **Failed:** A dynamic group has a processing state other than On.

**Needs:** Graph `groups` with `membershipRuleProcessingState` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Only the processing state is checked, not the membership rules.

<!--- Results --->
%TestResult%
