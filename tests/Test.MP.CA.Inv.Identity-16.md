Checks whether the guest role level is set to the most restricted level (Restricted Guest User) rather than broader access. Precheck: without guests in the tenant this does not apply, and this check is Skipped.

**Review question:** Should guests be able to see more than the most restricted level?

**How to read the result**
- **Passed:** The authorization policy uses the most restricted guest role identifier.
- **Failed:** Guests have the same access as members, which neither accepts.
- **Investigate:** The guest role is Limited. CIS 5.1.6.2 accepts that; Microsoft's Zero Trust Assessment (test 21792) asks for Restricted.
- **Skipped:** No guests are returned. Also when the policy cannot be read.

**Needs:** Graph `users` and `policies/authorizationPolicy` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Only the guest role identifier is checked.

<!--- Results --->
%TestResult%
