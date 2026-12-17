Checks whether the guest role level is set to the most restricted level (Restricted Guest User) rather than broader access. Precheck: without guests in the tenant this does not apply, and this check is Skipped.

**Review question:** Should guests be able to see more than the most restricted level?

**How to read the result**
- **Passed:** The authorization policy uses the most restricted guest role identifier.
- **Investigate:** The guest role is another value (confirm the extra directory visibility is intended).
- **Skipped:** No guests are returned. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `users` and `policies/authorizationPolicy` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Only the guest role identifier is checked.

<!--- Results --->
%TestResult%
