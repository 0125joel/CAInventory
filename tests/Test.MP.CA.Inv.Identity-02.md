An account whose name resembles a service, shared, or test account. Those call for different CA treatment than a regular user, because they get stuck at a different moment. This is a name heuristic, so always confirm it yourself.

**Review question:** Is this a service or shared account, and should it fall outside the user scope?

**How to read the result**
- **Passed:** No member account matches the service, shared or test name heuristic.
- **Investigate:** Matching candidates exist and their purpose needs confirming (activity is the latest sign-in over 90 days; no activity data is unknown, not dormant), or the users cannot be read.

**Needs:** Graph `users` including `signInActivity` (Read-CAInvGraph). Settings `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** That no service accounts exist.

<!--- Results --->
%TestResult%
