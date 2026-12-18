An account whose name resembles a service, shared, or test account. Those call for different CA treatment than a regular user, because they get stuck at a different moment. This is a name heuristic, so always confirm it yourself.

**Review question:** Is this a service or shared account, and should it fall outside the user scope?

**How to read the result**
- **Passed:** No member account matches the service, shared or test name heuristic, or you accepted every account that does.
- **Investigate:** Accounts with a matching name exist that you did not accept, and their purpose needs confirming. The table shows each account's last sign-in and whether it signed in during the last 90 days (the latest interactive, non-interactive or successful sign-in; when no sign-in data exists at all the activity is Not known, not dormant).
- **Skipped:** The users cannot be read.

**Accepting:** to accept an account (by user id or user principal name) you checked, add an entry to `CAInventory.AcceptedFindings`, for example `MP.CA.Inv.Identity-02|user@domain=yyyy-MM-dd`. It is valid for 365 days. Accepted items stay in the table with Accepted = Yes. When all are accepted the result is Passed; when others remain, the result says how many you accepted.

**Needs:** Graph `users` including `signInActivity` (Read-CAInvGraph). Settings `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** That no service accounts exist. The check only recognizes names that contain svc, service, sa-, admin-svc, shared, room, equip, test, automation, noreply or no-reply.

<!--- Results --->
%TestResult%
