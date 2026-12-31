# Identity-02: Possible service and shared accounts reviewed

An account whose name resembles a service, shared, or test account. Those call for different CA treatment than a regular user, because they get stuck at a different moment. This is a name heuristic, so always confirm it yourself.

**Review question:** Is this a service or shared account, and should it fall outside the user scope?

**How to read the result**
- **Passed:** You accepted every account that matches the service, shared or test name heuristic, or no member account matches and a person confirmed in `CAInventory.ManualConfirmations` that there are none.
- **Investigate:** Accounts with a matching name exist that you did not accept, and their purpose needs confirming. The table shows each account's last sign-in and whether it signed in during the last 90 days (the latest interactive, non-interactive or successful sign-in; when no sign-in data exists at all the activity is Not known, not dormant). Also when no account matches but nobody has confirmed that there are none: a name does not prove it.
- **Skipped:** The users cannot be read.

**Confirming:** when no account matches, a person confirms it by adding `MP.CA.Inv.Identity-02=yyyy-MM-dd` to `CAInventory.ManualConfirmations`. It is valid for 365 days.

**Accepting:** to accept an account (by user id or user principal name) you checked, add an entry to `CAInventory.AcceptedFindings`, for example `MP.CA.Inv.Identity-02|user@domain=yyyy-MM-dd`. It is valid for 365 days. Accepted items stay in the table with Accepted = Yes. When all are accepted the result is Passed; when others remain, the result says how many you accepted.

**Needs:** Graph `users` including `signInActivity` (Read-CAInvGraph). Without Microsoft Entra ID P1 Graph refuses `signInActivity`; the users are then read without it, the activity column says Not read, and the result does not change. Settings `CAInventory.AcceptedFindings` and `CAInventory.ManualConfirmations` (`MP.CA.Inv.Identity-02=yyyy-MM-dd`). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** That no service accounts exist. The check recognizes a name that holds svc or sa- at the start of a word, or equip, equipment, service, shared, room, test, automation, noreply or no-reply as a word of its own. The domain of a name does not count, and the user account of an agent is left out. An underscore, a digit, a dot or a hyphen separates words, so svc_backup, svcsql and test1 count, and testuser does not.
