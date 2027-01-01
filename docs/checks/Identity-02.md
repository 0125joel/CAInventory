# Identity-02: Possible service and shared accounts reviewed

An account whose name resembles a service, shared, or test account. Those call for different CA treatment than a regular user, because they get stuck at a different moment. This is a guess from the name, so check it yourself.

**Review question:** Is this a service or shared account, and should it fall outside the user scope?

**How to read the result**
- **Skipped (inventory):** This check only lists. It gives no verdict, because a name proves nothing either way. When no member account matches, the result says so. When accounts match, the table shows each account's last sign-in and whether it signed in during the last 90 days (the latest interactive, non-interactive or successful sign-in; when no sign-in data exists at all the activity is Not known, not dormant). Use it to see what each account is used for. `MP.CA.Inv.Identity-04` asks whether a policy for all users fits these accounts.
- **Investigate:** The users cannot be read.

**Needs:** Graph `users` including `signInActivity` (Read-CAInvGraph). Without Microsoft Entra ID P1 Graph refuses `signInActivity`; the users are then read without it, the activity column says Not read, and the result does not change. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** That no service accounts exist. The check recognizes a name that holds svc or sa- at the start of a word, or equip, equipment, service, shared, room, test, automation, noreply or no-reply as a word of its own. The domain of a name does not count, and the user account of an agent is left out. An underscore, a digit, a dot or a hyphen separates words, so svc_backup, svcsql and test1 count, and testuser does not.
