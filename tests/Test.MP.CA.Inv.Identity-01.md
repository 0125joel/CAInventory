Counts members, guests, synced and cloud-only accounts, plus the number of groups. This determines the size and nature of your target audience for CA scoping.

**How to read the result**
- **Passed:** The users and groups could be read. The finding shows an overview table of members, guests, synced and cloud-only accounts, and groups.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `users` (including `signInActivity`) and `groups` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Any security or account-purpose assurance.

<!--- Results --->
%TestResult%
