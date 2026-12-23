Counts members, guests, synced and cloud-only accounts, plus the number of groups. This determines the size and nature of your target audience for CA scoping.

**How to read the result**
- **Skipped (Inventory, not a control):** The users and groups could be read. The finding shows an overview table of members, guests, synced and cloud-only accounts, and groups.
- **Skipped:** Either list cannot be read.

**Needs:** Graph `users` (including `signInActivity`) and `groups` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Any security or account-purpose assurance.

## How to fix

Nothing to fix: this check only counts or lists, it does not judge.

Use the numbers to decide which groups of people your policies have to cover: members, guests and synced accounts.

**Skipped because data could not be read:** give the account or app that runs the test what **Needs** lists, and run the test again.

<!--- Results --->
%TestResult%
