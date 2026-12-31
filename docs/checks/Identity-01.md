# Identity-01: User and group population

Counts members, guests, synced and cloud-only accounts, plus the number of groups. This determines the size and nature of your target audience for CA scoping.

**How to read the result**
- **Skipped (Inventory, not a control):** The users and groups could be read. The finding shows an overview table of members, guests, synced and cloud-only accounts, and groups.
- **Investigate:** Either list cannot be read.

**Needs:** Graph `users` (without `signInActivity`, which this check does not use) and `groups` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Any security or account-purpose assurance.
