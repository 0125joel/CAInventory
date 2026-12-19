Inventories cross-tenant settings, external identity providers, and the number of guests. Baseline context for guest CA and collaboration risk.

**How to read the result**
- **Skipped (Inventory, not a control):** The default cross-tenant policy (exactly one object), identity providers and users could be read. The finding shows an overview table of guests, identity providers and default inbound trust.
- **Skipped:** Any of these reads fails.

**Needs:** Graph `policies/crossTenantAccessPolicy/default`, `identity/identityProviders`, `users` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** This is an inventory: it does not approve the trust settings or the design.

<!--- Results --->
%TestResult%
