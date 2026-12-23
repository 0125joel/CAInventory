Inventories cross-tenant settings, external identity providers, and the number of guests. Baseline context for guest CA and collaboration risk.

**How to read the result**
- **Skipped (Inventory, not a control):** The default cross-tenant policy (exactly one object) and users could be read. The finding shows an overview table of guests, identity providers and default inbound trust. When the identity providers cannot be read (they need IdentityProvider.Read.All and a role that may read them), the other facts are still shown and the row says why.
- **Skipped:** The default cross-tenant policy or the users cannot be read.

**Needs:** Graph `policies/crossTenantAccessPolicy/default`, `identity/identityProviders`, `users` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** This is an inventory: it does not approve the trust settings or the design.

## How to fix

Nothing to fix: this check only counts or lists, it does not judge.

`MP.CA.Inv.Identity-14` judges the trust in partner tenants, `MP.CA.Inv.Identity-16` the access level of guests, and `MP.CA.Inv.Identity-21` whether guests have to do MFA.

**Skipped because data could not be read:** give the account or app that runs the test what **Needs** lists, and run the test again.

<!--- Results --->
%TestResult%
