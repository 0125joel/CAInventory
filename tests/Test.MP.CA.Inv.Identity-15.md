Inventories cross-tenant settings, external identity providers, and the number of guests. Baseline context for guest CA and collaboration risk.

**How to read the result**
- **Passed:** The default cross-tenant policy (exactly one object), identity providers and users could be read; they are only inventoried.
- **Investigate:** Any of these reads fails.

**Needs:** Graph `policies/crossTenantAccessPolicy/default`, `identity/identityProviders`, `users` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Any trust or design approval.

<!--- Results --->
%TestResult%
