# Foundation-02: Tenant basics and domains

Records who the tenant is and which domains are verified. Baseline context. Pay particular attention to federated and onmicrosoft domains, since they help determine what your break-glass setup should look like.

**How to read the result**
- **Skipped (Inventory, not a control):** Exactly one organization object is returned.
- **Investigate:** The organization cannot be read or does not return exactly one object.

**Needs:** Graph `organization` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Federation and emergency-access design; this check only lists the tenant and its verified domains.
