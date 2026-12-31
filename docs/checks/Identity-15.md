# Identity-15: External identities and guests

Inventories cross-tenant settings, external identity providers, and the number of guests. Baseline context for guest CA and collaboration risk.

**How to read the result**
- **Skipped (Inventory, not a control):** The default cross-tenant policy (exactly one object) and users could be read. The finding shows an overview table of guests, the identity providers that were added, such as Google, the federations with SAML or WS-Fed (name, protocol and domains), and default inbound trust. The providers that every tenant has built in are only in the raw data. When the identity providers cannot be read (they need IdentityProvider.Read.All and a role that may read them) or the federations cannot be read (Domain.Read.All), the other facts are still shown and the row says why.
- **Investigate:** The default cross-tenant policy or the users cannot be read.

**Needs:** Graph `policies/crossTenantAccessPolicy/default`, `identity/identityProviders`, `users` (Read-CAInvGraph), and `directory/federationConfigurations` (`Domain.Read.All`). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** This is an inventory: it does not approve the trust settings or the design.
