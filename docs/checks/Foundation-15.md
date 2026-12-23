# Foundation-15: Terms of Use and authentication context

Inventories Terms of Use and authentication contexts, and checks whether CA points to a deleted instance. If the object is missing, the policy does not do what you think it does.

**How to read the result**
- **Passed:** Every Terms of Use and authentication context referenced by any CA policy exists.
- **Skipped:** The policies cannot be read, or a list that a policy refers to cannot be read. A list that no policy uses does not matter, and a reference that is proven to be missing stays Failed.
- **Failed:** At least one CA policy references a Terms of Use agreement or authentication context that is not returned.

**Needs:** Graph `identityGovernance/termsOfUse/agreements`, `identity/conditionalAccess/authenticationContextClassReferences`, `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Whether an authentication context is published is shown, not judged. The check also does not show that the policies enforce anything.
