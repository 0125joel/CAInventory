# Foundation-15: Terms of Use and authentication context

Inventories Terms of Use and authentication contexts, and checks whether CA points to a deleted instance. If the object is missing, the policy does not do what you think it does.

**How to read the result**
- **Passed:** Every Terms of Use and authentication context referenced by any CA policy exists. Also when no policy refers to a Terms of Use agreement or an authentication context: there is nothing to check, and everything was read.
- **Investigate:** The policies cannot be read, or a list that a policy refers to cannot be read. A list that no policy uses does not matter, and a reference that is proven to be missing stays Failed.
- **Failed:** At least one CA policy references a Terms of Use agreement or authentication context that is not returned.

**Needs:** Graph `identityGovernance/termsOfUse/agreements`, `identity/conditionalAccess/authenticationContextClassReferences`, `identity/conditionalAccess/policies` (Read-CAInvGraph). Permissions `AuthenticationContext.Read.All` and `Agreement.Read.All`. Graph gives Terms of Use agreements only to a signed-in user, not to an app. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** An authentication context that a policy uses but that is not published is named, not judged. The check also does not show that the policies enforce anything.
