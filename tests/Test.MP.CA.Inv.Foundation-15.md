Inventories Terms of Use and authentication contexts, and checks whether CA points to a deleted instance. If the object is missing, the policy does not do what you think it does.

**How to read the result**
- **Passed:** Every Terms of Use and authentication context referenced by any CA policy exists.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** At least one CA policy references a Terms of Use agreement or authentication context that is not returned.

**Needs:** Graph `identityGovernance/termsOfUse/agreements`, `identity/conditionalAccess/authenticationContextClassReferences`, `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Publication is inventory only, not enforcement validation.

<!--- Results --->
%TestResult%
