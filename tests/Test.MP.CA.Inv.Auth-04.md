Inventories the authentication strength policies and their allowed combinations, and whether they're referenced from CA. This is the 'eligible' axis of the method matrix: a method is only strength-eligible if it appears in the allowedCombinations of a strength in use.

**How to read the result**
- **Passed:** Authentication strengths were returned and listed, with whether a Conditional Access policy references each.
- **Investigate:** The strengths or Conditional Access policies could not be read.
- **Skipped:** No authentication strengths were returned.

**Needs:** Graph `identity/conditionalAccess/authenticationStrength/policies` and `identity/conditionalAccess/policies`; optional setting `CAInventory.TenantId`.

**Not proven:** References include all policy states and do not establish enforcement.

<!--- Results --->
%TestResult%
