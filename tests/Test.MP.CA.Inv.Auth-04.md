Inventories the authentication strength policies and their allowed combinations, and whether they're referenced from CA. This is the 'eligible' axis of the method matrix: a method is only strength-eligible if it appears in the allowedCombinations of a strength in use.

**How to read the result**
- **Passed:** Authentication strengths were returned. The result lists each with its type (built-in or custom), its allowed methods in plain words and the Conditional Access policies that use it.
- **Skipped:** No authentication strengths were returned. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/authenticationStrength/policies` and `identity/conditionalAccess/policies`; optional setting `CAInventory.TenantId`.

**Not proven:** Policies that use a strength are counted in every state (on, report-only and off), so a reference does not establish enforcement.

<!--- Results --->
%TestResult%
