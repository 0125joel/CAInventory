Inventories the authentication strength policies and their allowed combinations, and whether they're referenced from CA. This is the 'eligible' axis of the method matrix: a method is only strength-eligible if it appears in the allowedCombinations of a strength in use.

**How to read the result**
- **Skipped (Inventory, not a control):** Authentication strengths were returned. The result lists each with its type (built-in or custom), its allowed methods in plain words and the Conditional Access policies that use it.
- **Skipped:** No authentication strengths were returned. Also when the strengths or Conditional Access policies could not be read.

**Needs:** Graph `identity/conditionalAccess/authenticationStrength/policies` and `identity/conditionalAccess/policies`; optional setting `CAInventory.TenantId`.

**Not proven:** Policies that use a strength are counted in every state (on, report-only and off), so a reference does not establish enforcement.

## How to fix

Nothing to fix: this check only counts or lists, it does not judge.

A policy can require only a strength that people can meet. `MP.CA.Inv.Auth-07` shows which methods in use fit no strength.

**Skipped because data could not be read:** give the account or app that runs the test what **Needs** lists, and run the test again.

<!--- Results --->
%TestResult%
