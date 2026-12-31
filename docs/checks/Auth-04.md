# Auth-04: Authentication strengths

Lists the authentication strengths, their allowed combinations and whether Conditional Access uses them. This is the "eligible" axis of the method matrix: a method fits a strength only when it is in the allowed combinations of that strength.

**How to read the result**
- **Skipped (Inventory, not a control):** Strengths were returned. The table lists each with its type (built-in or custom), its allowed methods in plain words and the policies that use it.
- **Investigate:** The strengths or policies could not be read, or no strengths were returned.

**Needs:** Graph `identity/conditionalAccess/authenticationStrength/policies` and `identity/conditionalAccess/policies`, permission `Policy.Read.All`. Optional setting `CAInventory.TenantId`.

**Not proven:** Policies that use a strength are counted in every state (on, report-only and off), so a reference does not establish enforcement.

`MP.CA.Inv.Auth-07` shows which methods in use fit no strength.
