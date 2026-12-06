Checks whether CA uses the authenticationFlows condition (device code flow, authentication transfer). Device code flow is a known phishing vector and should be explicitly restricted in a modern baseline.

**Review question:** Should these authentication flows be allowed?

**How to read the result**
- **Passed:** at least one policy has transfer methods set in its authentication flows condition.
- **Investigate:** no policy uses the authentication flows condition (review whether device code flow should be restricted), or the policies could not be read.

**Needs:** Graph `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** policy state, blocking grants and effective scope.

<!--- Results --->
%TestResult%
