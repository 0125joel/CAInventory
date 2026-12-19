Records per authentication method whether it is on or off and how the targeting looks. This is the 'allowed' axis of the method matrix: what the tenant policy permits, independent of what users have registered or use. Newer methods are often beta.

**Review question:** Are the right authentication methods on for what you're about to require?

**How to read the result**
- **Skipped (Inventory, not a control):** The authentication methods policy returned one or more method settings. The result lists each method as On or Off with the groups it targets.
- **Skipped:** The policy could not be read. Also when the policy returned no method settings.

**Needs:** Graph `policies/authenticationMethodsPolicy` (beta: v1.0 leaves out hardware OATH tokens, password and federated identity credentials); optional setting `CAInventory.TenantId`.

**Not proven:** Collection is not proof of enforcement or complete targeting. Targets show group names only; group membership is not expanded.

<!--- Results --->
%TestResult%
