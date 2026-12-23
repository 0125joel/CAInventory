Records per authentication method whether it is on or off and how the targeting looks. This is the 'allowed' axis of the method matrix: what the tenant policy permits, independent of what users have registered or use. Newer methods are often beta.

**Review question:** Are the right authentication methods on for what you're about to require?

**How to read the result**
- **Skipped (Inventory, not a control):** The authentication methods policy returned one or more method settings. The result lists each method as On or Off with the groups it targets.
- **Skipped:** The policy could not be read. Also when the policy returned no method settings.

**Needs:** Graph `policies/authenticationMethodsPolicy` (beta: v1.0 leaves out hardware OATH tokens, password and federated identity credentials); optional setting `CAInventory.TenantId`.

**Not proven:** Collection is not proof of enforcement or complete targeting. Targets show group names only; group membership is not expanded.

## How to fix

Nothing to fix: this check only counts or lists, it does not judge.

`MP.CA.Inv.Auth-05` shows per method how many people registered and used it. Look there before you turn a method on or off.

**Skipped because data could not be read:** give the account or app that runs the test what **Needs** lists, and run the test again.

<!--- Results --->
%TestResult%
