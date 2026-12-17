Records per authentication method whether it is on or off and how the targeting looks. This is the 'allowed' axis of the method matrix: what the tenant policy permits, independent of what users have registered or use. Newer methods are often beta.

**Review question:** Are the right authentication methods on for what you're about to require?

**How to read the result**
- **Passed:** The authentication methods policy returned one or more method settings. The result lists each method as On or Off with the groups it targets.
- **Investigate:** No method settings were returned.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `policies/authenticationMethodsPolicy` (beta: v1.0 leaves out hardware OATH tokens, password and federated identity credentials); optional setting `CAInventory.TenantId`.

**Not proven:** Collection is not proof of enforcement or complete targeting. Targets show group names only; group membership is not expanded.

<!--- Results --->
%TestResult%
