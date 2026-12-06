Records per authentication method whether it is on or off and how the targeting looks. This is the 'allowed' axis of the method matrix: what the tenant policy permits, independent of what users have registered or use. Newer methods are often beta.

**Review question:** Are the right authentication methods on for what you're about to require?

**How to read the result**
- **Passed:** The authentication methods policy returned one or more method configurations.
- **Investigate:** No method configurations were returned, or the policy could not be read.

**Needs:** Graph `policies/authenticationMethodsPolicy`; optional setting `CAInventory.TenantId`.

**Not proven:** Collection is not proof of enforcement or complete targeting.

<!--- Results --->
%TestResult%
