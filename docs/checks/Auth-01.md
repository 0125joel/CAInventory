# Auth-01: Authentication methods policy per method

Records for each authentication method whether it is on or off, and who it targets. This is the "allowed" axis of the method matrix: what the policy permits, apart from what people registered or use. Newer methods are often in beta.

**Review question:** Are the right authentication methods on for what you are about to require?

**How to read the result**
- **Skipped (Inventory, not a control):** The policy returned one or more method settings. The table lists each method as On or Off, the groups it targets and the groups it excludes. Password is listed but not counted. A line below the table shows the state of the migration from the legacy MFA and SSPR policies.
- **Investigate:** The policy could not be read, or it returned no method settings, so the legacy MFA and SSPR policies may still decide.

**Needs:** Graph `policies/authenticationMethodsPolicy`, permission `Policy.Read.All`. The beta version is read, because v1.0 leaves out hardware OATH tokens, password and federated identity credentials. Optional setting `CAInventory.TenantId`.

**Not proven:** Listing a method does not prove enforcement or complete targeting. Targets show group names only; group members are not expanded.

`MP.CA.Inv.Auth-05` shows for each method how many people registered and used it. Look there before you turn a method on or off.
