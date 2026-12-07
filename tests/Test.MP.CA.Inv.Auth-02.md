Checks whether the tenant has moved management of authentication methods from the legacy MFA and SSPR policy to the authentication methods policy. Only at Migration Complete is the authentication methods policy authoritative and are the legacy settings ignored; before that they still count. If the tenant is still at premigration or migrationInProgress, the method matrix measures a policy that in practice is not solely determinative.

**How to read the result**
- **Passed:** The policy migration state is `migrationComplete`.
- **Investigate:** The policy could not be read.
- **Failed:** The state is `migrationInProgress` or `preMigration`.
- **Skipped:** The state is missing or unrecognized.

**Needs:** Graph `policies/authenticationMethodsPolicy` (beta: v1.0 leaves out hardware OATH tokens, password and federated identity credentials); optional setting `CAInventory.TenantId`.

**Not proven:** Only the migration state is read; no method settings are checked.

<!--- Results --->
%TestResult%
