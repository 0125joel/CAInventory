# Auth-02: Authentication methods policy migration status

Checks whether the tenant moved the management of authentication methods from the legacy MFA and SSPR policies to the authentication methods policy.

Only at Migration Complete is the authentication methods policy authoritative and are the legacy settings ignored. Before that, they still count. The method matrix then measures a policy that does not decide alone.

**How to read the result**
- **Passed:** The policy migration state is `migrationComplete`.
- **Failed:** The state is `migrationInProgress` or `preMigration`.
- **Investigate:** The policy could not be read, or the state is missing or not recognized.

**Needs:** Graph `policies/authenticationMethodsPolicy`, permission `Policy.Read.All` (beta: v1.0 leaves out hardware OATH tokens, password and federated identity credentials). Optional setting `CAInventory.TenantId`.

**Not proven:** Only the migration state is read; no method settings are checked.
