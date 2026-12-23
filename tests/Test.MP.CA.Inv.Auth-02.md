Checks whether the tenant has moved management of authentication methods from the legacy MFA and SSPR policy to the authentication methods policy. Only at Migration Complete is the authentication methods policy authoritative and are the legacy settings ignored; before that they still count. If the tenant is still at premigration or migrationInProgress, the method matrix measures a policy that in practice is not solely determinative.

**How to read the result**
- **Passed:** The policy migration state is `migrationComplete`.
- **Failed:** The state is `migrationInProgress` or `preMigration`.
- **Skipped:** The state is missing or unrecognized. Also when the policy could not be read.

**Needs:** Graph `policies/authenticationMethodsPolicy` (beta: v1.0 leaves out hardware OATH tokens, password and federated identity credentials); optional setting `CAInventory.TenantId`.

**Not proven:** Only the migration state is read; no method settings are checked.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Authentication methods** > **Policies** and select **Manage migration**.
2. Set the state to **Migration in progress**. The new and the old policies then both count, so nobody loses a method.
3. Turn on the methods in the new policy that people use now. Compare it with the old settings under **Users** > **Per-user MFA** > **service settings** and under **Password reset**.
4. Test signing in and resetting a password.
5. Set the state to **Migration Complete**. From then on only the new policy counts.

You can go back to **Migration in progress** when something was missed.

See [Migrate to the Authentication methods policy](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-methods-manage).

<!--- Results --->
%TestResult%
