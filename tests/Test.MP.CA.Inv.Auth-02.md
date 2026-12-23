Until the migration is complete, the legacy MFA and SSPR settings still count. A method that you turned off in the new policy can then still be used.

**Not proven:** that the right methods are on; only the migration state is read.

[What the migration state means, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Auth-02.md).

## How to fix

Migrate to the authentication methods policy and set the state to Migration Complete. See [Migrate to the Authentication methods policy](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-methods-manage).

<!--- Results --->
%TestResult%
