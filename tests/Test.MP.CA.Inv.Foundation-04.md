Legacy per-user MFA clashes with Conditional Access MFA and causes double prompts. Microsoft advises to enforce MFA through Conditional Access instead.

Without Entra ID P1 there is no Conditional Access: keep per-user MFA then, or use security defaults.

**Not proven:** anything about disabled accounts, or per-user MFA that a guest has in the home tenant.

[Which accounts count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Foundation-04.md).

## How to fix

Make sure a policy asks for MFA, then disable per-user MFA for the accounts that the finding names.

See [Per-user Microsoft Entra multifactor authentication](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userstates).

<!--- Results --->
%TestResult%
