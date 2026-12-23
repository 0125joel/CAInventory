A high lockout threshold or a short lockout gives an attacker more password guesses before the account stops them.

**Not proven:** that the values fit your risk, because the bar is a Microsoft default and not a recommendation.

[Which values pass, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Auth-17.md).

## How to fix

Set the lockout threshold and duration under Password protection to at least as strict as the defaults.

See [Smart lockout](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-password-smart-lockout).

<!--- Results --->
%TestResult%
