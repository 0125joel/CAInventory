An app password signs in without the MFA prompt and keeps working after a password reset.

**Not proven:** that no app password exists, because existing ones are not read.

[What the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-20.md).

## How to fix

Move the apps to modern authentication, turn app passwords off and block legacy authentication.

See [App passwords](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-app-passwords).

<!--- Results --->
%TestResult%
