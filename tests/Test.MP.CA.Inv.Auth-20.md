Whoever controls an administrator's phone number or email address can set a new password for that account, without anyone in your organization seeing the request.

**Not proven:** that self-service password reset for users is set up well, or that administrators are left out of it.

[What the setting does, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Auth-20.md).

## How to fix

Set `allowedToUseSSPR` to false on the tenant authorization policy.

See [Administrator reset policy differences](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sspr-policy#administrator-reset-policy-differences).

<!--- Results --->
%TestResult%
