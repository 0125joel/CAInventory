Without MFA for every user, a stolen password is enough to sign in. A condition or an excluded application leaves part of the sign-ins without it.

**Not proven:** that excluded applications are covered by another MFA policy.

[Which policies and users count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Foundation-09.md).

## How to fix

Require MFA for all users on All resources, without conditions or excluded applications.

See [Require MFA for all users](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-mfa-strength).

<!--- Results --->
%TestResult%
