A user without a method that meets the minimum is stopped as soon as a policy requires MFA. That turns enforcement into a lockout and a wave of help desk calls.

**Not proven:** that the registered methods are used, or that they work. External MFA counts only for a registered method whose configuration is on and targets the user; a user who uses it through a group enabled for it, without registering, is not seen.

[What the minimum is, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Auth-13.md).

## How to fix

Let the users in the finding register a method that counts toward MFA, or disable accounts nobody uses.

See [Authentication strengths](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths).

<!--- Results --->
%TestResult%
