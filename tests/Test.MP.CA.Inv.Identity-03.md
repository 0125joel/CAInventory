A member who cannot do MFA is stuck as soon as a policy for all users requires it, and cannot work until a method is registered.

**Not proven:** that MFA is enforced for these members. External MFA counts only for a registered method whose configuration is on and targets the member; a member who uses it through a group enabled for it, without registering, is not seen.

[Which members count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-03.md).

## How to fix

Let members register a method, or disable accounts that are not used.

See [Combined security information registration](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-registration-mfa-sspr-combined).

<!--- Results --->
%TestResult%
