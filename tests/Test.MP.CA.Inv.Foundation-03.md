Security defaults and Conditional Access cannot be used together. While security defaults are on, your own policies cannot take over. Without Entra ID P1 there is no Conditional Access: Microsoft says to enable security defaults then, so with them off the check fails.

**Not proven:** that the tenant is protected. With security defaults off, only your own policies ask for MFA.

[What counts, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Foundation-03.md).

## How to fix

Prepare your MFA and legacy authentication policies, turn security defaults off, and switch the policies on straight away.

See [Security defaults in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/fundamentals/security-defaults).

<!--- Results --->
%TestResult%
