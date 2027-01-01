With Remember MFA on, a stolen or compromised device keeps skipping MFA. Together with sign-in frequency it can also prompt users unexpectedly.

**Not proven:** which users have marked a device as trusted.

[What the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-18.md).

## How to fix

Turn Remember MFA off in the MFA service settings and use sign-in frequency in Conditional Access.

See [Adaptive session lifetime](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-session-lifetime).

<!--- Results --->
%TestResult%
