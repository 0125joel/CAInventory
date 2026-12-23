Whoever can change Conditional Access can switch off every other control. A protected action asks for a stronger sign-in at the moment of the change, so a stolen administrator session is not enough.

**Not proven:** changes by apps with application permissions, and by partners with delegated administration.

[Which policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-13.md).

## How to fix

Give every permission that the finding names an authentication context, with a policy that is on and asks for phishing-resistant MFA.

See [Add, test or remove protected actions](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/protected-actions-add).

<!--- Results --->
%TestResult%
