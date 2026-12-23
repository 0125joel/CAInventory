A Conditional Access control without its license may not be used, however well the policy is designed. Risk conditions need Entra ID P2, and device compliance needs Intune.

**Not proven:** that every user has a license assigned.

[Which licenses count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Foundation-01.md).

## How to fix

Add the missing license, or take the control that needs it out of the policy.

See [Conditional Access license requirements](https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview#license-requirements).

<!--- Results --->
%TestResult%
