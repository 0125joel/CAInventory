A policy that requires app protection blocks everyone when no app protection policy with apps is assigned. In the portal it looks handled.

**Not proven:** that the assigned app protection policy reaches the users of the Conditional Access policy; Device-11 checks that.

[Which policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Device-09.md).

## How to fix

Assign an app protection policy with apps to the users of the Conditional Access policy.

See [Create app protection policies](https://learn.microsoft.com/en-us/intune/app-management/protection/create-policy).

<!--- Results --->
%TestResult%
