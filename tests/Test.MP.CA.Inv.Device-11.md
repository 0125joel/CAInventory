A user who must use app protection but gets no app protection policy is blocked on iOS and Android, often only the moment the policy is switched on.

**Not proven:** that nested groups are complete, or that an approved client app protects as well as app protection.

[Which users and policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Device-11.md).

## How to fix

Assign the app protection policies to every user that the Conditional Access policy applies to. A policy that asks for an approved client app can only be turned off or deleted since June 30, 2026.

See [Create app protection policies](https://learn.microsoft.com/en-us/intune/app-management/protection/create-policy).

<!--- Results --->
%TestResult%
