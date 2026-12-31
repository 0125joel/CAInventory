Insider risk is a signal that Microsoft Purview gives per user, for example after a resignation or data exfiltration. A Conditional Access policy that blocks at an elevated insider risk level stops that user from signing in, while the risk stays elevated.

**Not proven:** whether Adaptive Protection is on in Microsoft Purview and gives users an insider risk level. Without it the policy blocks nobody.

[Which policies and users count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-21.md).

## How to fix

Turn on Adaptive Protection in Microsoft Purview, then create a policy for all users, without emergency accounts and external user types, on all resources, with insider risk Elevated and a block. Start it in report-only. See [Block access for users with insider risk](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-risk-based-insider-block).

<!--- Results --->
%TestResult%
