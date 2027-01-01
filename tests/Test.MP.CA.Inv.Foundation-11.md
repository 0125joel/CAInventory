A tenant can hold at most 240 Conditional Access policies, and policies that are off or in report-only count too. Rules of policy plans have limits of their own and are not counted. When the limit is reached, you cannot add a policy, not even an urgent one.

**Not proven:** whether your policies could be merged; the warning at 192 is CAInventory's own margin, not a Microsoft number.

[Which policies count toward the limit, and when it warns](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Foundation-11.md).

## How to fix

Delete policies that you no longer use, and combine policies that differ only in users or apps.

See [Minimize the number of Conditional Access policies](https://learn.microsoft.com/en-us/entra/identity/conditional-access/plan-conditional-access#minimize-the-number-of-conditional-access-policies).

<!--- Results --->
%TestResult%
