What the workspace did not collect is gone. Every query, alert and Microsoft Sentinel rule on it misses those sign-ins.

**Not proven:** that every single sign-in arrived, or that days older than Graph keeps have no silent period.

[What counts as a gap, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Evidence-10.md).

## How to fix

Remove the cause of the gap, such as a daily cap or a changed diagnostic setting, and create an alert for stopped collection.

See [Set daily cap on Log Analytics workspace](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/daily-cap).

<!--- Results --->
%TestResult%
