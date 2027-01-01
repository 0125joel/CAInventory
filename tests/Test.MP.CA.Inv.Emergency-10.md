An emergency account is Global Administrator and is left out of your policies. When somebody misuses it, no policy stops them. An alert is then the only way to notice it in time. Microsoft asks for an alert on every sign-in of these accounts.

**Not proven:** that somebody acts on the alert, and that nothing mutes it.

[What counts as an alert, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Emergency-10.md).

## How to fix

Create an alert rule on the sign-in logs of each emergency account, with an action group that reaches somebody. See [Monitor sign-in and audit logs](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access#monitor-sign-in-and-audit-logs).

<!--- Results --->
%TestResult%
