With fewer than two emergency access accounts, one lost key, locked account or wrong Conditional Access policy can lock everyone out of the tenant.

**Not proven:** that the named accounts are ready to use; other checks look at that.

[Which accounts count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Emergency-01.md).

## How to fix

Keep at least two cloud-only emergency accounts with permanent Global Administrator, and name them in the settings. See [Manage emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access).

<!--- Results --->
%TestResult%
