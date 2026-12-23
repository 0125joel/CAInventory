A Conditional Access policy that applies to an emergency account can block it at the moment you need it most.

**Not proven:** that report-only policies or policies for one authentication context would not block it later.

[Which policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Emergency-03.md).

## How to fix

Exclude your emergency accounts, through a group, from every policy that the finding names. See [Manage emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access).

<!--- Results --->
%TestResult%
