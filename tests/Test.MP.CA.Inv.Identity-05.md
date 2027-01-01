When a policy blocks the synchronization account, directory synchronization stops. Changes from your on-premises directory, also a disabled account, then no longer reach the cloud.

**Not proven:** that the grant controls of a policy would block the account.

[Which policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-05.md).

## How to fix

Exclude the role Directory Synchronization Accounts from each policy that includes it.

See [Plan a Conditional Access deployment](https://learn.microsoft.com/en-us/entra/identity/conditional-access/plan-conditional-access).

<!--- Results --->
%TestResult%
