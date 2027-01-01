Resilience defaults keep existing sessions working during an outage of Microsoft Entra ID. Turning them off on one policy lowers resilience for everyone the policy applies to; for a policy on all users that includes your emergency accounts.

**Not proven:** how an outage behaves, which was not tested.

[Which policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-05.md).

## How to fix

Clear Disable resilience defaults on the policies that the finding names.

See [Resilience defaults](https://learn.microsoft.com/en-us/entra/identity/conditional-access/resilience-defaults).

<!--- Results --->
%TestResult%
