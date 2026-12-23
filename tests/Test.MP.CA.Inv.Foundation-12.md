An application that a policy excludes skips that requirement. Sign-ins to it can then pass without MFA or another control that you think applies everywhere.

**Not proven:** that the exclusions without a gap are wanted, or that cover by several policies together does not exist.

[Which exclusions count as a gap, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Foundation-12.md).

## How to fix

Remove the exclusion, or cover the application with another policy that asks at least as much.

See [Conditional Access service dependencies](https://learn.microsoft.com/en-us/entra/identity/conditional-access/service-dependencies).

<!--- Results --->
%TestResult%
