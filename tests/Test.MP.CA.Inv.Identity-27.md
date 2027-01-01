When Microsoft sees that the secret of an app was stolen, the app keeps working unless a policy blocks it. An attacker can then use the rights of that app until somebody notices the risk.

**Not proven:** that Microsoft detects the risk in time, and multi-tenant apps, apps of other organizations and managed identities, which these policies do not reach.

[Which policies and apps count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-27.md).

## How to fix

Create a policy for workload identities that blocks all owned service principals at high service principal risk, for all resources. Check the service principal sign-ins in Report-only first, because a blocked app stops working. See [Workload identities in Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity).

<!--- Results --->
%TestResult%
