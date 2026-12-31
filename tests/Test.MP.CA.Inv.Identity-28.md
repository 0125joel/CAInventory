A secret or certificate of an app can leak, for example in a script or a repository. Whoever has it can sign in as that app from any place in the world, without MFA. A policy that allows the app only from the networks it really uses makes a stolen secret worthless elsewhere.

**Not proven:** that the IP ranges of a named location are really yours, and multi-tenant apps, apps of other organizations and managed identities, which these policies do not reach.

[Which apps and policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-28.md).

## How to fix

Find the addresses that the apps which matter sign in from, create a named location with those IP ranges, and block the apps outside it with a policy for workload identities. Check the policy in Report-only first. See [Workload identities](https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity).

<!--- Results --->
%TestResult%
