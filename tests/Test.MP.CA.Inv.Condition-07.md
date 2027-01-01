Attackers ask a victim to enter a device code, and then receive the tokens of that victim, also after MFA. Microsoft recommends blocking device code flow wherever possible. MP.CA.Inv.Foundation-12 judges policies that exclude applications.

**Not proven:** that a legitimate device code use is exempted, or that workload identities are covered.

[Which policies and users count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-07.md).

## How to fix

Block device code flow on all resources for every user, with only the smallest exceptions.

See [Block authentication flows](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows).

<!--- Results --->
%TestResult%
