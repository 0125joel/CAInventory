A service or shared account that a script uses cannot answer an MFA prompt. In a policy for all users it stops working, or someone excludes it without a replacement.

**Not proven:** that the list of service accounts is complete: the check only looks at names.

[Which accounts are reviewed, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-04.md).

## How to fix

Decide per account whether the policy fits it, and give script accounts their own policy or a managed identity.

See [Plan a Conditional Access deployment](https://learn.microsoft.com/en-us/entra/identity/conditional-access/plan-conditional-access).

<!--- Results --->
%TestResult%
