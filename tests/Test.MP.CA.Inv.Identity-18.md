An application with an active risk may be in the hands of an attacker. It signs in without MFA.

**Not proven:** that other applications are safe.

[Which risk states count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-18.md).

## How to fix

Investigate each service principal in ID Protection, then renew its credentials or dismiss the risk.

See [Securing workload identities](https://learn.microsoft.com/en-us/entra/id-protection/concept-workload-identity-risk).

<!--- Results --->
%TestResult%
