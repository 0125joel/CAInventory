Continuous Access Evaluation ends a session almost at once when an account is disabled or a password changes. Turned off, a token stays valid until it expires.

**Not proven:** that strict location enforcement is safe for your network. That needs dedicated, known egress addresses.

[Which CAE modes count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-06.md).

## How to fix

Do not turn Continuous Access Evaluation off in a policy that is on.

See [Continuous Access Evaluation](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation-strict-enforcement).

<!--- Results --->
%TestResult%
