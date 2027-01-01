Without risk policies, an account that an attacker has taken over can sign in unchallenged. Entra ID Protection sees the risk, but only a policy acts on it.

**Not proven:** that every covered user has an Entra ID P2 license.

[Which policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Evidence-09.md).

## How to fix

Create separate policies for user risk and sign-in risk, on all resources, and set them to On.

See [Configure risk policies](https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-configure-risk-policies).

<!--- Results --->
%TestResult%
