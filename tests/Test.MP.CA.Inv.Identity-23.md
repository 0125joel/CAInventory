External accounts with SMS or voice as second factor fall to SIM swapping and phishing. This check asks for an authentication strength without SMS or voice, which is stricter than Microsoft's advice for guests.

**Not proven:** That these users can meet the strength: that depends on their methods and on MFA trust for their home tenant.

[Which users and strengths count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-23.md).

## How to fix

Require an authentication strength without SMS or voice for these external users on all resources. See [Require authentication strength for external users](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-guests-mfa-strength).

<!--- Results --->
%TestResult%
