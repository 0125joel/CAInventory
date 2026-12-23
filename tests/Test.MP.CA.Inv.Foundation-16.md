Azure management can change subscription settings, services and billing. A user who reaches it with only a password can do that after one stolen password.

**Not proven:** that MFA is not enforced in practice: Microsoft's mandatory MFA applies separately.

[Which users and policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Foundation-16.md).

## How to fix

Require MFA for the Windows Azure Service Management API for all users.

See [Require MFA for Azure management](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-old-require-mfa-azure-mgmt).

<!--- Results --->
%TestResult%
