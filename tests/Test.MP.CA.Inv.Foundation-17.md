Admin portals change the whole tenant. An admin who opens them with only a password gives an attacker that control after one stolen password.

**Not proven:** anything about admins who hold only a role outside the 14 that Microsoft names.

[Which admins and policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Foundation-17.md).

## How to fix

Require MFA for Microsoft Admin Portals for the admin roles.

See [Require MFA for administrators accessing Microsoft admin portals](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-old-require-mfa-admin-portals).

<!--- Results --->
%TestResult%
