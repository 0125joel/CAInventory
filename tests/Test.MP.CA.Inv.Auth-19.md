Password and MFA code of an administrator can be phished together, and that is enough to take over the tenant. A passkey, Windows Hello for Business or a certificate cannot be passed on that way.

**Not proven:** that the administrators have registered such a method (`MP.CA.Inv.Auth-12`). People who are only eligible for a role are not judged.

[Which roles and policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Auth-19.md).

## How to fix

Require the authentication strength **Phishing-resistant MFA** for administrators on all resources, or bring the administrators that the finding names under the policy you have.

See [Require phishing-resistant MFA for administrators](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-admin-phish-resistant-mfa).

<!--- Results --->
%TestResult%
