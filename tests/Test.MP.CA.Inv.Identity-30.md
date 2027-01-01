An account that is synchronized from on-premises Active Directory is managed in that directory. An attacker who takes over the directory can use the account, and so the privileged role, in your tenant.

**Not proven:** Azure roles, roles inside services such as Exchange, eligible membership of a group (PIM for Groups), whether a cloud account uses a password that is also used on-premises, and that the privileged label is in preview.

[Which roles and assignments count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-30.md).

## How to fix

Give the person a cloud-only administrator account in this tenant with phishing-resistant MFA, move the privileged role to that account, and then remove the role from the synchronized account. See [Best practices for Microsoft Entra roles](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices).

<!--- Results --->
%TestResult%
