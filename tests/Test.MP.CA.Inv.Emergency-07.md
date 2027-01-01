MFA is mandatory for the admin portals. An emergency account without a method it can use is blocked when you need it.

**Not proven:** who holds the key or certificate, or that it works.

[Which methods count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Emergency-07.md).

## How to fix

Give each emergency account its own FIDO2 security key or a multifactor certificate that the tenant allows it to use. See [Manage emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access).

<!--- Results --->
%TestResult%
