An external user's device is managed by their home tenant. A policy that asks for a compliant or hybrid joined device blocks them, unless your inbound trust accepts that claim from their tenant.

**Not proven:** Trust for some partners or in the default settings does not show that every external user's home tenant is covered.

[Which users and policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-20.md).

## How to fix

Exclude guest or external users from the device policy, or trust the device claim of their home tenant in the cross-tenant access settings. See [Conditional Access for external users](https://learn.microsoft.com/en-us/entra/external-id/authentication-conditional-access).

<!--- Results --->
%TestResult%
