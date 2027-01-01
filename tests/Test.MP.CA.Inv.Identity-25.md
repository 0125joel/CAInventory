The home organization of a guest decides how that account is protected. When the account is taken over there, the attacker holds the role in your tenant.

**Not proven:** Azure roles, roles inside services such as Exchange, partner access through GDAP and PIM for Groups eligibility are not seen.

[Which roles and assignments count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-25.md).

## How to fix

Remove the privileged role from the guest, and give the person an administrator account in this tenant if the work needs it. See [Remove Microsoft Entra role assignments](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-remove-assignment).

<!--- Results --->
%TestResult%
