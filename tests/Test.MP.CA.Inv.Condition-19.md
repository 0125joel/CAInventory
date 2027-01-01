The MFA trusted IPs skip MFA for whole networks, outside the named locations that Conditional Access shows.

**Not proven:** whether a named location replaces each range.

[What the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-19.md).

## How to fix

Move legacy per-user MFA users to Conditional Access, move the trusted networks to named locations and empty the trusted IPs in the MFA service settings.

See [Network assignment](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network).

<!--- Results --->
%TestResult%
