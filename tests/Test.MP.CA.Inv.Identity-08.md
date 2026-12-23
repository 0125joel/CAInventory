Whoever can change the members of a group decides who a Conditional Access policy applies to. For an ordinary group, a group owner can take themselves or others out of a policy.

**Not proven:** that only these two protections cover every way to change a membership.

[Which groups count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-08.md).

## How to fix

Put each open group in a restricted management administrative unit, or replace it with a role-assignable group.

See [Restricted management administrative units](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/admin-units-restricted-management).

<!--- Results --->
%TestResult%
