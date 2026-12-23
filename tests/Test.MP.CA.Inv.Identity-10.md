An administrator in an excluded group skips the policy. That leaves exactly the most powerful accounts without MFA or device rules.

**Not proven:** that the members of groups that could not be read hold no admin role.

[Which accounts may be excluded, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-10.md).

## How to fix

Remove administrators from the excluded groups. Only emergency accounts and the directory synchronization account belong there.

See [Manage emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access).

<!--- Results --->
%TestResult%
