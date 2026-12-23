A stolen password or a tricked MFA approval of an administrator opens the whole tenant from the device of the attacker. Requiring a managed device stops that sign-in.

**Not proven:** that a managed device is secure, and that a session stolen from one is stopped.

[Which administrators and policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Device-13.md).

## How to fix

Require a compliant or hybrid joined device for administrators on all resources, after every administrator has such a device.

See [Require a managed device for administrators](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-alt-admin-device-compliand-hybrid).

<!--- Results --->
%TestResult%
