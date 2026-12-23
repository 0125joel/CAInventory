Policies per device platform miss a device that reports another platform, such as Chrome OS. Blocking the other platforms closes that way in.

**Not proven:** that the platform is true; it comes from what the app says, so it can be faked.

[Which policies and users count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Device-12.md).

## How to fix

Create a policy that blocks any device platform except the ones you support, for all users and all resources.

See [Block unsupported platforms](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-unknown-unsupported).

<!--- Results --->
%TestResult%
