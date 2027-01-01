A stolen password can register or join the device of an attacker when no MFA is asked. That undermines every policy that trusts a registered or managed device.

**Not proven:** what happens after the run; users, groups and roles change, and eligible roles count only once activated.

[Which policies and users count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Device-07.md).

## How to fix

Require MFA with a Conditional Access policy on the user action to register or join devices, and switch the legacy setting off.

See [Require MFA for device registration](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-registration).

<!--- Results --->
%TestResult%
