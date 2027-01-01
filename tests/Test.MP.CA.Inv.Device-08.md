Without a block, any private device can be enrolled in Intune. It can then pass a policy that trusts managed or compliant devices.

**Not proven:** what restrictions for groups do; only the default restriction is judged.

[Which platforms count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Device-08.md).

## How to fix

Block personally owned devices in the default enrollment restriction, after company devices are recognized as such.

See [Create device platform restrictions](https://learn.microsoft.com/en-us/intune/device-enrollment/create-platform-restrictions).

<!--- Results --->
%TestResult%
