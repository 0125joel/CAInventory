Device-based Conditional Access rests on knowing which devices exist. Devices that are registered in Entra ID but not managed by Intune can never be compliant.

**Not proven:** that the devices are compliant or healthy; the check only counts them.

[What the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Device-01.md).

## How to fix

Nothing to fix: this check only counts. If far more devices are registered than managed, look at that before a policy requires a compliant device.

See [Device compliance](https://learn.microsoft.com/en-us/intune/device-security/compliance/overview).

<!--- Results --->
%TestResult%
