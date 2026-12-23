Counts the Entra device objects and the Intune managed devices. Baseline context for device-based CA controls (require compliant/hybrid device).

**How to read the result**
- **Skipped (Inventory, not a control):** both lists could be read. The finding shows the number of Entra devices and Intune managed devices.
- **Skipped:** Either device list could not be read.

**Needs:** Graph `devices` and `deviceManagement/managedDevices`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** compliance or enrollment health; the test only counts the devices.

## How to fix

Nothing to fix: this check only counts or lists, it does not judge.

A device in Entra ID that Intune does not manage can never be compliant. If the numbers are far apart, look at that before a policy requires a compliant device.

**Skipped because data could not be read:** give the account or app that runs the test what **Needs** lists, and run the test again.

<!--- Results --->
%TestResult%
