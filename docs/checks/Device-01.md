# Device-01: Device population

Counts the Entra device objects and the Intune managed devices. Baseline context for device-based CA controls (require compliant/hybrid device).

**How to read the result**
- **Skipped (Inventory, not a control):** both lists could be read. The finding shows both counts. The raw data holds the first 500 devices of each list.
- **Investigate:** Either device list could not be read.

**Needs:** Graph `devices` and `deviceManagement/managedDevices`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** compliance or enrollment health; the test only counts the devices.
