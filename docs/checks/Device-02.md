# Device-02: Compliance policy per platform

Checks per platform (Windows, iOS, Android, macOS) whether there is an assigned device compliance policy, for each platform that Intune manages a device on. A device without a compliance policy is blocked by a CA control 'require compliant device', or gets in unchecked. The Intune setting for devices without a policy decides which one, and `MP.CA.Inv.Device-05` judges it. A platform without managed devices is not judged: a policy for it would protect no device. Devices with another operating system, such as Linux, are listed and not judged. An assignment that only excludes groups targets nobody and does not count as assigned.

**How to read the result**
- **Passed:** every platform with managed devices has at least one compliance policy with an assignment (exclusion assignments do not count). The table shows per platform the managed devices and the result; a platform with 0 is not judged.
- **Failed:** at least one platform with managed devices has no assigned compliance policy. The table marks them as Missing.
- **Skipped:** the Intune Plan 1 capability was not detected, or Intune manages no device on Windows, iOS, Android or macOS. Also when the license, policy or device data could not be read, or a policy has an unrecognized platform or assignment target. A skip with nothing in the tenant to judge is marked Nothing to judge (V7, 26 December 2026), so a rollout wave does not wait for it.

**Needs:** Graph `subscribedSkus`, Graph beta `deviceManagement/deviceCompliancePolicies` with assignments (v1.0 returns a policy type it does not know without its type, so its platform is unknown) and Graph `deviceManagement/managedDevices` with `operatingSystem`; `CAInventory.TenantId` (optional).

**Not proven:**

- full coverage.
- The test checks that a compliance policy is assigned per platform, not that it reaches every device or that its settings are strict enough.
- It counts only devices that Intune manages: a device that is only registered in Entra ID is not counted, so a platform can look unused while such devices exist.
- Linux and other operating systems are not checked. Intune has compliance policies for Linux, but this check does not read them.
- A platform with no managed devices is not judged at all, so a gap there shows only once a device is enrolled on it.
- A device that Intune manages through a partner (for example a Jamf-managed Mac) counts for its platform, but its compliance comes from the partner, so such a platform can still fail.
- A compliant-device grant still blocks an unmanaged device on that platform; Device-04 judges that policy side.
