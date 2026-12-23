Checks per platform (Windows, iOS, Android, macOS) whether there is an assigned device compliance policy, for each platform that Intune manages a device on. If a platform has managed devices and no compliance policy, a CA control 'require compliant device' cannot be met there. A platform without managed devices is not judged: a policy for it would protect no device. An assignment that only excludes groups targets nobody and does not count as assigned.

**How to read the result**
- **Passed:** every platform with managed devices has at least one compliance policy with an assignment (exclusion assignments do not count). The table shows the managed devices per platform; a platform with 0 is not judged.
- **Failed:** at least one platform with managed devices has no assigned compliance policy. The table shows which ones say "None".
- **Skipped:** the Intune Plan 1 capability was not detected, or Intune manages no device on Windows, iOS, Android or macOS. Also when the license, policy or device data could not be read, or a policy has an unrecognized platform or assignment target.

**Needs:** Graph `subscribedSkus`, Graph beta `deviceManagement/deviceCompliancePolicies` with assignments (v1.0 returns a policy type it does not know without its type, so its platform is unknown) and Graph `deviceManagement/managedDevices` with `operatingSystem`; `CAInventory.TenantId` (optional).

**Not proven:** full coverage. The test checks that a compliance policy is assigned per platform, not that it reaches every device or that its settings are strict enough. It counts only devices that Intune manages: a device that is only registered in Entra ID is not counted, so a platform can look unused while such devices exist. A platform with no managed devices is not judged at all, so a gap there shows only once a device is enrolled on it. A device that Intune manages through a partner (for example a Jamf-managed Mac) counts for its platform, but its compliance comes from the partner, so such a platform can still fail. A compliant-device grant still blocks an unmanaged device on that platform; Device-04 judges that policy side.

## How to fix

1. In the [Microsoft Intune admin center](https://intune.microsoft.com), go to **Devices** > **Compliance** and create a policy for each platform where the table says None.
2. Set what a safe device needs at least, such as encryption, a minimum version and a passcode.
3. Under **Actions for noncompliance**, give people a few days before the device counts as not compliant.
4. Under **Assignments**, include the users or devices that use this platform. A policy that is assigned to nobody, or only excludes groups, does not count.

**Devices are managed by a partner, such as Jamf:** the partner delivers the compliance, so this result can stay Failed for that platform.

See [Create a compliance policy](https://learn.microsoft.com/en-us/intune/device-security/compliance/create-policy).

<!--- Results --->
%TestResult%
