Checks whether personal (BYOD) device enrollment is blocked per platform. No block means any personal device can enroll in Intune unless other controls catch it. Microsoft documents enrollment restrictions as a best-effort barrier, not a security feature. CIS Microsoft 365 Foundations Benchmark v7.0.0 4.2 (Level 1) asks to block it for every platform in the default restriction, which applies to everyone until a restriction with a higher priority is assigned.

**How to read the result**
- **Passed:** the default restriction blocks personally owned devices, or the whole platform, for Windows, iOS, macOS, Android Enterprise and Android. A platform you accepted in `CAInventory.AcceptedFindings` counts as well and is named.
- **Failed:** the default restriction allows personal devices on at least one platform. To accept a platform on purpose, add `MP.CA.Inv.Device-08|iOS=yyyy-MM-dd` to `CAInventory.AcceptedFindings`; it is valid for 365 days.
- **Skipped:** the Intune Plan 1 capability was not detected. Also when the default restriction or one of its platforms was not returned, or data cannot be read.

**Needs:** Graph `subscribedSkus` and `deviceManagement/deviceEnrollmentConfigurations` (beta, because only beta returns the Android Enterprise restriction); `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** full target coverage. Restrictions for groups are counted in the result but not judged: they can allow or block what the default does not. Only the `iosRestriction`, `androidRestriction`, `androidForWorkRestriction`, `windowsRestriction` and `macOSRestriction` blocks of the default restriction are read; the Windows Home, Windows Mobile, visionOS and tvOS blocks are not read.

## How to fix

Check first that devices of the organization are recognized as such, for example through Autopilot, Apple Business Manager or a list of corporate identifiers. Otherwise you block those too.

1. In the [Microsoft Intune admin center](https://intune.microsoft.com), go to **Devices** > **Enrollment** and open the **Device platform restriction** settings.
2. Open the default restriction, **All Users**.
3. Set **Personally owned** to **Block** for each platform in the result. Block a platform completely if you do not use it.
4. Do people need work data on their own phone? Use app protection policies. Those do not need enrollment.

**You checked an item and it is as intended:** record it in `CAInventory.AcceptedFindings`, for example `MP.CA.Inv.Device-08|<platform, for example iOS>=yyyy-MM-dd`. It is valid for 365 days.

See [Create device platform restrictions](https://learn.microsoft.com/en-us/intune/device-enrollment/create-platform-restrictions).

<!--- Results --->
%TestResult%
