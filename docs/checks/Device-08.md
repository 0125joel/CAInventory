# Device-08: BYOD enrollment restriction

Checks whether personal (BYOD) device enrollment is blocked per platform. No block means any personal device can enroll in Intune unless other controls catch it. Microsoft documents enrollment restrictions as a best-effort barrier, not a security feature. CIS Microsoft 365 Foundations Benchmark v7.0.0 4.2 (Level 1) asks to block it in the default restriction, which applies to everyone until a restriction with a higher priority is assigned.

**How to read the result**
- **Passed:** the default restriction blocks personally owned devices, or the whole platform, for Windows, iOS, macOS, Android Enterprise and Android. A platform you accepted in `CAInventory.AcceptedFindings` counts as well and is named.
- **Failed:** the default restriction allows personal devices on at least one platform. To accept a platform on purpose, add `MP.CA.Inv.Device-08|iOS=yyyy-MM-dd` to `CAInventory.AcceptedFindings`; it is valid for 365 days.
- **Investigate:** the default restriction or one of its platforms was not returned, or data cannot be read.
- **Skipped:** the Intune Plan 1 capability was not detected.

**Needs:** Graph `subscribedSkus` and `deviceManagement/deviceEnrollmentConfigurations` (beta, because only beta returns the Android Enterprise restriction); `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** full target coverage. Restrictions for groups are counted in the result but not judged: they can allow or block what the default does not. Only the `iosRestriction`, `androidRestriction`, `androidForWorkRestriction`, `windowsRestriction` and `macOSRestriction` blocks of the default restriction are judged; the Windows Home and Windows Mobile blocks are not read. tvOS and visionOS have a restriction too: the table shows them (Not known when Graph returns no value), and they do not decide, because this check judges the four platforms above.
