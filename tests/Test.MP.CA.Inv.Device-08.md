Checks whether personal (BYOD) device enrollment is blocked per platform. No block means any personal device can enroll in Intune unless other controls catch it. Microsoft documents enrollment restrictions as a best-effort barrier, not a security feature.

**Review question:** Should personal devices be able to enroll this way?

**How to read the result**
- **Passed:** at least one platform restriction blocks personal device enrollment.
- **Skipped:** the Intune Plan 1 capability was not detected. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Investigate:** no personal-enrollment block was observed (assess BYOD risk).

**Needs:** Graph `subscribedSkus` and `deviceManagement/deviceEnrollmentConfigurations`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** full platform and target coverage. Only the `iosRestriction`, `androidRestriction`, `androidForWorkRestriction`, `windowsRestriction` and `macOSRestriction` blocks of the multi-platform restriction are read, plus the `platformRestriction` of single-platform restrictions (named by `platformType`); the Windows Home, Windows Mobile, visionOS and tvOS blocks are not read; and assignments and priority are not checked.

<!--- Results --->
%TestResult%
