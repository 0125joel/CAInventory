If a device doesn't report its compliance status within the configured period, Intune treats it as not compliant. The default is 30 days and it's settable from 1 to 120. A long period undermines 'require compliant device' the same way a missing secure-by-default setting does: a device that has reported nothing for months still counts as compliant and is simply let through.

**Review question:** Is this compliance status validity period acceptable?

**How to read the result**
- **Passed:** the compliance check-in validity period (`deviceComplianceCheckinThresholdDays`) is 30 days or less.
- **Skipped:** the Intune Plan 1 capability was not detected, or the value was not returned.
- **Investigate:** the period is longer than 30 days (review the extended period), or the data could not be read.

**Needs:** Graph `subscribedSkus` and `deviceManagement/settings` (beta); `CAInventory.TenantId` (optional).

**Not proven:** a 7-day benchmark; the test uses a 30-day criterion.

<!--- Results --->
%TestResult%
