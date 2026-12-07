If a device doesn't report its compliance status within the configured period, Intune treats it as not compliant. The default is 30 days and it's settable from 1 to 120. A long period undermines 'require compliant device' the same way a missing secure-by-default setting does: a device that has reported nothing for months still counts as compliant and is simply let through.

**Review question:** Is this compliance status validity period acceptable?

**How to read the result**
- **Passed:** the compliance check-in validity period (`deviceComplianceCheckinThresholdDays`) is 30 days or less. A device that has not reported within that many days is treated as not compliant.
- **Skipped:** the Intune Plan 1 capability was not detected, or the value was not returned.
- **Investigate:** the period is longer than 30 days, so a silent device keeps counting as compliant for longer than this check accepts, or the data could not be read.

**Needs:** Graph `subscribedSkus` and `deviceManagement/settings` (beta); `CAInventory.TenantId` (optional).

**Not proven:** a stricter period. CAInventory accepts up to 30 days, the Intune default; it does not hold the tenant to a shorter benchmark such as 7 days.

<!--- Results --->
%TestResult%
