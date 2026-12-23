If a device doesn't report its compliance status within the configured period, Intune treats it as not compliant. Microsoft sets the period to 30 days by default and allows 1 to 120 days. A long period undermines 'require compliant device' the same way a missing secure-by-default setting does: a device that has reported nothing for months still counts as compliant and is simply let through.

**How to read the result**
- **Passed:** the compliance check-in validity period (`deviceComplianceCheckinThresholdDays`) is 30 days or less, the Microsoft default or stricter. A device that has not reported within that many days is treated as not compliant.
- **Skipped:** the Intune Plan 1 capability was not detected, or the value was not returned. Also when data cannot be read.
- **Failed:** the period is longer than 30 days. The tenant raised the Microsoft default, so a device that stops checking in keeps counting as compliant for longer.

**Needs:** Graph `subscribedSkus` and `deviceManagement/settings` (beta); `CAInventory.TenantId` (optional).

**Norm:** No norm publishes a value for this setting (Zero Trust, CIS and CISA do not). The limit is CAInventory's own choice: the Microsoft default of 30 days ([Compliance policy settings](https://learn.microsoft.com/en-us/intune/device-security/compliance/overview#compliance-policy-settings)).

**Not proven:** that a stricter period is right for the tenant. No published norm gives a value below 30 days, so this check does not ask for one.

## How to fix

1. In the [Microsoft Intune admin center](https://intune.microsoft.com), go to **Endpoint security** > **Device compliance** > **Compliance policy settings**.
2. Set **Compliance status validity period (days)** to 30 or less.

Devices that have been offline for longer then count as not compliant until they sync again. Think of people on long leave and of spare devices.

See [Compliance policy settings](https://learn.microsoft.com/en-us/intune/device-security/compliance/overview).

<!--- Results --->
%TestResult%
