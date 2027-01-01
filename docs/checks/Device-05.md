# Device-05: Default compliance action for unmanaged devices

Checks whether devices with no assigned compliance policy are marked 'not compliant' by default (secureByDefault). Without this setting, such devices are silently treated as compliant, which undermines 'require compliant device' controls. Microsoft lists this among its Level 1 minimal device compliance recommendations (learn.microsoft.com/intune/fundamentals/deploy-compliance-step-3, verified 12-09-2026).

**How to read the result**
- **Passed:** the Intune setting that marks devices without a compliance policy as not compliant (`secureByDefault`) is on.
- **Failed:** the setting is off, so devices without a compliance policy count as compliant.
- **Investigate:** more or fewer than one settings object came back. Also when the setting is absent or not a boolean.
- **Skipped:** the Intune Plan 1 capability was not detected.

**Needs:** Graph `subscribedSkus` and `deviceManagement/settings` (beta); `CAInventory.TenantId` (optional).

**Not proven:** that any individual device has a compliance policy; the test reads the tenant setting only.
