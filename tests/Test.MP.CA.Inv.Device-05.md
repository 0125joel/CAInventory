Checks whether devices with no assigned compliance policy are marked 'not compliant' by default (secureByDefault). Without this setting, such devices are silently treated as compliant, which undermines 'require compliant device' controls. Microsoft lists this among its Level 1 minimal device compliance recommendations (learn.microsoft.com/intune/fundamentals/deploy-compliance-step-3, verified 12-09-2026).

**How to read the result**
- **Passed:** the Intune setting that marks devices without a compliance policy as not compliant (`secureByDefault`) is on.
- **Failed:** the setting is off, so devices without a compliance policy count as compliant.
- **Skipped:** the Intune Plan 1 capability was not detected, or the setting is absent or not a boolean. Also when more or fewer than one settings object came back.

**Needs:** Graph `subscribedSkus` and `deviceManagement/settings` (beta); `CAInventory.TenantId` (optional).

**Not proven:** that any individual device has a compliance policy; the test reads the tenant setting only.

## How to fix

Do `MP.CA.Inv.Device-02` first. If you switch this setting while devices have no compliance policy, a policy that requires a compliant device blocks them straight away.

1. In the [Microsoft Intune admin center](https://intune.microsoft.com), go to **Endpoint security** > **Device compliance** > **Compliance policy settings**.
2. Set **Mark devices with no compliance policy assigned as** to **Not compliant**.

See [Compliance policy settings](https://learn.microsoft.com/en-us/intune/device-security/compliance/overview).

<!--- Results --->
%TestResult%
