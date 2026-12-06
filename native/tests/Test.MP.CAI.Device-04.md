Cross-checks CA policies with the 'compliant device' grant control against the per-platform compliance policy coverage from 6.18. If a policy requires a compliant device for a platform with no assigned compliance policy on that platform, the control is technically unenforceable for that platform.

**How to read the result**
- **Passed:** no enabled CA policy requires a compliant device on a platform (Windows, iOS, Android, macOS) that has no assigned compliance policy. Policies with an alternative grant under OR are skipped.
- **Failed:** at least one enabled policy does require it.
- **Skipped:** the Intune Plan 1 capability was not detected.
- **Investigate:** data could not be read, or a policy state, operator, platform or condition is unrecognized or missing.

**Needs:** Graph `subscribedSkus`, `deviceManagement/deviceCompliancePolicies` and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional).

**Not proven:** full audience coverage; assignment existence does not establish it.

<!--- Results --->
%TestResult%
