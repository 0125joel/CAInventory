Cross-checks CA policies with the 'compliant device' grant control against the per-platform compliance policy coverage from 6.18. If a policy requires a compliant device for a platform with no assigned compliance policy on that platform, the control is technically unenforceable for that platform.

**How to read the result**
- **Passed:** at least one enabled CA policy requires a compliant device, and no such policy covers a platform (Windows, iOS, Android, macOS) that has no assigned compliance policy. Policies with an alternative grant under OR are skipped. An excluded Linux platform is ignored, because Linux is not judged.
- **Failed:** at least one enabled policy does require it. The table lists each policy and platform.
- **Skipped:** the Intune Plan 1 capability was not detected, or no enabled policy requires a compliant device (there is no coverage to compare). Also when data could not be read, or a policy state, operator, platform or condition is unrecognized or missing, and no other policy has a proven gap.

**Needs:** Graph `subscribedSkus`, Graph beta `deviceManagement/deviceCompliancePolicies` (v1.0 returns a policy type it does not know without its type) and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional).

**Not proven:** full audience coverage. The test checks that a compliance policy is assigned per platform, not that it reaches every user or device the CA policy applies to. Linux is not judged: a policy that includes the Linux platform gives Skipped.

<!--- Results --->
%TestResult%
