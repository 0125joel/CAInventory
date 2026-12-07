Checks per platform (Windows, iOS, Android, macOS) whether there is an assigned device compliance policy. If it's missing for a platform, a CA control 'require compliant device' is meaningless for that platform. An assignment that only excludes groups targets nobody and does not count as assigned.

**How to read the result**
- **Passed:** the finding lists the four platforms; Windows, iOS, Android and macOS each have at least one compliance policy with an assignment (exclusion assignments do not count).
- **Failed:** at least one of these platforms has no assigned compliance policy. The table shows which ones say "None".
- **Skipped:** the Intune Plan 1 capability was not detected.
- **Investigate:** the license or policy data could not be read, or a policy has an unrecognized platform or assignment target.

**Needs:** Graph `subscribedSkus` and Graph beta `deviceManagement/deviceCompliancePolicies` with assignments (v1.0 returns a policy type it does not know without its type, so its platform is unknown); `CAInventory.TenantId` (optional).

**Not proven:** full coverage. The test checks that a compliance policy is assigned per platform, not that it reaches every device or that its settings are strict enough.

<!--- Results --->
%TestResult%
