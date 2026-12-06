Checks per platform (Windows, iOS, Android, macOS) whether there is an assigned device compliance policy. If it's missing for a platform, a CA control 'require compliant device' is meaningless for that platform. An assignment that only excludes groups targets nobody and does not count as assigned.

**How to read the result**
- **Passed:** Windows, iOS, Android and macOS each have at least one compliance policy with an assignment (exclusion assignments do not count).
- **Failed:** at least one of these platforms has no assigned compliance policy.
- **Skipped:** the Intune Plan 1 capability was not detected.
- **Investigate:** the license or policy data could not be read, or a policy has an unrecognized platform or assignment target.

**Needs:** Graph `subscribedSkus` and `deviceManagement/deviceCompliancePolicies` (with assignments); `CAInventory.TenantId` (optional).

**Not proven:** full coverage; assignment existence does not establish it.

<!--- Results --->
%TestResult%
