Cross-checks CA policies with the 'compliant device' grant control against the compliance policies per platform (see `MP.CA.Inv.Device-02`). If a policy requires a compliant device for a platform with no assigned compliance policy on that platform, the control is technically unenforceable for that platform.

**How to read the result**
- **Passed:** at least one enabled CA policy requires a compliant device, and no such policy covers a platform (Windows, iOS, Android, macOS) that has no assigned compliance policy. Policies with an alternative grant under OR are skipped. An excluded Linux platform is ignored, because Linux is not judged.
- **Failed:** at least one enabled policy requires a compliant device on a platform without an assigned compliance policy. The table lists each policy and platform.
- **Skipped:** the Intune Plan 1 capability was not detected, or no enabled policy that applies to anybody requires a compliant device (there is no coverage to compare). Also when data could not be read, or a policy state, operator, platform or condition is unrecognized or missing, and no other policy has a proven gap.

**Needs:** Graph `subscribedSkus`, Graph beta `deviceManagement/deviceCompliancePolicies` (v1.0 returns a policy type it does not know without its type) and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional).

**A policy that applies to nobody** does not count: everything it includes is None, a custom or deleted role, or a user, group, role or guest type that it also excludes (Microsoft Learn: None selects no users, and an exclusion overrides an inclusion). The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when that decides this. When something that decides the result cannot be read or was not returned (a role definition, the user conditions of the policy, or which accounts belong to agents), the check is Skipped. Whether a group in the policy is empty is not judged here.

**Accounts of agents:** a policy for users never applies to the user account of an agent, and the other way round (Microsoft Learn). Microsoft Learn: an agent can only use a compliant device through a Windows 365 Cloud PC for Agents. So a policy that targets only accounts of agents is judged for Windows only.

**Not proven:** full audience coverage. The test checks that a compliance policy is assigned per platform, not that it reaches every user or device the CA policy applies to. Linux is not judged: a policy that includes the Linux platform gives Skipped.

## How to fix

Choose for each platform in the table:

- **You support this platform:** in the [Microsoft Intune admin center](https://intune.microsoft.com), go to **Devices** > **Compliance**, create a compliance policy for it and assign it to the users of the Conditional Access policy.
- **You do not support it:** exclude the platform from the Conditional Access policy, and block it in another policy. Without that block, this platform gets in without a compliant device.

`MP.CA.Inv.Device-12` checks the block for platforms Entra does not recognize. It does not cover a platform you excluded here.

<!--- Results --->
%TestResult%
