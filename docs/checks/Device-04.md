# Device-04: Every platform that must be compliant has a compliance policy

Cross-checks CA policies with the 'compliant device' grant control against the compliance policies per platform (see `MP.CA.Inv.Device-02`). If a policy requires a compliant device for a platform with no assigned compliance policy on that platform, a device there is blocked or gets in unchecked. The Intune setting for devices without a policy decides which one, and `MP.CA.Inv.Device-05` judges it.

**How to read the result**
- **Passed:** at least one enabled CA policy requires a compliant device, and no such policy covers a platform (Windows, iOS, Android, macOS) that has no assigned compliance policy. A policy with an alternative grant under OR is not counted. One that accepts a compliant or a hybrid joined device is not counted only for Windows, because only Windows supports hybrid join (Microsoft Learn). An excluded Linux or Windows Phone platform is ignored, because those are not judged. Also when no enabled policy that applies to anybody requires a compliant device, or such a policy leaves only Linux, or only Windows where a hybrid joined device is enough: there is no coverage to compare.
- **Failed:** at least one enabled policy requires a compliant device on a platform without an assigned compliance policy. The table lists each policy and platform.
- **Skipped:** the Intune Plan 1 capability was not detected.
- **Investigate:** data could not be read, a platform or condition is unrecognized, or a state or operator is missing, and no other policy has a proven gap. Also when a policy has a state or an operator that this pack does not know, and that decides the result.

**Needs:** Graph `subscribedSkus`, Graph beta `deviceManagement/deviceCompliancePolicies` (v1.0 returns a policy type it does not know without its type) and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional).

**A policy that applies to nobody** does not count: everything it includes is None, a custom or deleted role, or a user, group, role or guest type that it also excludes (Microsoft Learn: None selects no users, and an exclusion overrides an inclusion).

The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when that decides this. When something that decides the result cannot be read or was not returned (a role definition, the user conditions of the policy, or which accounts belong to agents), the check is Investigate.

Whether a group in the policy is empty is not judged here.

**Authentication context:** a policy for only an authentication context does not count. It applies when an app or action asks for that context, such as a SharePoint site or a role activation in PIM, so a normal sign-in never meets it. The result names it. Do not exclude users or platforms from such a policy without another policy for the same context: when no policy applies, the context is granted without a control ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/identity-platform/developer-guide-conditional-access-authentication-context)).

**User actions:** a policy for only a user action, such as registering security information, does count. Someone on a platform without a compliance policy gets stuck there, or gets in unchecked. The result says that the policy is limited to a user action.

**Accounts of agents:** a policy for users never applies to the user account of an agent, and the other way round (Microsoft Learn). Microsoft Learn: an agent can only use a compliant device through a Windows 365 Cloud PC for Agents. So a policy that targets only accounts of agents is judged for Windows only.

**Not proven:** full audience coverage. The test checks that a compliance policy is assigned per platform, not that it reaches every user or device the CA policy applies to. Linux and Windows Phone are not judged: a policy that includes one of them gives Investigate, unless another platform has a proven gap.
