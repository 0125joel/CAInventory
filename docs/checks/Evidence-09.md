# Evidence-09: Risk-based CA policy present

Checks the Conditional Access side of Microsoft's recommended risk policies: user risk policies that require risk remediation (or a password change) at high user risk, and sign-in risk policies that require MFA or an authentication strength (or block) at medium and high sign-in risk, on all resources, kept separate from the user risk policies.

Different policies may cover the two sign-in risk levels, such as a block at high and MFA at medium. Microsoft retires the legacy Identity Protection risk policies as of 1 October 2026, so Conditional Access is the only place left for them. Risk-based policies require Entra ID P2.

A risk policy acts when Entra ID Protection sees that an account or a sign-in is at risk: it blocks, asks for stronger proof or forces a new password. That stops the use of valid cloud accounts that an attacker has taken over (MITRE ATT&CK T1078.004).

**How to read the result**
- **Passed:** each of the three parts (high user risk, high sign-in risk, medium sign-in risk) has enabled policies with the right control that together include every enabled user and cover all resources, and no enabled policy combines both risk conditions.
  - A resource that one policy excludes is covered by another policy of the same part.
  - When one policy excludes a group of apps and another one an app of that group, no policy holds the app, so it must be covered as well. That goes for Office 365, Microsoft Admin Portals and the Windows Azure Service Management API, which also holds the Azure portal, the Log Analytics API and the Application Insights API.
  - Two groups can share an app too, such as the Azure portal.
  - Microsoft Learn does not give every app id of Office 365 and of the Windows Azure Service Management API, so the pack asks What If of Conditional Access whether an app is part of them. Without an answer, an app that the pack does not know must be covered both as part of that group and as an app outside it. The group **All agent resources** is read the same way, because the pack does not read which apps are agents. A policy that names every app of a group holds that group. The same goes for an app that only the application filter of another policy can add to that policy. The apps that a filter leaves out are covered by a policy for all resources, or by one for only the apps of exactly the same filter.
  - A user for whom that is not proven makes the result Investigate.
  - The sign-in risk policies may leave out the apps that Microsoft Learn recommends to exclude: Subscription Activation (`45a330b1-b1ec-4cc1-9161-9f03992aa49f`) and the two Microsoft Defender mobile services (`a0e84e36-b067-4d5c-ab4a-3db38e598ae2` and `e724aa31-0f56-4018-b8be-f8cb82ca1196`).
  - Policies limited to device platforms count together when they leave no platform out.
  - Policies on custom roles are not enforced (Microsoft Learn), so such a role includes and excludes nobody.
  - Emergency accounts and Directory Synchronization Accounts may be left out.
  - External users (B2B guests and B2B members) are left out of the coverage, because Microsoft advises excluding them from risk policies: their user risk cannot be remediated in your tenant.
  - When the same policies cover high and medium sign-in risk, the table shows them once.
- **Passed** also when no enabled internal user was read (external users are left out): there is no user to cover.
- **Failed:** a part has no policy, its policies leave resources out, a user is not included, an enabled policy combines both risks (also when it is only for old clients), or a user who has to remediate is also blocked at high user risk.
  - The finding lists each gap in a table.
  - Microsoft Learn says that a block overrides remediation and advises to assign a user to only one of these policies.
  - A block that a condition or a platform narrows, or that is for single apps, is not counted here.
  - A block for all resources that leaves apps out does count next to remediation for all resources: on every other resource it still overrides the remediation.
  - Report-only and disabled policies do not count, and an OR grant that offers another control, an authentication strength, terms of use or a custom factor next to MFA or remediation does not count.
  - A policy that anything but its own risk narrows (location, device filter, client apps, authentication flow or insider risk, among others, or device platforms that are left open) does not count and is named: at another location or platform the risky sign-in is not stopped.
  - When a policy blocks at high user risk, the finding says that this stops the user, but that Microsoft recommends risk remediation.
- **Investigate:** The licenses, the policies or the users cannot be read, and nothing proves a gap. Also when a group or role of the risk policies cannot be read (also when that hides whether a blocked user has to remediate), and when no emergency accounts are configured and every uncovered user is a permanent Global Administrator, because that may be an emergency account. A gap that is already proven stays Failed.
- **Skipped:** Entra ID P2 is not detected; `Foundation-01` fails when a policy uses risk without it.

The finding also reports, without failing: counted sign-in risk policies that do not require a sign-in frequency of every time (Microsoft Learn recommends it; an interval that this check does not know shows as Not known in the table), and counted policies at high sign-in risk that do not require a phishing-resistant strength (ZT 41083 asks for it; Microsoft Learn accepts the Multifactor authentication strength). When `CloudAppEvents` holds session control events, it adds how often Defender for Cloud Apps session controls acted. That fact is optional and never changes the result.

**Needs:** Graph (`subscribedSkus`, `identity/conditionalAccess/policies`, `users`, the members of the groups and the holders of the roles that the risk policies include or exclude); optionally `CAInventory.TenantId`; the emergency accounts `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. Log Analytics is optional, only for the session control fact.

**Not proven:** whether every covered user has an Entra ID P2 license. A user risk policy that blocks instead of remediating is not counted. Whether an application filter leaves out any resource at all is not asked: a risk policy with such a filter counts as one that leaves resources out. Whether external users are protected by risk policies in their home tenant. The settings of the session policies in Defender for Cloud Apps cannot be read. User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them.
