Checks the Conditional Access side of Microsoft's recommended risk policies: user risk policies that require risk remediation (or a password change) at high user risk, and sign-in risk policies that require MFA or an authentication strength (or block) at medium and high sign-in risk, on all resources, kept separate from the user risk policies. Different policies may cover the two sign-in risk levels, such as a block at high and MFA at medium. Microsoft retires the legacy Identity Protection risk policies as of 1 October 2026, so Conditional Access is the only place left for them. Risk-based policies require Entra ID P2.

A risk policy acts when Entra ID Protection sees that an account or a sign-in is at risk: it blocks, asks for stronger proof or forces a new password. That stops the use of valid cloud accounts that an attacker has taken over (MITRE ATT&CK T1078.004).

**How to read the result**
- **Passed:** each of the three parts (high user risk, high sign-in risk, medium sign-in risk) has enabled policies with the right control that together include every enabled user and cover all resources, and no enabled policy combines both risk conditions. A resource that one policy excludes is covered by another policy of the same part. When a policy excludes Office 365 and another policy excludes an app, the app must be covered both as part of Office 365 and as an app outside it: Microsoft Learn does not list the app ids of the suite. A user for whom that is not proven makes the result Skipped. The sign-in risk policies may leave out the apps that Microsoft Learn recommends to exclude: Subscription Activation (`45a330b1-b1ec-4cc1-9161-9f03992aa49f`) and the two Microsoft Defender mobile services (`a0e84e36-b067-4d5c-ab4a-3db38e598ae2` and `e724aa31-0f56-4018-b8be-f8cb82ca1196`). Policies limited to device platforms count together when they leave no platform out. Policies on custom roles are not enforced (Microsoft Learn), so such a role includes and excludes nobody. Emergency accounts and Directory Synchronization Accounts may be left out. External users (B2B guests and B2B members) are left out of the coverage, because Microsoft advises excluding them from risk policies: their user risk cannot be remediated in your tenant. When the same policies cover high and medium sign-in risk, the table shows them once.
- **Failed:** a part has no policy, its policies leave resources out, a user is not included, an enabled policy combines both risks, or a user who has to remediate is also blocked at high user risk. The summary says which. Microsoft Learn says that a block overrides remediation and advises to assign a user to only one of these policies. A block that a condition or a platform narrows, or that is for single apps, is not counted here. A block for all resources that leaves apps out does count next to remediation for all resources: on every other resource it still overrides the remediation. Report-only and disabled policies do not count, and an OR grant that offers another control, an authentication strength, terms of use or a custom factor next to MFA or remediation does not count. A policy that anything but its own risk narrows (location, device filter, client apps, authentication flow or insider risk, among others, or device platforms that are left open) does not count and is named: at another location or platform the risky sign-in is not stopped. When a policy blocks at high user risk, the summary says that this stops the user, but that Microsoft recommends risk remediation.
- **Skipped:** Entra ID P2 is not detected; `Foundation-01` fails when a policy uses risk without it. Also when the licenses or the policies cannot be read, a user, group or role of the risk policies cannot be read (also when that hides whether a blocked user has to remediate), or no enabled user was read. A gap that is already proven stays Failed. Also when no emergency accounts are configured and every uncovered user is a permanent Global Administrator, because that may be an emergency account.

The summary also reports, without failing: counted sign-in risk policies that do not require a sign-in frequency of every time (Microsoft Learn recommends it), and counted policies at high sign-in risk that do not require a phishing-resistant strength (ZT 41083 asks for it; Microsoft Learn accepts the Multifactor authentication strength). When `CloudAppEvents` holds session control events, it adds how often Defender for Cloud Apps session controls acted. That fact is optional and never changes the result.

**Needs:** Graph (`subscribedSkus`, `identity/conditionalAccess/policies`, `users`, the members of the groups and the holders of the roles that the risk policies include or exclude); optionally `CAInventory.TenantId`; the emergency accounts `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. Log Analytics is optional, only for the session control fact.

**Not proven:** whether every covered user has an Entra ID P2 license. A user risk policy that blocks instead of remediating is not counted. Which resources an application filter matches is not read. Whether external users are protected by risk policies in their home tenant. The settings of the session policies in Defender for Cloud Apps cannot be read. User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them.

## How to fix

The result says which part is missing. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Policies** and create separate policies. Never combine user risk and sign-in risk in one policy.

**1. High user risk**

1. **Users:** include **All users**, exclude your emergency accounts and **Guest or external users**.
2. **Target resources:** **All resources**.
3. **Conditions** > **User risk**: **High**. Set no other condition.
4. **Grant:** **Require risk remediation**.

**2. Medium and high sign-in risk**

1. The same users and resources.
2. **Conditions** > **Sign-in risk**: **High** and **Medium**. Set no other condition.
3. **Grant:** **Require multifactor authentication** or an authentication strength.
4. **Session** > **Sign-in frequency**: **Every time**.

Users need a registered MFA method before this works; without one they are blocked. Start with **Report-only**, look at the policy impact, then set the policy to **On**. A policy in Report-only does not count.

**A policy exists but the part still fails:**

- **It leaves resources out:** remove the app exclusion, or add a policy that asks the same for that app.
- **It leaves users out:** include them, or remove the exclusion. A custom role, or a role on an administrative unit, does not bring anyone under a policy: include those users or a group instead.
- **It is named as not counted:** remove the condition behind its name. With a location, platform or client app condition, risky sign-ins elsewhere are not stopped.
- **It offers another control as an alternative (OR):** make MFA or risk remediation required.
- **It combines user risk and sign-in risk:** make two policies as above, and turn the combined one off after that.

**A user is blocked and also has to remediate:** the block wins, so the user can never solve the risk alone. Take the user out of one of the two policies.

If the result says that no emergency accounts are configured, set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`, so the check knows which accounts may be left out.

See [Configure risk policies](https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-configure-risk-policies).

<!--- Results --->
%TestResult%
