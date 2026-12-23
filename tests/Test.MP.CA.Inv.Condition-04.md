Checks whether enabled CA policies enforce Token Protection (sessionControls.secureSignInSession) for Exchange Online, SharePoint Online and Teams. Microsoft's own deployment guide recommends this for those three apps, starting with a small pilot group on Windows devices that are registered or joined to Entra ID (learn.microsoft.com/entra/identity/conditional-access/deployment-guide-token-protection-windows, verified 12-09-2026); limits the impact of token theft on critical resources. Microsoft's Zero Trust Assessment (test 21941) and CIS Microsoft 365 Foundations Benchmark v7.0.0 (5.2.2.16) ask for it too. The check reads the policies from v1.0 and only falls back to beta when no v1.0 policy carries the field.

**How to read the result**
- **Passed:** enabled policies with token protection (`secureSignInSession`) turned on cover all three apps: Exchange Online (`00000002-0000-0ff1-ce00-000000000000`), SharePoint Online (`00000003-0000-0ff1-ce00-000000000000`) and Microsoft Teams Services (`cc15fd57-2c6c-4117-a88c-83b1d56b4bbe`). A policy covers an app when it includes the app, `All` or `Office365` (the suite holds all three apps) and excludes neither the app nor `Office365`. Excluding `Office365` also excludes the three apps. The three apps may be spread over several enabled policies. A policy counts only when it applies to somebody (see below) and no location, risk, authentication flow or agent condition limits it. Device platforms, client apps and a device filter are allowed, because Microsoft's deployment guide uses them. The table has a column 'Token protection for' with the apps each policy covers.
- **Failed:** no enabled policy has token protection turned on. This includes the case where the field is missing and the case where there are no policies at all. Also Failed when token protection is on but not for all three apps; the summary names the apps that no enabled policy covers.
- **Skipped:** Data cannot be read. Also when policies exist in v1.0, but the second read for token protection (beta) returned none.

**Needs:** Graph `identity/conditionalAccess/policies` (always read from beta: the v1.0 list leaves out policies that use beta-only settings); `CAInventory.TenantId` (optional, checked against the connected tenant).

**A policy that applies to nobody** does not count: everything it includes is None, a custom or deleted role, or a user, group, role or guest type that it also excludes (Microsoft Learn: None selects no users, and an exclusion overrides an inclusion). Whether a group in the policy is empty is not judged here.

**Accounts of agents:** a policy for users never applies to the user account of an agent, and the other way round (Microsoft Learn). A policy that targets only accounts of agents protects no person, so it does not count here.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When something that decides the result cannot be read or was not returned (a role definition, the user conditions of the policy, or which accounts belong to agents), the check is Skipped.

**Not proven:** which users the policies target is not judged: Microsoft advises to start with a pilot group, so user coverage is not judged. Whether the devices and clients support token protection is not checked, and neither are the platforms, client apps and devices a policy limits itself to.

## How to fix

Start small: apps that do not support token protection are blocked.

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Policies** and create a policy:
   - **Users:** a pilot group.
   - **Target resources** > **Select resources**: **Office 365 Exchange Online**, **Office 365 SharePoint Online** and **Microsoft Teams Services**.
   - **Conditions** > **Device platforms**: **Windows**.
   - **Conditions** > **Client apps**: only **Mobile apps and desktop clients**. If you leave browsers in, sign-ins in the browser can be blocked.
   - **Session:** **Require token protection for sign-in sessions**.
2. Start with **Report-only** and look in the sign-in logs for sign-ins that would be blocked.
3. Set the policy to **On**, and add more people step by step.

**The policy has another condition:** it protects only the sign-ins that meet it, such as those with a high risk. Remove that condition, or make a separate policy without it.

**The policy is off or in Report-only:** it does not count. Set it to **On** after testing.

**The policy applies to nobody:** it includes nobody, or only custom or deleted roles, or only what it also excludes. Include users or a group, and check the exclusions.

**One app is missing:** add it to the policy. The table shows which apps each policy covers.

See [Deploy token protection on Windows](https://learn.microsoft.com/en-us/entra/identity/conditional-access/deployment-guide-token-protection-windows).

<!--- Results --->
%TestResult%
