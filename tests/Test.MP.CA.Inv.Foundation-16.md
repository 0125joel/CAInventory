Checks whether an enabled CA policy requires MFA (or an authentication strength) from all users for the Windows Azure Service Management API (appId 797f4846-ba00-4fd7-ba43-dac1f8f63013). That app covers the Azure portal, the Microsoft Entra admin center and Azure Resource Manager, and through Azure Resource Manager also Azure PowerShell and Azure CLI. Microsoft recommends MFA for every user who reaches Azure management, because these tools can change subscription-wide settings, services and billing. A policy on All resources without an exclusion for the app also counts. Microsoft Graph PowerShell is not covered by this app.

**How to read the result**
- **Passed:** At least one enabled policy includes All users, targets the Windows Azure Service Management API directly or through All resources without excluding it, and requires MFA or an authentication strength with no OR alternative that bypasses it.
- **Investigate:** The CA policies cannot be read.
- **Failed:** No policy meets the Passed condition. Report-only and disabled policies do not count.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Exclusions are not evaluated; emergency accounts are expected to be excluded, so excluded users do not fail the check. Other conditions (client apps, locations, devices) are not evaluated. Microsoft separately enforces MFA for Azure sign-ins (mandatory MFA, phase 1 for the portals, phase 2 for CLI, PowerShell and ARM write operations), which applies regardless of Conditional Access and ignores CA exclusions. A passing result here therefore shows the tenant's own policy, not whether MFA is enforced in practice; a failing result can still be covered by that enforcement. Azure Government uses a different application (Azure Government Cloud Management API) and is not checked.

<!--- Results --->
%TestResult%
