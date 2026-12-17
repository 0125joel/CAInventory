Lists the applications excluded from a CA policy, by name and not just their appId. Every exclusion is a deliberate gap in the policy and should be confirmed as such. Factor in service dependencies: cloud apps rely on each other, so a policy on one app carries through to another. Anyone using Microsoft Teams also falls under the policy on SharePoint Online and Exchange Online, because Teams calls those resources. That is not visible from the policy configuration itself and is a known source of surprises with app-targeted policies. The ownership check per excluded app runs via Foundation-14.

**Review question:** Is this app exclusion still deliberate and justified?

**How to read the result**
- **Passed:** No CA policy excludes an application other than Office365.
- The table names each excluded application and the policy that excludes it; an application that is not present in your tenant is shown by its appId.
- **Investigate:** At least one such exclusion exists and needs review.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/policies` and `servicePrincipals` filtered by appId (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Office365 exclusions are not examined; app exclusion presence is not automatically a failure.

<!--- Results --->
%TestResult%
