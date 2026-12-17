Lists the applications excluded from a CA policy, by name and not just their appId. Every exclusion is a deliberate gap in the policy and should be confirmed as such. Factor in service dependencies: cloud apps rely on each other, so a policy on one app carries through to another. Anyone using Microsoft Teams also falls under the policy on SharePoint Online and Exchange Online, because Teams calls those resources. That is not visible from the policy configuration itself and is a known source of surprises with app-targeted policies. The ownership check per excluded app runs via Foundation-14.

**How to read the result**
- **Passed:** No CA policy excludes an application other than Office365, or no exclusion is a gap. An exclusion is not a gap when the policy blocks every app except the ones it allows, when another policy that is on asks the same for that app and the same users, when the policy only sets session controls, when it is not on, or when you accepted the app.
- **Failed:** A policy that is on excludes an application and no other policy asks the same for it, so sign-ins to that app skip the requirement. The MFA baseline (all users, all apps) always fails with an excluded app: CIS Microsoft 365 Foundations Benchmark 5.2.2.2 asks for MFA for all users without app exclusions. To accept an exclusion in another policy, add `MP.CA.Inv.Foundation-12|<app id or name>=yyyy-MM-dd` to `CAInventory.AcceptedFindings`; it is valid for 365 days.
- The table names each excluded application and the policy that excludes it; an application that is not present in your tenant is shown by its appId. The column Judgement says why an exclusion is or is not a gap.
- **Skipped:** Data cannot be read.

**Needs:** Graph `identity/conditionalAccess/policies` and `servicePrincipals` filtered by appId (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Office365 exclusions are not examined; another policy counts as cover only when it has no narrowing condition and no exclusion that the first policy does not have. Cover by several policies together is not recognized.

<!--- Results --->
%TestResult%
