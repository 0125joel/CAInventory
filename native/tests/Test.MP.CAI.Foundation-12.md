Lists the applications excluded from a CA policy, by name and not just their appId. Every exclusion is a deliberate gap in the policy and should be confirmed as such. Factor in service dependencies: cloud apps rely on each other, so a policy on one app carries through to another. Anyone using Microsoft Teams also falls under the policy on SharePoint Online and Exchange Online, because Teams calls those resources. That is not visible from the policy configuration itself and is a known source of surprises with app-targeted policies. The ownership check per excluded app runs via Foundation-14.

**Review question:** Is this app exclusion still deliberate and justified?

<!--- Results --->
%TestResult%
