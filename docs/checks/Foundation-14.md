# Foundation-14: Every app excluded from CA has an owner

Resolves every application excluded via Conditional Access to its service principal and counts the owners. Zero owners means nobody is accountable for why this app falls outside the policy. Follows on from Foundation-12, which only flags the presence of an exclusion.

**How to read the result**
- Only policies that are on or in report-only count. A policy that is off leaves nothing out.
- **Passed:** Every app excluded by a CA policy resolves to one service principal, and each locally owned one has at least one owner. No app excluded at all is Skipped, not Passed (V9, 26 December 2026). Only an app id is looked up: keywords such as Office365 or MicrosoftAdminPortals are Microsoft's own and are left out. The result names such a group when a policy excludes it. An excluded app that does not exist in this tenant is named, not checked: nobody can sign in to it here.
- **Skipped:** No single app that exists in this tenant is excluded, or every excluded app is managed by another tenant: there is nothing to judge, because no owner in this tenant can be checked. Also when an application filter leaves apps out, or a policy excludes all agent resources, and no other app has a proven gap: a policy does not say which apps those are. Also when the tenant does not return exactly one organization, an excluded app does not resolve uniquely, or data cannot be read, and no other app has a proven gap.
- **Failed:** A locally owned excluded app has no service-principal owner.

**Needs:** Graph `identity/conditionalAccess/policies`, `organization`, `servicePrincipals` filtered by appId, `servicePrincipals/{id}/owners` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Foreign-owned apps are not applicable to local ownership and are not checked.
