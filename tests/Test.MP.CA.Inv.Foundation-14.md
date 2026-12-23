Resolves every application excluded via Conditional Access to its service principal and counts the owners. Zero owners means nobody is accountable for why this app falls outside the policy. Follows on from Foundation-12, which only flags the presence of an exclusion.

**How to read the result**
- **Passed:** Every app excluded by a CA policy resolves to one service principal, and each locally owned one has at least one owner. Also Passed when no app is excluded. Only an app id is looked up: keywords such as Office365 or MicrosoftAdminPortals are Microsoft's own and are left out. An excluded app that does not exist in this tenant is named, not checked: nobody can sign in to it here.
- **Skipped:** The tenant does not return exactly one organization, an excluded app does not resolve uniquely, or data cannot be read, and no other app has a proven gap.
- **Failed:** A locally owned excluded app has no service-principal owner.

**Needs:** Graph `identity/conditionalAccess/policies`, `organization`, `servicePrincipals` filtered by appId, `servicePrincipals/{id}/owners` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Foreign-owned apps are not applicable to local ownership and are not checked.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Enterprise apps** > **All applications** and open the app in the table.
2. Select **Owners** > **Add** and choose someone who can decide whether the exclusion is still needed. Microsoft advises at least two owners where possible.
3. Ask that owner whether the exclusion is still needed. If not, remove it from the policy.

The check reads the owners of the enterprise app (the service principal), not those of the app registration.

See [Assign enterprise application owners](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/assign-app-owners).

<!--- Results --->
%TestResult%
