Resolves every application excluded via Conditional Access to its service principal and counts the owners. Zero owners means nobody is accountable for why this app falls outside the policy. Follows on from Foundation-12, which only flags the presence of an exclusion.

**How to read the result**
- **Passed:** Every app excluded by a CA policy (except Office365) resolves to one service principal, and each locally owned one has at least one owner. Also Passed when no app is excluded.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** A locally owned excluded app has no service-principal owner.

**Needs:** Graph `identity/conditionalAccess/policies`, `organization`, `servicePrincipals` filtered by appId, `servicePrincipals/{id}/owners` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Foreign-owned apps are not applicable to local ownership and are not checked.

<!--- Results --->
%TestResult%
