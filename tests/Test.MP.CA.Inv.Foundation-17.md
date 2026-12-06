Checks whether an enabled CA policy requires MFA (or an authentication strength) for the Microsoft Admin Portals app group, for every one of the 14 admin roles Microsoft names. The group covers the Exchange admin center, the Azure portal (and with it the Entra and Intune admin centers), the Microsoft 365 admin center (Office 365 Portal) and the Microsoft 365 Security and Compliance Center. This is the setting of the Microsoft-managed policy "Multifactor authentication for admins accessing Microsoft Admin portals" and of the matching policy template. Microsoft creates that policy in report-only and turns it on itself no earlier than 30 days later unless you set it to Off; until then it protects nothing, so report-only does not count here.

**How to read the result**
- **Passed:** Each of the 14 admin roles Microsoft names (config/admin-roles.json) is covered, through All users or the role, by an enabled policy that targets Microsoft Admin Portals directly or through All resources without excluding it, and requires MFA or an authentication strength with no OR alternative that bypasses it. The roles may be spread over several policies.
- **Investigate:** The CA policies cannot be read.
- **Failed:** At least one of the 14 roles is not covered; the summary names them. Report-only and disabled policies, including a Microsoft-managed policy that is not yet on, do not count.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CAInvGraph); the admin-roles config list. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Custom roles and administrative-unit scoped assignments are not covered by Conditional Access and are not evaluated. Group-based admin targeting is not resolved. Exclusions are not evaluated; emergency accounts are expected to be excluded and do not fail the check. Other conditions (client apps, locations, devices) are not evaluated. Microsoft also enforces MFA on the Azure portal, Entra admin center, Intune admin center and Microsoft 365 admin center regardless of Conditional Access (mandatory MFA); that enforcement is separate from this policy and ignores CA exclusions. The group does not cover the backend services the portals call.

<!--- Results --->
%TestResult%
