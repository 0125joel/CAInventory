Checks whether administrators are blocked from using self-service password reset (SSPR), through the tenant authorization policy setting `allowedToUseSSPR`. Microsoft Zero Trust Assessment test 21842 asks for the same setting.

**How to read the result**
- **Passed:** `allowedToUseSSPR` is `false`. Administrators cannot reset their own password through SSPR.
- **Failed:** `allowedToUseSSPR` is `true`. Administrators can reset their password through SSPR, outside the controlled process for privileged accounts.
- **Investigate:** The authorization policy cannot be read, or the setting is missing from it. The result shows what was not returned.

**Needs:** Graph `policies/authorizationPolicy` (Read-CAInvGraph, v1.0). This is the same read as Identity-16. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** This is the administrator setting only. It does not show whether SSPR is on for users (that is Auth-15), nor whether administrators are excluded from the user SSPR policy. Microsoft Learn says that exclusion is needed when the administrator setting is off, and this check does not test it.

<!--- Results --->
%TestResult%
