# Auth-20: Administrators cannot use self-service password reset

Checks whether administrators are blocked from using self-service password reset (SSPR), through the setting `allowedToUseSSPR` on the tenant authorization policy. Zero Trust Assessment test 21842 asks for the same setting.

By default administrators can use SSPR. Microsoft then asks for two reset methods, such as a phone number, an email address or an authenticator app. Your own SSPR settings for users and your Authentication methods policy do not change that. Whoever controls those methods can set a new password for an administrator, without anyone in your organization looking at the request.

**How to read the result**
- **Passed:** `allowedToUseSSPR` is `false`. Administrators cannot reset their own password with SSPR.
- **Failed:** `allowedToUseSSPR` is `true`. Administrators can reset their own password with SSPR.
- **Investigate:** The authorization policy cannot be read, is not returned, or does not return the setting. The finding says what was not returned.

**Needs:** Graph `policies/authorizationPolicy` (v1.0, permission `Policy.Read.All`). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** This is the setting for administrators only. Whether SSPR is on for users is checked by `MP.CA.Inv.Auth-15`. Whether administrators are left out of the SSPR settings for users is not checked; the fix on a Failed result names that step.
