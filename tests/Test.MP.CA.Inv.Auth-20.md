Checks whether administrators are blocked from using self-service password reset (SSPR), through the setting `allowedToUseSSPR` on the tenant authorization policy. Zero Trust Assessment test 21842 asks for the same setting.

By default administrators can use SSPR. Microsoft then asks for two reset methods, such as a phone number, an email address or an authenticator app. Your own SSPR settings for users and your Authentication methods policy do not change that. Whoever controls those methods can set a new password for an administrator, without anyone in your organization looking at the request.

**How to read the result**
- **Passed:** `allowedToUseSSPR` is `false`. Administrators cannot reset their own password with SSPR.
- **Failed:** `allowedToUseSSPR` is `true`. Administrators can reset their own password with SSPR.
- **Skipped:** The authorization policy cannot be read, or the setting is missing from it. The result says what was not returned.

**Needs:** Graph `policies/authorizationPolicy` (v1.0, permission `Policy.Read.All`). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** This is the setting for administrators only. Whether SSPR is on for users is checked by `MP.CA.Inv.Auth-15`. Whether administrators are left out of the SSPR settings for users is not checked; see How to fix.

## How to fix

1. Agree first how an administrator who forgot the password gets a new one: another administrator with a role that can reset it, and an emergency account as the last way in.
2. The setting is changed with PowerShell or Microsoft Graph:

   ```powershell
   Connect-MgGraph -Scopes Policy.ReadWrite.Authorization
   Update-MgPolicyAuthorizationPolicy -AllowedToUseSspr:$false
   ```

3. Exclude administrators from the SSPR settings for users. Otherwise they are still asked to register, and then see that they cannot register any method.

The change can take up to 60 minutes. See [Administrator reset policy differences](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sspr-policy#administrator-reset-policy-differences).

<!--- Results --->
%TestResult%
