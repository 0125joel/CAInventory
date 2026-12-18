Since MFA became mandatory for the admin portals, an emergency account is no longer an account you exempt from verification: it must be able to sign in itself with a strong method. Microsoft recommends a passkey (FIDO2) or certificate-based authentication. This check verifies per confirmed emergency account whether such a method is registered, and flags it when both accounts share the same method. A Temporary Access Pass does not count.

**Review question:** Does this emergency account have a method that works during an outage?

**How to read the result**
- **Passed:** every configured emergency account has a phishing-resistant method. A passkey, also a device-bound passkey in Windows Hello, counts only when the Passkey (FIDO2) method is turned on in the Authentication methods policy. A certificate counts when that method is turned on and the tenant treats every certificate as multifactor. Windows Hello for Business and Platform Credential for macOS are not governed by the passkey setting and always count. The result says when accounts rely on the same methods.
- **Investigate:** an account has only a certificate, the certificate method is turned on, and the tenant has rules that decide per certificate whether it is multifactor.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when the method map or a registration report is unavailable, or when the Authentication methods policy cannot be read or does not return the certificate or passkey setting that an account depends on, and no other account has a proven gap.
- **Failed:** an account has no phishing-resistant method, only methods that are turned off in the Authentication methods policy, or only a certificate while the tenant treats certificates as single-factor.

**Needs:** Graph (`users/{id}`, `reports/authenticationMethods/userRegistrationDetails/{id}`, and `policies/authenticationMethodsPolicy`) and the shipped method-strength map. Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

**Not proven:** registered capability only, not key custody or regular-admin method diversity. A Temporary Access Pass is for bootstrapping only and single-factor certificates do not qualify. Registration reports have latency and cannot show key-vendor diversity; compare emergency methods with the methods of regular admins by hand. Whether the account is in the include or exclude targets of the method is not checked.

<!--- Results --->
%TestResult%
