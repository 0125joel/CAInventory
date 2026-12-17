Since MFA became mandatory for the admin portals, an emergency account is no longer an account you exempt from verification: it must be able to sign in itself with a strong method. Microsoft recommends a passkey (FIDO2) or certificate-based authentication. This check verifies per confirmed emergency account whether such a method is registered, and flags it when both accounts share the same method. A Temporary Access Pass does not count.

**Review question:** Does this emergency account have a method that works during an outage?

**How to read the result**
- **Passed:** every configured emergency account has a phishing-resistant method. A certificate counts when the tenant treats every certificate as multifactor. The result says when accounts rely on the same methods.
- **Investigate:** an account has only a certificate, and the tenant has rules that decide per certificate whether it is multifactor.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when the method map or a registration report is unavailable, and no other account has a proven gap.
- **Failed:** an account has no phishing-resistant method, or only a certificate while the tenant treats certificates as single-factor.

**Needs:** Graph (`users/{id}`, `reports/authenticationMethods/userRegistrationDetails/{id}`, and `policies/authenticationMethodsPolicy` when an account has a certificate) and the shipped method-strength map. Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

**Not proven:** registered capability only, not key custody or regular-admin method diversity. A Temporary Access Pass is for bootstrapping only and single-factor certificates do not qualify. Registration reports have latency and cannot show key-vendor diversity; compare emergency methods with the methods of regular admins by hand.

<!--- Results --->
%TestResult%
