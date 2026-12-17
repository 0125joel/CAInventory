Since MFA became mandatory for the admin portals, an emergency account is no longer an account you exempt from verification: it must be able to sign in itself with a strong method. Microsoft recommends a passkey (FIDO2) or certificate-based authentication. This check verifies per confirmed emergency account whether such a method is registered, and flags it when both accounts share the same method. A Temporary Access Pass does not count.

**Review question:** Does this emergency account have a method that works during an outage?

**How to read the result**
- **Passed:** every configured emergency account has a registered method with catalog weight 5 and `mfaStrength` true, and no two accounts have an identical strong-method set.
- **Investigate:** an account has only an ambiguous method (for example certificate MFA), or accounts share the same strong-method set.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** an account has neither a catalog-mapped phishing-resistant MFA method nor an ambiguous one.

**Needs:** Graph (`users/{id}`, `reports/authenticationMethods/userRegistrationDetails/{id}`) and the shipped method-strength map. Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

**Not proven:** registered capability only, not key custody or regular-admin method diversity. A Temporary Access Pass is for bootstrapping only and single-factor certificates do not qualify. Registration reports have latency and cannot show key-vendor diversity; compare emergency methods with the methods of regular admins by hand.

<!--- Results --->
%TestResult%
