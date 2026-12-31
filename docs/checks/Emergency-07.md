# Emergency-07: Break-glass has a phishing-resistant method

Since MFA became mandatory for the admin portals, an emergency account must be able to sign in itself with a strong method. Microsoft recommends a passkey (FIDO2) or certificate-based authentication.

This check verifies per configured emergency account whether a phishing-resistant method is registered that the tenant allows it to use. It notes when accounts share the same methods. A Temporary Access Pass does not count.

**Review question:** Does this emergency account have a method that works during an outage?

**How to read the result**
- **Passed:** every configured emergency account has a phishing-resistant method that it can use. What counts is Microsoft's built-in Phishing-resistant MFA strength: a FIDO2 security key, a passkey in Authenticator, a passkey on Windows, a synced passkey, Windows Hello for Business, Platform Credential for macOS, and a certificate that the tenant treats as multifactor. The finding says when accounts rely on the same methods.
- **Investigate:** no emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when the registration report cannot be read, and no other account has a proven gap. Also when the report has values the pack does not know: the table names each account with the detected values, so a person can check which method it is. Or an account has only a certificate, and the tenant has rules that decide per certificate whether it is multifactor.
  Also when the built-in strength, the Authentication methods policy, the group members, a passkey profile or the FIDO2 keys of an account cannot be read and no other account has a proven gap. The table names the permission when Graph refuses a read. An account that the registration report does not list (a disabled account, or a new one) is also Investigate: the fix says to turn the account on, or to run the test again later.
- **Failed:** an account has no phishing-resistant method that it can use: only methods that are turned off, excluded, or not targeted, a key that the key restrictions do not allow, or only a certificate while the tenant treats certificates as single-factor.

The safest choice for an emergency account is its own FIDO2 security key, or a certificate when there is a PKI. A key tied to an employee's phone or laptop is less safe. Learn recommends device-bound passkeys for administrators. This is advice: it never changes the verdict.

**What counts**
A method counts only when it is turned on in the Authentication methods policy, the account is in its include targets and not in its exclude targets, the passkey profiles allow its passkey type, and the key restrictions allow the FIDO2 key (its AAGUID).

**Needs:** Graph `reports/authenticationMethods/userRegistrationDetails/{id}`, `policies/authenticationMethodsPolicy` (the Fido2 and X509Certificate settings with their targets, passkey profiles and key restrictions), `identity/conditionalAccess/authenticationStrength/policies` (the built-in Phishing-resistant MFA strength), group transitive members for the targets, and `users/{id}/authentication/fido2Methods` (v1.0, `UserAuthMethod-Passkey.Read.All`), read only when key restrictions apply to the account. Delegated use needs a role such as Global Reader. The shipped method map. Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

**Not proven:**
- registered capability and key restrictions only, not key custody or regular-admin method diversity.
- Without attestation an AAGUID is not guaranteed (Learn), so the check trusts the AAGUID that Graph returns, and a passkey without attestation still counts.
- The registration report does not say which key belongs to which kind of passkey: when the key restrictions allow one of several, the table names every registered kind of that type.
- Learn lists `methodsRegistered` values only as examples; the classification is Microsoft's.
- `passKeyDeviceBoundAuthenticatorHardware` is not documented by Learn.
- Learn does not describe nested groups for method targets; the pack counts nested members.
- Learn does not say that Platform Credential for macOS depends on the Passkey (FIDO2) method, so the check does not look at that dependency.
- A Temporary Access Pass is for bootstrapping only.
- Registration reports have latency and cannot show key-vendor diversity; compare emergency methods with the methods of regular admins by hand.
