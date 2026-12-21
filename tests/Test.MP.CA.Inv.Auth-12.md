Counts administrators who have no phishing-resistant method that they can use, and users who are MFA-capable but not registered. An MFA-capable but unregistered user gets stuck once CA enforcement kicks in; an administrator without a strong method is elevated risk.

**Review question:** Which of these users do we help before the wave opens?

**How to read the result**
- **Passed:** No administrator lacks a phishing-resistant method, and every administrator has a registration row. Users who are reported as MFA-capable but not registered are listed.
- **Failed:** One or more administrators have no phishing-resistant method that they can use. This includes guest administrators: a guest without a phishing-resistant method in this tenant is Failed (decision of 2026-12-19). A registered method that is turned off, excluded, not targeted, or not allowed by the key restrictions is named in the table as the reason; a certificate that the tenant treats as single-factor is named too.
- **Skipped:** No report rows remain after synchronization-account filtering. Also when an administrator has no row in the registration report, so a phishing-resistant method could not be checked; the result names that administrator. Also when an administrator's phishing-resistant methods cannot be read (the strength, the methods policy, group members or the FIDO2 keys), and no administrator has a proven gap.
- **Investigate:** an administrator has a method value this pack does not know, or only a certificate whose tenant rules decide per certificate. The result names the account and the values.

**Needs:** Graph `reports/authenticationMethods/userRegistrationDetails`, `roleManagement/directory` role definitions and assignment and eligibility schedule instances, `groups/{id}/transitiveMembers`, `identity/conditionalAccess/authenticationStrength/policies` (the built-in Phishing-resistant MFA strength), `policies/authenticationMethodsPolicy` (the Passkey (FIDO2) and certificate settings with their targets, passkey profiles and key restrictions), and `users/{id}/authentication/fido2Methods` (v1.0, `UserAuthMethod-Passkey.Read.All`), read only for administrators whose passkey is subject to key restrictions. Delegated use needs a role such as Global Reader; optional setting `CAInventory.TenantId`.

**Not proven:** Report latency applies. Without attestation an AAGUID is not guaranteed (Learn), so the check trusts the AAGUID that Graph returns. Learn does not describe nested groups for method targets; the pack counts nested members. A guest administrator's methods in its home tenant are not read.

<!--- Results --->
%TestResult%
