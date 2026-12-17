Checks whether there are at least two emergency access accounts. Those prevent you from locking yourself out if a CA migration goes wrong. Microsoft recommends two, cloud-only, each with a phishing-resistant method that differs from what regular admins use: a passkey (FIDO2) is the recommended choice, certificate-based authentication the alternative if a PKI is already in place. An emergency account is therefore not exempt from verification; it must be able to sign in itself once mandatory MFA enforcement applies (Emergency-07 checks that registration itself). Note: break-glass cannot be reliably auto-detected, so only accounts you explicitly name (via the settings `CAInventory.EmergencyAccountUpn` or `CAInventory.EmergencyAccountId`) get a hard verdict; names are never pattern-matched. A cloud-only admin is shown at most as a candidate, not labeled as break-glass.

CIS Microsoft 365 Foundations Benchmark 1.1.2 asks for two emergency access accounts as well. The check does not map to it, because Maester's CIS list does not contain 1.1.2.

**Review question:** Are these all the emergency accounts, or is one missing?

**How to read the result**
- **Passed:** at least two distinct configured emergency accounts resolve to users, and no other cloud-only permanent or expiring Global Administrator accounts are found.
- **Investigate:** no emergency account is configured (the result then names the users who hold a permanent Global Administrator assignment, and what to set); or other cloud-only permanent or expiring Global Administrator accounts need confirmation.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** fewer than two distinct accounts are configured, or a configured account does not exist in this tenant. The result names that account; the other checks go on with the accounts that do exist.

**Needs:** Graph (`users`, `users/{id}`, directory role definitions and role assignment schedule instances). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

**Not proven:** the count does not establish the readiness of the accounts. Names and permanent Global Administrator membership do not confirm that an account is an emergency account; other cloud-only Global Administrators are candidates only and are never counted.

The result lists the configured accounts and any such candidates in a table.

<!--- Results --->
%TestResult%
