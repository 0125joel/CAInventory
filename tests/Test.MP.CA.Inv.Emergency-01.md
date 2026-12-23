Checks whether there are at least two emergency access accounts. Those prevent you from locking yourself out if a CA migration goes wrong. Microsoft recommends two, cloud-only, each with a phishing-resistant method that differs from what regular admins use: a passkey (FIDO2) is the recommended choice, certificate-based authentication the alternative if a PKI is already in place. An emergency account is therefore not exempt from verification; it must be able to sign in itself once mandatory MFA enforcement applies (Emergency-07 checks that registration itself). Note: break-glass cannot be reliably auto-detected, so only accounts you explicitly name (via the settings `CAInventory.EmergencyAccountUpn` or `CAInventory.EmergencyAccountId`) get a hard verdict; names are never pattern-matched. A cloud-only admin is shown at most as a candidate, not labeled as break-glass.

CIS Microsoft 365 Foundations Benchmark 1.1.2 asks for two emergency access accounts as well. The check does not map to it, because Maester's CIS list does not contain 1.1.2.

**How to read the result**
- **Passed:** at least two distinct configured emergency accounts resolve to users. Other cloud-only permanent or expiring Global Administrators are listed, so you can add one that is missing from the settings.
- **Skipped:** no emergency account is configured and two or more enabled, cloud-only users hold a permanent Global Administrator assignment; the result names them and what to set. Also when a Graph read fails.
- **Failed:** fewer than two distinct accounts are configured, or a configured account does not exist in this tenant. The result names that account; the other checks go on with the accounts that do exist. Also Failed when none is configured and fewer than two enabled, cloud-only users hold a permanent Global Administrator assignment, because then there cannot be two.

**Needs:** Graph (`users`, `users/{id}`, directory role definitions and role assignment schedule instances). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`. In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules.

**Not proven:** the count does not establish the readiness of the accounts. Names and permanent Global Administrator membership do not confirm that an account is an emergency account; other cloud-only Global Administrators are candidates only and are never counted.

The result lists the configured accounts and any such candidates in a table.

## How to fix

**Fewer than two accounts:**

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Users** and create the account on your .onmicrosoft.com domain. Do not synchronize it from Active Directory.
2. Assign Global Administrator permanently, not eligible in PIM.
3. Register a security key (FIDO2) for it, and keep the key in a safe place that does not depend on one person.
4. Exclude the account from the policies that can block it.
5. Set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`, so that all checks know the account.

**An account does not exist:** correct the id or user principal name in the settings. If someone deleted the account, restore it within 30 days or create a new one.

**The accounts exist but are not configured:** only step 5 is needed.

See [Manage emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access).

<!--- Results --->
%TestResult%
