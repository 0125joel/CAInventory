# Emergency-01: Number of break-glass accounts

Checks whether there are at least two emergency access accounts. They prevent a lockout when a Conditional Access migration goes wrong.

Microsoft recommends two cloud-only accounts, each with a phishing-resistant method that differs from what regular admins use. A passkey (FIDO2) is recommended, certificate-based authentication is the alternative if you have a PKI. Emergency accounts are not exempt from mandatory MFA; Emergency-07 checks their method.

**What counts**
- Only accounts you name in `CAInventory.EmergencyAccountUpn` or `CAInventory.EmergencyAccountId` get a hard verdict. Names are never pattern-matched.
- A cloud-only admin is at most a candidate, never counted as break-glass.
- CIS Microsoft 365 Foundations 1.1.2 also asks for two accounts. The check does not map to it, because Maester's CIS list does not contain 1.1.2.

**How to read the result**
- **Passed:** at least two distinct configured emergency accounts resolve to users. Other cloud-only permanent or expiring Global Administrators are listed, so you can add one that is missing from the settings.
- **Investigate:** a configured account cannot be read. Also when no emergency account is configured and two or more enabled, cloud-only users hold a permanent Global Administrator assignment: the table names them, and the result stays Investigate until you name the accounts. When the roles cannot be read in that case, the result says so as well.
- **Failed:** fewer than two distinct accounts are configured, or a configured account does not exist in this tenant. The table names that account; the other checks go on with the accounts that do exist. Also Failed when none is configured and fewer than two enabled, cloud-only users hold a permanent Global Administrator assignment, because then there cannot be two.

A user who holds the role through a group counts too, also in the list of other Global Administrators. With PIM that membership can be temporary, and the text then says "directly or through a group". Without a configured account the result is **Investigate** when such a group cannot be read and fewer than two users are left. With configured accounts their number decides: when the other Global Administrators cannot be read, the result says so and stays the same.

**Needs:** Graph (`users`, `users/{id}`, directory role definitions and role assignment schedule instances, `groups/{id}/transitiveMembers` for a group that holds the role). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`. In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules.

**Not proven:** the count does not establish the readiness of the accounts. Names and permanent Global Administrator membership do not confirm that an account is an emergency account; other cloud-only Global Administrators are candidates only and are never counted.

The finding lists the configured accounts and any such candidates in a table. A missing account is named in the table.
