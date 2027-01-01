# Emergency-04: Break-glass outside the registration campaign

A CA exclusion does not automatically stop a registration campaign (proof-up). This check looks at whether the emergency account falls within the campaign's targeting, since that can still render emergency access unusable. An emergency account must use another method than your normal administrators and not depend on an employee's phone (Microsoft Learn, Manage emergency access accounts), so the campaign must not ask it to register. An account that is only excluded through a nested group is not counted as excluded: Microsoft Learn does not say whether nested members are honored.

**How to read the result**
- **Passed:** the registration campaign is disabled, or every configured emergency account is directly excluded or outside the campaign targeting.
- **Failed:** the campaign is on, and an account is in it, directly or through a direct member of a targeted group, without being excluded.
- **Investigate:** it is not known whether the campaign can ask an account. The account is in or out of the campaign only through a group inside a group, or the campaign is Microsoft-managed (state `default`) without include targets, so Microsoft decides whom it targets. Also when the campaign state or targeting is unknown or missing, or a Graph read fails.
- **Investigate:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn).

**Needs:** Graph (`users/{id}`, `policies/authenticationMethodsPolicy` (beta), `groups/{id}/members` and `groups/{id}/transitiveMembers` for targeted groups). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

**Not proven:** a Passed result does not approve any other registration flow. Whether the campaign actually blocks proof-up depends on the method and flow, so a Failed result means the account can be asked, not that it was asked. State `default` means Microsoft-managed; with include targets only those targets count. Microsoft Learn does not say whether a group inside a targeted or excluded group counts, so only a direct exclusion is Passed.
