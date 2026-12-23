A CA exclusion does not automatically stop a registration campaign (proof-up). This check looks at whether the emergency account falls within the campaign's targeting, since that can still render emergency access unusable. An emergency account must use another method than your normal administrators and not depend on an employee's phone (Microsoft Learn, Manage emergency access accounts), so the campaign must not ask it to register. An account that is only excluded through a nested group is not counted as excluded: Microsoft Learn does not say whether nested members are honored.

**How to read the result**
- **Passed:** the registration campaign is disabled, or every configured emergency account is directly excluded or outside the campaign targeting.
- **Failed:** an account is not directly excluded and is targeted directly or through a nested group (state `default` counts as all users only without include targets, as in Auth-09; with include targets those targets decide).
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when the campaign state or targeting is unknown or missing, or a Graph read fails.

**Needs:** Graph (`users/{id}`, `policies/authenticationMethodsPolicy` (beta), `groups/{id}/members` and `groups/{id}/transitiveMembers` for targeted groups). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

**Not proven:** a Passed result does not approve any other registration flow. Whether the campaign actually blocks proof-up depends on the method and flow, so a Failed result means the account can be asked, not that it was asked. State `default` means Microsoft-managed: without include targets Microsoft decides whom the campaign targets, and this check treats every user as in scope; with include targets only those targets count. Nested group membership in a campaign exclusion is not documented as honored, so only a direct exclusion counts.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Authentication methods** > **Registration campaign** and select **Edit**.
2. Under the excluded users and groups, add each emergency account as a user, or a group that has them as direct members. A nested member may not be excluded.

**No emergency accounts configured:** set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. The pack never guesses which accounts these are.

See [Run a registration campaign](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-registration-campaign).

<!--- Results --->
%TestResult%
