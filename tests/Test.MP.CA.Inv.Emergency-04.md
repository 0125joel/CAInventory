A CA exclusion does not automatically stop a registration campaign (proof-up). This check looks at whether the emergency account falls within the campaign's targeting, since that can still render emergency access unusable. An account that is only excluded through a nested group is Review required: Microsoft Learn does not say whether nested members are honored.

**Review question:** Can the emergency account be reached by the registration campaign?

**How to read the result**
- **Passed:** the registration campaign is disabled, or every configured emergency account is directly excluded or outside the campaign targeting.
- **Investigate:** an account is not directly excluded and is targeted directly or through a nested group (state `default` counts as all users only without include targets, as in Auth-09; with include targets those targets decide).
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph (`users/{id}`, `policies/authenticationMethodsPolicy` (beta), `groups/{id}/members` and `groups/{id}/transitiveMembers` for targeted groups). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

**Not proven:** a Passed result does not approve any other registration flow. Whether the campaign actually blocks proof-up depends on the method and flow, so an Investigate result is not a proven gap. State `default` means Microsoft-managed: without include targets Microsoft decides whom the campaign targets, and this check treats every user as in scope; with include targets only those targets count. Nested group membership in a campaign exclusion is not documented as honored, so only a direct exclusion counts.

<!--- Results --->
%TestResult%
