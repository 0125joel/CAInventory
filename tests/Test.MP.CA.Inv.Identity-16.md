Checks whether the guest role level is set to the most restricted level (Restricted Guest User) rather than broader access. Precheck: without guests in the tenant this does not apply, and this check is Skipped.

**How to read the result**
- **Passed:** The authorization policy uses the most restricted guest role identifier.
- **Failed:** Guests have the same access as members, or the guest role is Limited. CIS 5.1.6.2 also accepts Limited, but Microsoft's Zero Trust Assessment (test 21792) asks for Restricted, and Zero Trust comes first.
- **Skipped:** No guests are returned, or the guest role id is not recognized (the result shows the id). Also when the policy cannot be read.

**Needs:** Graph `users` and `policies/authorizationPolicy` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Only the guest role identifier is checked.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **External Identities** > **External collaboration settings**.
2. Under **Guest user access**, select **Guest user access is restricted to properties and memberships of their own directory objects (most restrictive)** and save.

Guests can then no longer look up other people, groups or group members. Tell the teams that work with guests, and test the apps that guests use to find people.

See [Configure external collaboration settings](https://learn.microsoft.com/en-us/entra/external-id/external-collaboration-settings-configure).

<!--- Results --->
%TestResult%
