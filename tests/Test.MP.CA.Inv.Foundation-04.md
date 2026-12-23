Measures per user whether legacy per-user MFA is still on (Enabled/Enforced) via the beta property perUserMfaState. Microsoft no longer recommends per-user MFA and advises moving to MFA enforced through Conditional Access, so this should be off before Conditional Access takes over MFA enforcement. The accounts still set to it are named in the finding. If it cannot be measured, the result is Skipped and you can look in the portal.

**Review question:** Can the legacy per-user MFA policy be turned off?

**How to read the result**
- **Passed:** Every enabled member account was assessed and none has per-user MFA `enabled` or `enforced`.
- **Skipped:** No users or no enabled members are returned. Also when no enabled member has legacy per-user MFA, but some accounts could not be assessed. Also when the user list cannot be read.
- **Failed:** At least one enabled member has per-user MFA `enabled` or `enforced`.

**Needs:** Graph `users`, and beta `users/{id}/authentication/requirements` per enabled member (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Passed says only that no legacy per-user MFA was found among the enabled members.

## How to fix

**Accounts still use per-user MFA:**

1. First make sure that an enabled policy asks these users for MFA. `MP.CA.Inv.Foundation-09` shows that. If you turn per-user MFA off before that, they sign in without MFA.
2. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Users** and select **Per-user MFA**.
3. Select the users in the table and choose **Disable MFA**. Their registered methods stay.

**Some accounts could not be checked:** the table gives the cause. Fix it and run the test again.

See [Per-user Microsoft Entra multifactor authentication](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userstates).

<!--- Results --->
%TestResult%
