SSPR is only partly readable via Graph: the enablement status, target audience, and password writeback remain largely portal-dependent. This check flags that a human needs to confirm this. SSPR and MFA registration share methods; a combined registration avoids double nudges.

**Review question:** Is self-service password reset set up as intended?

**How to read the result**
- **Passed:** `CAInventory.ManualConfirmations` contains `MP.CA.Inv.Auth-15=yyyy-MM-dd` with a date in the last 365 days. The pack records the review; it does not verify the content.
- **Investigate:** No valid confirmation is recorded, so a manual check is needed. The result lists what to confirm.

**Needs:** No Graph, ARM or Log Analytics read. Optional Maester setting `CAInventory.ManualConfirmations`.

**Not proven:** Graph does not establish enablement, targeting and password writeback.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Password reset**.
2. Check these points:
   - **Properties:** who may reset their own password.
   - **Authentication methods:** how many methods are needed. One weak method is an easy way in.
   - **On-premises integration:** password writeback, if your accounts come from Active Directory.
   - **Notifications:** people get a message when their password is reset.
3. When it is as intended, record it in `CAInventory.ManualConfirmations`: `MP.CA.Inv.Auth-15=yyyy-MM-dd`, with the date of the check. It is valid for 365 days.

`MP.CA.Inv.Auth-20` checks the separate setting for administrators.

See [Enable self-service password reset](https://learn.microsoft.com/en-us/entra/identity/authentication/tutorial-enable-sspr).

<!--- Results --->
%TestResult%
