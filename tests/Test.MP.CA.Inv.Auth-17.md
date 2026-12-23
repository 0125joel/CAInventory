Checks whether the lockout threshold is at most 10 attempts and the lockout duration at least 60 seconds, Microsoft's smart lockout defaults in the public cloud (US Government tenants default to 3 attempts). These are Microsoft's defaults, not a Microsoft recommendation: Microsoft documents them as defaults and lets you tune them, so this check uses the defaults as its bar. If the tenant setting itself is missing, Microsoft default values apply (which happen to meet these thresholds); so the result is Passed, and says that the defaults apply.

**Review question:** Does this smart lockout setting match your risk?

**How to read the result**
- **Passed:** Lockout threshold is at most 10 attempts and duration is at least 60 seconds, or no explicit Password Rule Settings exist (Microsoft defaults of 10 attempts and 60 seconds apply).
- **Failed:** The threshold is above 10 or the duration is below 60 seconds.
- **Skipped:** The setting lacks exactly one threshold and one duration. Also when the policies could not be read.

**Needs:** Graph beta `settings` (Password Rule Settings template); optional setting `CAInventory.TenantId`.

**Not proven:** Only the stated criterion is checked (at most 10 attempts, at least 60 seconds). That criterion is Microsoft's default, not a Microsoft recommendation, so Passed does not mean the values fit your risk. Without saved settings, the Microsoft defaults (10 attempts, 60 seconds) apply and meet it.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Authentication methods** > **Password protection**.
2. Set **Lockout threshold** to 10 or fewer.
3. Set **Lockout duration in seconds** to 60 or more.

If your accounts also sign in to Active Directory, keep the threshold in Entra lower than the one there, and the duration longer. The cloud then stops an attack before the on-premises account is locked.

See [Smart lockout](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-password-smart-lockout).

<!--- Results --->
%TestResult%
