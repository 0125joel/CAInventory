# Auth-17: Smart lockout configuration

Checks whether the lockout threshold is at most 10 attempts and the lockout duration at least 60 seconds, Microsoft's smart lockout defaults in the public cloud (US Government tenants default to 3 attempts). These are Microsoft's defaults, not a Microsoft recommendation: Microsoft documents them as defaults and lets you tune them, so this check uses the defaults as its bar. If the tenant setting itself is missing, Microsoft default values apply (which happen to meet these thresholds); so the result is Passed, and says that the defaults apply.

**Review question:** Does this smart lockout setting match your risk?

**How to read the result**
- **Passed:** Lockout threshold is at most 10 attempts and duration is at least 60 seconds, or no explicit Password Rule Settings exist (Microsoft defaults of 10 attempts and 60 seconds apply).
- **Failed:** The threshold is above 10 or the duration is below 60 seconds.
- **Skipped:** The setting lacks exactly one threshold and one duration. Also when the settings could not be read.

**Needs:** Graph beta `settings` (Password Rule Settings template, permission `GroupSettings.Read.All` or `Directory.Read.All`); optional setting `CAInventory.TenantId`.

**Not proven:** Only the stated criterion is checked (at most 10 attempts, at least 60 seconds). That criterion is Microsoft's default, not a Microsoft recommendation, so Passed does not mean the values fit your risk. Without saved settings, the Microsoft defaults (10 attempts, 60 seconds) apply and meet it.
