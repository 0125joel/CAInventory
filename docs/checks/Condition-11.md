# Condition-11: Legacy authentication drilldown (user/app/device type)

Inventory, not a control. Only when Condition-09 actually finds legacy usage: a breakdown of which users, apps, client apps and device systems use legacy authentication, so you know who needs to migrate first before you block legacy auth. It reads the same rows as Condition-09: the successful legacy sign-ins of the interactive log (`CAInventory.LookbackDays`) and of the non-interactive log (`CAInventory.ImpactLookbackDays`). It uses the same legacy client list as Condition-09. Days that no source proves to hold are named under **Not assessed**; they do not change the result. See [Sign-ins older than 30 days](../configuration.md#sign-ins-older-than-30-days).

**How to read the result**
- **Skipped (Inventory, not a control):** This is a breakdown only, and the verdict is Condition-09's. When successful legacy sign-ins are found, the table shows one row per user, app, client app, device system and log (Interactive or Non-interactive), with the sign-ins and the last time seen. The table shows the first 200 rows by sign-ins. The user and app counts in the finding cover all rows, and it names the window of each log.
- **Skipped (Inventory, not a control), without a breakdown:** No sign-ins were returned, or none were successful legacy-client sign-ins in either log. When the non-interactive log returned no sign-ins at all, the finding says so.
- **Investigate:** a setting is not valid. Also when the interactive sign-ins could not be read, or when they hold no legacy use and the non-interactive sign-ins could not be read.

**Needs:** Graph `auditLogs/signIns` (`AuditLog.Read.All`) for both logs; `CAInventory.LookbackDays` (default 90, 1 to 90) and `CAInventory.ImpactLookbackDays` (default 14, 1 to 30); `CAInventory.TenantId`. A workspace or Microsoft Defender is optional, for interactive sign-ins older than 30 days.

**Not proven:** complete log collection or retention; the breakdown only shows what the logs return, and the non-interactive log only what that log holds for the window.
