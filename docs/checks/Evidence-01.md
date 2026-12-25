# Evidence-01: Sign-in logs

Summarizes the sign-ins within the window: total, failed, and with CA applied. The sign-ins feed the method matrix and the legacy auth check. Not seeing something within the window is not proof of non-use.

**How to read the result**
- **Skipped (Inventory, not a control):** interactive sign-ins were returned for the window and every one has a status code.
- **Skipped:** The lookback setting is outside 1 to 90 or a Graph read fails. Also when no sign-ins were returned, or some lack a status code.

**What counts**
- Failed sign-ins and sign-ins with a Conditional Access decision are counted; the raw data lists the failures per error code with a few examples.
- Older sign-ins from a log that does not hold their policies are not in the count of Conditional Access decisions; **Policies not stored** names how many.
- Days that no source proves to hold are named under **Not assessed**; they do not change the result. See [Sign-ins older than 30 days](../configuration.md#sign-ins-older-than-30-days).

**Needs:** Graph (`auditLogs/signIns`) for the last 30 days; for older sign-ins, up to `CAInventory.LookbackDays` (default 90), a workspace or Microsoft Defender, both optional; optionally `CAInventory.TenantId`.

**Not proven:** the numbers do not show that the log is complete.
