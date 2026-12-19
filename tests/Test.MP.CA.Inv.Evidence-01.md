Summarizes the sign-ins within the window: total, failed, and with CA applied. The sign-ins feed the method matrix and the legacy auth check. Not seeing something within the window is not proof of non-use.

**How to read the result**
- **Skipped (Inventory, not a control):** interactive sign-ins were returned for the window and every one has a status code.
- **Skipped:** The lookback setting is outside 1 to 90 or a Graph read fails. Also when no sign-ins were returned, or some lack a status code.

**Needs:** Graph (`auditLogs/signIns`). Maester setting `CAInventory.LookbackDays` (default 90); optionally `CAInventory.TenantId`. No Log Analytics or ARM.

**Not proven:** a Passed result does not prove complete retention.

<!--- Results --->
%TestResult%
