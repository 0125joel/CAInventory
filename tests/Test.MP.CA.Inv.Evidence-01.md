Summarizes the sign-ins within the window: total, failed, and with CA applied. The sign-ins feed the method matrix and the legacy auth check. Not seeing something within the window is not proof of non-use.

**How to read the result**
- **Passed:** interactive sign-ins were returned for the window and every one has a status code.
- **Investigate:** no sign-ins were returned, or some sign-ins lack a status code.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph (`auditLogs/signIns`). Maester setting `CAInventory.LookbackDays` (default 90); optionally `CAInventory.TenantId`. No Log Analytics or ARM.

**Not proven:** a Passed result does not prove complete retention.

<!--- Results --->
%TestResult%
