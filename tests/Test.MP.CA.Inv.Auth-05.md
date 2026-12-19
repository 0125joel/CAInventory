Combines four axes per method: allowed (policy), registered (report), eligible (strength), and used (sign-ins). Answers at a glance what you can turn off and who that affects. Windows Hello for Business has no row in the methods policy, because it is set up through Intune or Group Policy; it gets a row of its own with the status 'Managed outside the methods policy', and is listed but not counted, like password. If sign-ins are missing, the usage axis is Not assessed and never zero.

**How to read the result**
- **Skipped (Inventory, not a control):** The method matrix was built (one row per method: On/Off, registered users, whether it fits a strength, sign-ins in the window), and no method usage or strength mapping is unknown. An observed method without a policy row gets a row of its own, and users without a preferred method in the registration report are counted in the summary.
- **Skipped:** no Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset), Log Analytics is not reachable through Azure or `CA.Inv.LogAnalytics`, or no diagnostic workspace with interactive and noninteractive sign-in categories is available for measured usage. A workspace that no longer exists counts as absent, and the reason names it. Also when the pack does not know a sign-in value or strength mapping; the result names it. Also when an input could not be read: no usage rows, or incomplete method or strength data.

**Needs:** Graph (authentication methods policy, authentication strengths, `reports/authenticationMethods/userRegistrationDetails`, directory roles and `transitiveMembers` of role-assigned groups); Azure ARM (`Read-CAInvArm`) for diagnostic settings; Log Analytics (through the Azure connection, or the optional `CA.Inv.LogAnalytics` connection); settings `CAInventory.LookbackDays` (1-90), `CAInventory.WorkspaceId`, optional `CAInventory.TenantId`. A diagnostic workspace that no longer exists is treated as absent.

**Not proven:** Retention and collection completeness are not proven; the migration state shown is that of the authentication methods policy. The sign-in log writes "OATH verification code" for both hardware and software OATH tokens, so that use counts as Software OATH.

<!--- Results --->
%TestResult%
