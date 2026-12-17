Combines four axes per method: allowed (policy), registered (report), eligible (strength), and used (sign-ins). Answers at a glance what you can turn off and who that affects. Windows Hello for Business has no row in the methods policy, because it is set up through Intune or Group Policy; it gets a row of its own with the status 'Managed outside the methods policy', and is listed but not counted, like password. If sign-ins are missing, the usage axis is Not assessed and never zero.

**How to read the result**
- **Passed:** The method matrix was built (one row per method: On/Off, registered users, whether it fits a strength, sign-ins in the window), no method usage or strength mapping is unknown, every observed method has a policy row, and every user has a preferred-method field in the registration report.
- **Investigate:** Some usage or strength mappings are unknown, an observed method has no policy row, or one or more users have no preferred-method field in the registration report.
- **Skipped:** no Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset), Log Analytics is not reachable through Azure or `CA.Inv.LogAnalytics`, or no diagnostic workspace with interactive and noninteractive sign-in categories is available for measured usage. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph (authentication methods policy, authentication strengths, `reports/authenticationMethods/userRegistrationDetails`, directory roles and `transitiveMembers` of role-assigned groups); Azure ARM (`Read-CAInvArm`) for diagnostic settings; Log Analytics (through the Azure connection, or the optional `CA.Inv.LogAnalytics` connection); settings `CAInventory.LookbackDays` (1-90), `CAInventory.WorkspaceId`, optional `CAInventory.TenantId`.

**Not proven:** Retention and collection completeness are not proven; the migration state shown is that of the authentication methods policy. The sign-in log writes "OATH verification code" for both hardware and software OATH tokens, so that use counts as Software OATH.

<!--- Results --->
%TestResult%
