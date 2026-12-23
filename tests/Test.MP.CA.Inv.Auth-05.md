Combines four axes per method: allowed (policy), registered (report), eligible (strength), and used (sign-ins). Answers at a glance what you can turn off and who that affects. Windows Hello for Business has no row in the methods policy, because it is set up through Intune or Group Policy; it gets a row of its own with the status 'Managed outside the methods policy', and is listed but not counted, like password. If sign-ins are missing, the use is shown as not measured, never as zero.

**How to read the result**
- **Skipped (Inventory, not a control):** The method matrix was built (one row per method: On/Off, registered users, whether it fits a strength, sign-ins in the window), and no method usage or strength mapping is unknown. An observed method without a policy row gets a row of its own, and users without a preferred method in the registration report are counted in the summary.
- **Skipped:** no Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset), Log Analytics is not reachable through Azure or `CA.Inv.LogAnalytics`, or no diagnostic workspace with interactive and noninteractive sign-in categories is available for measured usage. A workspace that no longer exists counts as absent, and the reason names it. Also when the pack does not know a sign-in value or strength mapping; the result names it. Also when an input could not be read: no usage rows, or incomplete method or strength data.

When Log Analytics misses sign-ins for some periods, the summary names them and says whether they were read from Graph (the interactive sign-ins of those periods) or could not be read. Graph fills only the interactive sign-ins, so non-interactive ones (mostly passwords) can be missing from the counts of those periods.

**Needs:** Graph (authentication methods policy, authentication strengths, `reports/authenticationMethods/userRegistrationDetails`, directory roles and `transitiveMembers` of role-assigned groups, and `auditLogs/signIns` with `AuditLog.Read.All` for the periods Log Analytics misses); Azure ARM (`Read-CAInvArm`) for diagnostic settings; Log Analytics (through the Azure connection, or the optional `CA.Inv.LogAnalytics` connection); settings `CAInventory.LookbackDays` (1-90), `CAInventory.WorkspaceId`, optional `CAInventory.TenantId`. A diagnostic workspace that no longer exists is treated as absent.

**Not proven:** Retention and collection completeness are not proven; the migration state shown is that of the authentication methods policy. The sign-in log writes "OATH verification code" for both hardware and software OATH tokens, so that use counts as Software OATH. Gaps in Log Analytics are found with the non-interactive table: a silent period counts as a gap only when Graph has a non-interactive sign-in in it, or could not be asked. A short outage, a partial loss of sign-ins, and any period before the first non-interactive record in the workspace, unless the export started then, is not seen. The first 24 hours after the export started count as a gap. Azure Monitor does not guarantee that every log record arrives.

## How to fix

Nothing to fix: this check only counts or lists, it does not judge.

Use the matrix before you turn a method off or require a strength: a method with recent sign-ins still has users. `MP.CA.Inv.Auth-06` lists the methods nobody used, `MP.CA.Inv.Auth-07` the methods that fit no strength.

**An unknown value:** the pack does not know a method name that Microsoft returned. Report it to the maintainers of the pack.

**Skipped because data could not be read:** give the account or app that runs the test what **Needs** lists, and run the test again.

<!--- Results --->
%TestResult%
