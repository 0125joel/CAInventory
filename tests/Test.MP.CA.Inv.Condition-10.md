Checks whether there is an enabled CA policy that blocks legacy authentication (exchangeActiveSync/other clientAppTypes). Condition-09 only measures observed usage; this measures whether enforcement is actually in place, regardless of current usage.

**How to read the result**
- **Passed:** enabled all-users policies with a block grant, and no condition besides client apps, cover both `exchangeActiveSync` and `other` (in one policy or spread over several), and no successful known legacy-client sign-in was observed after the earliest change of the policies that block its client type. Earlier ones are listed. Also Passed when a legacy client type is only blocked by a policy in report-only, because the block is not on yet.
- **Failed:** no such policy exists, the only blocks are narrowed by another condition such as an authentication flow or a location (the table names them), or the policies block only one of the two legacy client types. Microsoft's template blocks both. Also Failed when a legacy client signed in successfully after the earliest change of the policies that block its client type, for example through an exclusion. The result counts only those sign-ins, and the table shows them per client app.
- **Skipped:** Data cannot be read. Also when a policy blocks legacy authentication but no sign-ins were returned, when the blocking policy has no date, or when the policy changed less than 7 days ago and all legacy sign-ins are from before it (the 7 days are CAInventory's own margin). Run the check again after 7 days.

**Needs:** Graph `identity/conditionalAccess/policies` and `auditLogs/signIns` filtered by `CAInventory.LookbackDays` (default 90, 1 to 90); `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** coverage of every application. Protocols turned off in Exchange Online instead of blocked by Conditional Access are not seen. A block that excludes users, groups or applications, or that targets only some applications, still counts.

<!--- Results --->
%TestResult%
