Checks whether there is an enabled CA policy that blocks legacy authentication (exchangeActiveSync/other clientAppTypes). Condition-09 only measures observed usage; this measures whether enforcement is actually in place, regardless of current usage.

**How to read the result**
- **Passed:** enabled all-users policies with a block grant, and no condition besides client apps, cover both `exchangeActiveSync` and `other` (in one policy or spread over several), and no successful known legacy-client sign-in was observed after the last change of those policies. Earlier ones are listed.
- **Failed:** no such policy exists, the only blocks are narrowed by another condition such as an authentication flow or a location (the table names them), or the policies block only one of the two legacy client types. Microsoft's template blocks both. Also Failed when a legacy client signed in successfully after the last change of the blocking policies, for example through an exclusion.
- **Skipped:** Data cannot be read. Also when a policy blocks legacy authentication but no sign-ins were returned.

**Needs:** Graph `identity/conditionalAccess/policies` and `auditLogs/signIns` filtered by `CAInventory.LookbackDays` (default 90, 1 to 90); `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** coverage of every application. Protocols turned off in Exchange Online instead of blocked by Conditional Access are not seen. A block that excludes users, groups or applications, or that targets only some applications, still counts.

<!--- Results --->
%TestResult%
