Checks whether there is an enabled CA policy that blocks legacy authentication (exchangeActiveSync/other clientAppTypes). Condition-09 only measures observed usage; this measures whether enforcement is actually in place, regardless of current usage.

**How to read the result**
- **Passed:** enabled all-users policies with a block grant, and no condition besides client apps, cover both `exchangeActiveSync` and `other` (in one policy or spread over several), sign-ins were returned, and no successful known legacy-client sign-in was observed.
- **Failed:** no such policy exists, the only blocks are narrowed by another condition such as an authentication flow or a location (the table names them), or the policies block only one of the two legacy client types. Microsoft's template blocks both.
- **Investigate:** sign-ins were not returned, or successful legacy sign-ins were observed despite the policy.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/policies` and `auditLogs/signIns` filtered by `CAInventory.LookbackDays` (default 90, 1 to 90); `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** coverage of every application. Protocols turned off in Exchange Online instead of blocked by Conditional Access are not seen. A block that excludes users, groups or applications, or that targets only some applications, still counts.

<!--- Results --->
%TestResult%
