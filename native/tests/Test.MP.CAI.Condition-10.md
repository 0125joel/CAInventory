Checks whether there is an enabled CA policy that blocks legacy authentication (exchangeActiveSync/other clientAppTypes). Condition-09 only measures observed usage; this measures whether enforcement is actually in place, regardless of current usage.

**How to read the result**
- **Passed:** an enabled all-users policy with a block grant covers `exchangeActiveSync` or `other`, sign-ins were returned, and no successful known legacy-client sign-in was observed.
- **Failed:** no such policy exists.
- **Investigate:** sign-ins were not returned, successful legacy sign-ins were observed despite the policy, or the data could not be read.

**Needs:** Graph `identity/conditionalAccess/policies` and `auditLogs/signIns` filtered by `CAInventory.LookbackDays` (default 90, 1 to 90); `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** coverage of both legacy types or every application.

<!--- Results --->
%TestResult%
