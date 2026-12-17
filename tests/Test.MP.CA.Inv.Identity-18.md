Checks whether there are workload identities with active risk (Identity Protection). Requires a Workload Identities Premium license (separate from Entra ID P2; not detectable from Graph, so no precheck up front, a missing license makes the read fail and the result Skipped). Risky service principals should be caught by CA for workload identities.

**Review question:** Are these workload identities known and expected?

**How to read the result**
- **Passed:** No risky service principal has an active risk state (anything other than none, dismissed or remediated).
- **Investigate:** A service principal has an active risk state.
- **Skipped:** Data cannot be read. Also when a risk state is missing and no service principal has an active risk.

**Needs:** Graph `identityProtection/riskyServicePrincipals` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** This is a point-in-time observation. A failed read does not tell you whether Workload Identities Premium is licensed: that is not inferred from Entra ID P2.

<!--- Results --->
%TestResult%
