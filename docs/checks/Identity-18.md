# Identity-18: No risky service principals

Checks whether there are workload identities with active risk (Identity Protection). Requires a Workload Identities Premium license (separate from Entra ID P2; not detectable from Graph, so no precheck up front, a missing license makes the read fail and the result Investigate). Risky service principals should be caught by CA for workload identities.

**How to read the result**
- **Passed:** No risky service principal has an active risk state. Active means `atRisk` or `confirmedCompromised`; `none`, `confirmedSafe`, `dismissed` and `remediated` are not active.
- **Failed:** A service principal has an active risk state.
- **Investigate:** Data cannot be read, or a risk state is missing or not recognized, and no service principal has an active risk.

**Source:** Microsoft Zero Trust Assessment, test 21862.

**Needs:** Graph `identityProtection/riskyServicePrincipals` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** This is a point-in-time observation. A failed read does not tell you whether Workload Identities Premium is licensed: that is not inferred from Entra ID P2.
