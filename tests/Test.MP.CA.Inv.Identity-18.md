Checks whether there are workload identities with active risk (Identity Protection). Requires a Workload Identities Premium license (separate from Entra ID P2; not detectable from Graph, so no precheck up front, a missing license makes the read fail and the result Skipped). Risky service principals should be caught by CA for workload identities.

**How to read the result**
- **Passed:** No risky service principal has an active risk state. Active means `atRisk` or `confirmedCompromised`; `none`, `confirmedSafe`, `dismissed` and `remediated` are not active.
- **Failed:** A service principal has an active risk state.
- **Skipped:** Data cannot be read. Also when a risk state is missing or not recognized and no service principal has an active risk.

**Source:** Microsoft Zero Trust Assessment, test 21862.

**Needs:** Graph `identityProtection/riskyServicePrincipals` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** This is a point-in-time observation. A failed read does not tell you whether Workload Identities Premium is licensed: that is not inferred from Entra ID P2.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **ID Protection** > **Risky workload identities** and open each one in the table.
2. Look at the risk detections, the sign-ins and the audit log: were credentials added, or did it sign in from an unknown place?
3. **Compromised or not sure:** add a new credential, preferably a certificate, remove all old ones, and look at which secrets the application could read. Disable the service principal when it is not needed.
4. **Not a real risk:** dismiss the risk.

The service principal stays in this result until the risk is dismissed or remediated.

See [Securing workload identities](https://learn.microsoft.com/en-us/entra/id-protection/concept-workload-identity-risk).

<!--- Results --->
%TestResult%
