Checks whether periodic access review definitions are set up that assess role assignments. Without review, privileged roles accumulate unnoticed over time. Requires Entra ID Governance/P2.

**How to read the result**
- **Passed:** At least one access-review definition targets directory role management.
- **Investigate:** The licenses or access-review definitions cannot be read. Skipped without Entra ID P2 or Governance.
- **Failed:** No access-review definition targets directory role management.

**Needs:** Graph `subscribedSkus`, `identityGovernance/accessReviews/definitions` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Execution, cadence, completion or full role coverage; only the presence of a definition that targets directory roles is verified.

<!--- Results --->
%TestResult%
