Counts the users with active risk (Identity Protection, requires P2). Risk-based CA policies rely on these signals; without P2 they don't exist and every risk-based control is meaningless.

**Review question:** Have these risk signals been handled?

**How to read the result**
- **Passed:** no returned risky user has an active risk state (anything other than none, dismissed, remediated or confirmed safe).
- **Investigate:** one or more users have active risk, or a risky user has no risk state.
- **Skipped:** Entra ID P2 is not detected. Also when a Graph read fails.

**Needs:** Graph (`subscribedSkus`, `identityProtection/riskyUsers`); optionally `CAInventory.TenantId`. No Log Analytics or ARM.

**Not proven:** the result is a point-in-time observation.

<!--- Results --->
%TestResult%
