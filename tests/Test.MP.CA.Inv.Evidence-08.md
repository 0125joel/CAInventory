Counts the risk detections within the window (Identity Protection, P2). Context for how often risk-based CA would actually have fired in practice.

**How to read the result**
- **Skipped (Inventory, not a control):** At least one risk detection was found, or no detections were found in the audit window (measured, not complete).
- **Skipped:** Entra ID P2 is not detected. Also when the lookback setting is outside 1 to 90 or a Graph read fails.

**Needs:** Graph (`subscribedSkus`, `identityProtection/riskDetections`). Maester setting `CAInventory.LookbackDays` (default 90); optionally `CAInventory.TenantId`. No Log Analytics or ARM.

**Not proven:** the detections are inventoried only; this is not a security verdict or retention guarantee.

## How to fix

Nothing to fix: this check only counts or lists, it does not judge.

`MP.CA.Inv.Evidence-07` shows which users still have an open risk, and `MP.CA.Inv.Evidence-09` whether policies act on risk.

**Skipped because data could not be read:** give the account or app that runs the test what **Needs** lists, and run the test again.

<!--- Results --->
%TestResult%
